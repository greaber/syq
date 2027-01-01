//! Root-anchored filesystem primitives for destination receivers.
//!
//! `Root` follows the explicitly selected root path once, opens that directory,
//! and uses only the resulting descriptor afterward. Descendant paths are raw
//! Unix bytes split into validated relative components. The kernel resolves
//! each intermediate component without following symlinks, and leaf operations
//! are performed relative to a held parent descriptor. There is no pathname
//! fallback.
//!
//! Ordinary and command-restricted receivers use these operations for
//! descendant mutation and inspection beneath their destination root.
//! Existing roots, directory scans, regular-file I/O, leaf
//! creation/replacement, metadata, and non-recursive unlink/rmdir are supported.
//! Recursive removal and missing-root creation stay outside this layer.
//! Traversal uses search-only descriptors where the platform provides them;
//! directory enumeration separately opens an independent readable descriptor.
//!
//! Linux uses `openat2(2)` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` to
//! resolve a validated path and open its directory or regular-file leaf in
//! one syscall. Kernels or
//! sandboxes without that syscall retain the same component-by-component
//! descriptor walk used on other Unix platforms; neither path falls back to
//! an unconfined pathname.
//!
//! The guarantee is pathname confinement. A hard link beneath the root may
//! still refer to an inode with another name outside the root. As with all
//! descriptor-based traversal, an already-open descendant remains the selected
//! object if another process subsequently renames it.

#[cfg(target_os = "macos")]
use crate::sys::read_directory_bulk;
use crate::sys::{
    absent_or_nondirectory, add_directory_entries, directory_entries, directory_entries_up_to,
    directory_is_empty, directory_names, get_errno, open_at, retry_zero, set_errno, stat_dev,
    stat_mode, DirectoryEntry, COMMON_NAME_MAX, MODE_DIRECTORY, MODE_FIFO, MODE_REGULAR,
    MODE_SYMLINK, MODE_TYPE_MASK, NAME_MAX_CACHE_CAP,
};
#[cfg(all(target_os = "macos", any(test, feature = "test-hooks")))]
use crate::CopyLocalOutcome;
use crate::OperatorSymlinkPolicy;
use anyhow::{bail, Context, Result};
use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::ffi::{CStr, CString, NulError, OsStr};
use std::fs::{File, OpenOptions};
use std::io;
#[cfg(target_os = "linux")]
use std::os::fd::FromRawFd;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
#[cfg(target_os = "macos")]
use std::os::unix::fs::PermissionsExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
#[cfg(target_os = "macos")]
use std::sync::{Arc, Weak};
use std::sync::{Mutex, OnceLock};

#[cfg(all(test, target_os = "macos"))]
use crate::test_support::macos_clone as macos_clone_support;

#[cfg(any(target_os = "linux", target_os = "macos", test))]
pub mod directory_gate;
mod operator;
#[cfg(target_os = "linux")]
mod private_directory;
mod publication;

pub use operator::*;
#[cfg(target_os = "linux")]
pub use private_directory::PrivateDirectory;
pub use publication::rename_flag_unsupported;

static NEXT_SWAP_NAME: AtomicU64 = AtomicU64::new(0);

/// Set in `Root::root_profile` once the profile has been read.
const PROFILE_KNOWN: u16 = 1 << 8;

pub const OPERATOR_SYMLINK_FOLLOW_ADVICE: &str = "pass --follow-src for source paths, --follow-dst for destination paths, or --follow for all the paths you give";

/// Stable identity of an opened root. Independent helper processes can reopen
/// the configured path and require this identity before serving requests.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct RootIdentity {
    pub dev: u64,
    pub ino: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RootMetadata {
    pub dev: u64,
    pub ino: u64,
    pub mode: u32,
    pub nlink: u64,
    pub len: u64,
    pub mtime: i64,
    pub mtime_nsec: u32,
    pub atime: crate::inode_metadata::Timestamp,
    pub ctime: i64,
    pub ctime_nsec: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u64,
}

impl RootMetadata {
    /// Equal apart from access time, which merely reading the object can
    /// update (for example a symlink's first readlink under relatime).
    pub fn same_except_access_time(self, other: Self) -> bool {
        Self {
            atime: other.atime,
            ..self
        } == other
    }

    pub fn is_dir(self) -> bool {
        self.mode & MODE_TYPE_MASK == MODE_DIRECTORY
    }

    pub fn is_file(self) -> bool {
        self.mode & MODE_TYPE_MASK == MODE_REGULAR
    }

    pub fn is_symlink(self) -> bool {
        self.mode & MODE_TYPE_MASK == MODE_SYMLINK
    }

    pub fn is_fifo(self) -> bool {
        self.mode & MODE_TYPE_MASK == MODE_FIFO
    }

    pub fn file_type(self) -> u32 {
        self.mode & MODE_TYPE_MASK
    }
}

/// One entry returned by [`Root::read_open_directory_entries`], carrying any
/// file-type hint (`d_type` / `ATTR_CMN_OBJTYPE`) and, on macOS, bulk metadata
/// fetched by `getattrlistbulk(2)`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RootDirectoryEntry {
    pub name: Vec<u8>,
    pub file_type: Option<u32>,
    #[cfg(target_os = "macos")]
    metadata: Option<RootMetadata>,
}

/// What [`Root::start_listing`] has read of a directory.
pub struct Listing {
    entries: Vec<RootDirectoryEntry>,
    rest: Rest,
}

enum Rest {
    /// That was all.
    Nothing,
    /// The same descriptor reads on.
    Following(File),
    /// The directory can only be read as a whole, and holds too much to have
    /// done that.
    Everything(File),
}

impl Listing {
    pub fn is_finished(&self) -> bool {
        matches!(self.rest, Rest::Nothing)
    }

    /// How many entries it holds.
    pub fn count(&self) -> usize {
        self.entries.len()
    }
}

impl RootDirectoryEntry {
    fn from_sys(entry: DirectoryEntry) -> Self {
        Self {
            name: entry.name,
            file_type: entry.file_type,
            #[cfg(target_os = "macos")]
            metadata: entry.metadata.map(|md| RootMetadata {
                dev: md.dev,
                ino: md.ino,
                mode: md.mode,
                nlink: md.nlink,
                len: md.len,
                mtime: md.mtime,
                mtime_nsec: md.mtime_nsec,
                atime: crate::inode_metadata::Timestamp {
                    seconds: md.atime,
                    nanoseconds: md.atime_nsec,
                },
                ctime: md.ctime,
                ctime_nsec: md.ctime_nsec,
                uid: md.uid,
                gid: md.gid,
                rdev: md.rdev,
            }),
        }
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub fn from_name(name: Vec<u8>, file_type: Option<u32>) -> Self {
        Self {
            name,
            file_type,
            #[cfg(target_os = "macos")]
            metadata: None,
        }
    }

    pub fn metadata(&self) -> Option<RootMetadata> {
        #[cfg(target_os = "macos")]
        {
            self.metadata
        }
        #[cfg(not(target_os = "macos"))]
        {
            None
        }
    }

    pub fn clear_hints(&mut self) {
        self.file_type = None;
        #[cfg(target_os = "macos")]
        {
            self.metadata = None;
        }
    }
}

/// A syntactically safe descendant path. Empty means the opened root itself;
/// operations that need a leaf reject it.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct RelativePath {
    bytes: Vec<u8>,
}

fn split_leaf(path: &[u8]) -> (&[u8], &[u8]) {
    match path.iter().rposition(|&b| b == b'/') {
        Some(i) => (&path[..i], &path[i + 1..]),
        None => (&[], path),
    }
}

impl RelativePath {
    pub fn new(path: &[u8]) -> Result<Self> {
        if path.starts_with(b"/") {
            bail!("confined path must be relative");
        }
        if path.contains(&0) {
            bail!("confined path contains NUL");
        }
        if !path.is_empty() {
            for component in path.split(|&b| b == b'/') {
                if component.is_empty() {
                    bail!("confined path contains an empty component");
                }
                if matches!(component, b"." | b"..") {
                    bail!("confined path contains forbidden component");
                }
            }
        }
        Ok(Self {
            bytes: path.to_vec(),
        })
    }

    /// The validated parent path and leaf, both borrowed from the original spelling.
    pub fn leaf(&self) -> Result<(&[u8], &[u8])> {
        anyhow::ensure!(!self.is_empty(), "operation requires a descendant path");
        Ok(split_leaf(&self.bytes))
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn first(&self) -> Option<&[u8]> {
        self.bytes
            .split(|&b| b == b'/')
            .next()
            .filter(|part| !part.is_empty())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn to_path_buf(&self) -> PathBuf {
        OsStr::from_bytes(&self.bytes).into()
    }

    fn label(&self) -> String {
        if self.is_empty() {
            ".".into()
        } else {
            String::from_utf8_lossy(&self.bytes).into_owned()
        }
    }
}

/// Scheduling only: a turn grants no authority over the directory, and every
/// change made during it still resolves and checks its path through `Root`.
pub struct MutationTurn {
    #[cfg(any(target_os = "linux", test))]
    _turn: directory_gate::Turn,
}

/// Scheduling only, like a turn: admission to replacing files on the root's
/// filesystem.
pub struct ReplacementTurn {
    #[cfg(any(target_os = "linux", test))]
    _permit: Option<directory_gate::Permit>,
}

/// Creating a snapshot link failed before the destination name was published.
#[derive(Debug)]
pub struct LinkUnavailable;
impl std::fmt::Display for LinkUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("cannot create snapshot hardlink")
    }
}
impl std::error::Error for LinkUnavailable {}

/// An existing directory opened once as the authority boundary.
pub struct Root {
    directory: File,
    /// Directories on the way to a destination that was missing when this
    /// root was opened, the shorter path first, and whether the last of them
    /// must be new: until it is created here, nothing is there.
    awaited: Vec<AwaitedDirectory>,
    awaited_must_be_new: bool,
    /// Held while one of them is created and opened.
    awaiting: Mutex<()>,
    identity: RootIdentity,
    /// Different for each opened root, which `identity` is not: bind mounts
    /// of one directory share it, and can show different entries below.
    instance: u64,
    #[cfg(target_os = "linux")]
    partial_name_limits: OnceLock<Mutex<HashMap<Vec<u8>, usize>>>,
    /// What the root's filesystem type implies, once read: its descriptor
    /// keeps that filesystem mounted, so its device number cannot be given
    /// to another while the root exists. A file with the root's device
    /// number is not always on the root's filesystem: an overlay whose
    /// layers are on other filesystems shows some of its files with their
    /// layer's device (kernels before 5.7, without `xino`).
    #[cfg(target_os = "linux")]
    type_facts: OnceLock<&'static crate::fs_caps::TypeFacts>,
    /// Whether every directory beneath this one is in the same tree (`one_tree`).
    #[cfg(target_os = "linux")]
    one_tree: OnceLock<bool>,
    /// Whether the root's own held filesystem is APFS, once queried. Because
    /// `directory` pins that mount for the lifetime of `Root`, its device
    /// number cannot be reassigned to another volume beneath this handle.
    #[cfg(target_os = "macos")]
    root_is_apfs: OnceLock<bool>,
    network: OnceLock<bool>,
    /// Whether a close on the root's filesystem reports no write error
    /// (`TypeFacts::quiet_close`), read when a written file first asks.
    quiet_close: OnceLock<bool>,
    /// The profile of the root's own device as `Profile` bits, with
    /// `PROFILE_KNOWN` set once read, so that publication there looks it up
    /// without a system call or a lock.
    root_profile: AtomicU16,
    /// The profiles of other devices mounted beneath the root.
    other_profiles: Mutex<HashMap<u64, crate::fs_caps::Profile>>,
    #[cfg(any(test, feature = "test-hooks"))]
    test_profile: Mutex<Option<crate::fs_caps::Profile>>,
    #[cfg(all(any(test, feature = "test-hooks"), target_os = "linux"))]
    pub test_name_limit: std::sync::atomic::AtomicUsize,
    #[cfg(all(any(test, feature = "test-hooks"), target_os = "linux"))]
    pub test_name_queries: std::sync::atomic::AtomicUsize,
}

/// A directory beneath a root that stays open from when it is created, so
/// that its name can no longer lead anywhere else. One that was lost stays
/// lost, whatever its name leads to later.
struct AwaitedDirectory {
    path: Vec<u8>,
    directory: OnceLock<std::result::Result<File, Lost>>,
}

/// Why a directory cannot serve as the destination that a copy created. It
/// never looks like a name that leads nowhere, for which there would still be
/// hope.
#[derive(Debug)]
struct Lost {
    reason: String,
    kind: io::ErrorKind,
    os: Option<i32>,
}

impl Lost {
    fn new(error: &anyhow::Error) -> Self {
        let os = error
            .downcast_ref::<io::Error>()
            .and_then(io::Error::raw_os_error)
            .filter(|code| ![libc::ENOENT, libc::ENOTDIR, libc::ELOOP].contains(code));
        let causes: Vec<_> = error.chain().map(ToString::to_string).collect();
        // `error` adds what the system said.
        let said_here = causes.len() - usize::from(os.is_some());
        Self {
            reason: causes[..said_here].join(": "),
            kind: io::ErrorKind::Other,
            os,
        }
    }

    fn error(&self) -> anyhow::Error {
        match self.os {
            Some(code) => {
                anyhow::Error::from(io::Error::from_raw_os_error(code)).context(self.reason.clone())
            }
            None => io::Error::new(self.kind, self.reason.clone()).into(),
        }
    }
}

impl Root {
    /// `created_owner_in` for a preview, which creates nothing: what is
    /// known without it (`created_owner_known`).
    pub fn created_owner_known_in(&self, directory: &RelativePath, dev: u64) -> Option<u32> {
        if let Some(uid) = self
            .open_directory(directory)
            .ok()
            .and_then(|handle| created_owner_known(&handle, dev))
        {
            return Some(uid);
        }
        created_owner_known(&self.directory, dev)
    }

    /// The owner files this process creates on `dev` show (`created_owner`),
    /// learned in `directory` below the root or, failing that, in the root.
    pub fn created_owner_in(&self, directory: &RelativePath, dev: u64) -> Option<u32> {
        if let Some(uid) = known_created_owner(dev) {
            return Some(uid);
        }
        if let Some(uid) = self
            .open_directory(directory)
            .ok()
            .and_then(|handle| created_owner(&handle, dev))
        {
            return Some(uid);
        }
        created_owner(&self.directory, dev)
    }
}

impl Root {
    /// Open an explicit root. Symlinks in this user-selected path are followed;
    /// symlinks in every later descendant path are rejected.
    pub fn open(path: &Path) -> Result<Self> {
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOCTTY | libc::O_CLOEXEC)
            .open(path)
            .with_context(|| format!("open confined root {}", path.display()))?;
        Self::from_directory(directory)
            .with_context(|| format!("validate confined root {}", path.display()))
    }

    /// Adopt an already-open directory as the authority boundary. This never
    /// resolves a pathname and therefore preserves the selected object across
    /// renames and namespace replacement.
    pub fn from_directory(directory: File) -> Result<Self> {
        let metadata = directory
            .metadata()
            .context("stat confined root descriptor")?;
        if !metadata.is_dir() {
            bail!("confined root descriptor is not a directory");
        }
        static INSTANCES: AtomicU64 = AtomicU64::new(0);
        Ok(Self {
            directory,
            awaited: Vec::new(),
            awaited_must_be_new: false,
            awaiting: Mutex::new(()),
            instance: INSTANCES.fetch_add(1, Ordering::Relaxed),
            #[cfg(target_os = "linux")]
            partial_name_limits: OnceLock::new(),
            #[cfg(target_os = "linux")]
            type_facts: OnceLock::new(),
            #[cfg(target_os = "linux")]
            one_tree: OnceLock::new(),
            #[cfg(target_os = "macos")]
            root_is_apfs: OnceLock::new(),
            network: OnceLock::new(),
            quiet_close: OnceLock::new(),
            root_profile: AtomicU16::new(0),
            other_profiles: Mutex::new(HashMap::new()),
            #[cfg(any(test, feature = "test-hooks"))]
            test_profile: Mutex::new(None),
            #[cfg(all(any(test, feature = "test-hooks"), target_os = "linux"))]
            test_name_limit: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(all(any(test, feature = "test-hooks"), target_os = "linux"))]
            test_name_queries: std::sync::atomic::AtomicUsize::new(0),
            identity: RootIdentity {
                dev: metadata.dev(),
                ino: metadata.ino(),
            },
        })
    }

    /// `from_directory` for a destination at `path` beneath it that does not
    /// exist yet. Once the directory at `path` or the one that holds it is
    /// created, it stays open, and everything in it is reached through it.
    /// If it `must_be_new`, a directory that another program creates at
    /// `path` is refused.
    pub fn from_nearest_directory(
        directory: File,
        path: &RelativePath,
        must_be_new: bool,
    ) -> Result<Self> {
        let mut root = Self::from_directory(directory)?;
        let (parents, _) = path.leaf()?;
        root.awaited = [parents, &path.bytes]
            .into_iter()
            .filter(|path| !path.is_empty())
            .map(|path| AwaitedDirectory {
                path: path.to_vec(),
                directory: OnceLock::new(),
            })
            .collect();
        root.awaited_must_be_new = must_be_new;
        Ok(root)
    }

    /// The nearest directory above or at `path` that is open already, and
    /// the path from there. An error if the destination there was lost.
    fn nearest<'p>(&self, path: &'p [u8]) -> Result<(&File, &'p [u8])> {
        for awaited in self.awaited.iter().rev() {
            if let (Some(rest), Some(directory)) =
                (beneath_or_at(path, &awaited.path), awaited.directory.get())
            {
                let directory = directory.as_ref().map_err(Lost::error)?;
                return Ok((directory, rest));
            }
        }
        Ok((&self.directory, path))
    }

    /// `nearest`, for what must exist. Another program's directory in the
    /// place of one that must be new is not looked into.
    fn nearest_to_existing<'p>(&self, path: &'p [u8]) -> Result<(&File, &'p [u8])> {
        // Looked at first: it can be created meanwhile, and `nearest` would
        // still lead to its name.
        let pending = self.awaited_must_be_new
            && self.awaited.last().is_some_and(|new| {
                new.directory.get().is_none() && beneath_or_at(path, &new.path).is_some()
            });
        let nearest = self.nearest(path)?;
        if pending {
            return Err(io::Error::from_raw_os_error(libc::ENOENT).into());
        }
        Ok(nearest)
    }

    /// The awaited directory at `path`, if it is open. An error if it was
    /// lost, or must be new and was not created yet.
    fn opened_at(&self, path: &RelativePath) -> Result<Option<&File>> {
        if self.awaited.is_empty() || path.is_empty() {
            return Ok(None);
        }
        let (directory, rest) = self.nearest_to_existing(&path.bytes)?;
        Ok(rest.is_empty().then_some(directory))
    }

    /// Why the destination this root waited for is not the copy's own, if
    /// that is so. Nothing can be written to it any more.
    pub fn destination_lost(&self) -> Option<anyhow::Error> {
        let mut settled = self.awaited.iter().filter_map(|a| a.directory.get());
        settled.find_map(|directory| directory.as_ref().err().map(Lost::error))
    }

    /// Create and open each awaited directory above or at `path`. Says
    /// whether the last of them was created just now.
    fn open_awaited(&self, path: &[u8], mode_for: &mut dyn FnMut(&[u8]) -> u32) -> Result<bool> {
        let mut created = false;
        // The shorter path comes first.
        let above = |awaited: &&AwaitedDirectory| beneath_or_at(path, &awaited.path).is_some();
        for awaited in self.awaited.iter().take_while(above) {
            created = self.open_one_awaited(awaited, mode_for)?;
        }
        Ok(created)
    }

    fn open_one_awaited(
        &self,
        awaited: &AwaitedDirectory,
        mode_for: &mut dyn FnMut(&[u8]) -> u32,
    ) -> Result<bool> {
        if let Some(directory) = awaited.directory.get() {
            return directory.as_ref().map(|_| false).map_err(Lost::error);
        }
        let _turn = self.awaiting.lock().unwrap();
        if let Some(directory) = awaited.directory.get() {
            return directory.as_ref().map(|_| false).map_err(Lost::error);
        }
        let must_be_new = self.awaited_must_be_new
            && self
                .awaited
                .last()
                .is_some_and(|last| last.path == awaited.path);
        let (start, rest) = self.nearest(&awaited.path)?;
        let mut any_created = false;
        let opened =
            create_components(start, &awaited.path, rest, mode_for, true, &mut any_created);
        let settled = match opened {
            Ok((_, false)) if must_be_new => Err(Lost {
                reason: "another program created the destination, which has to be new".into(),
                kind: io::ErrorKind::AlreadyExists,
                os: None,
            }),
            Ok((directory, created)) => Ok((directory, created)),
            // Another attempt would find what was created by its name.
            Err(error) if any_created => Err(Lost::new(&error)),
            Err(error) => return Err(error),
        };
        let (directory, created) = match settled {
            Ok((directory, created)) => (Ok(directory), Ok(created)),
            Err(lost) => {
                let error = lost.error();
                #[cfg(debug_assertions)]
                crate::record_test_event("SYQ_TEST_LOST_DESTINATION", format_args!("{error:#}"))?;
                (Err(lost), Err(error))
            }
        };
        let _ = awaited.directory.set(directory);
        created
    }

    #[cfg(any(target_os = "linux", test))]
    fn mutation_permit(&self, path: &RelativePath) -> Result<directory_gate::Turn> {
        let (parents, _) = path.leaf()?;
        Ok(self.turn_among(parents, false))
    }

    /// Whether changes to all directories beneath this root wait for each
    /// other (`TypeFacts::one_tree`). Subvolumes have trees of their own but
    /// are counted in. With another filesystem mounted beneath, which can be
    /// slow, they are not made to wait for it.
    pub fn one_tree(&self) -> bool {
        #[cfg(target_os = "linux")]
        return *self.one_tree.get_or_init(|| {
            use crate::fs_caps::{has_mounts_beneath, mounts_here};
            self.type_facts().one_tree && !has_mounts_beneath(&self.directory, &mounts_here())
        });
        #[cfg(not(target_os = "linux"))]
        false
    }

    /// Take a turn among those who change the same directory, or any directory
    /// beneath roots on this device if they are all in one tree.
    #[cfg(any(target_os = "linux", test))]
    fn turn_among(&self, parents: &[u8], network: bool) -> directory_gate::Turn {
        #[cfg(target_os = "linux")]
        if self.one_tree() {
            let tree = RootIdentity {
                ino: 0,
                ..self.identity
            };
            return directory_gate::turn(tree, b"", false);
        }
        directory_gate::turn(self.identity, parents, network)
    }

    /// Whether replacing files beneath this root is bounded per filesystem.
    /// XFS frees inodes per allocation group and replaced files faster with
    /// every worker; the bound would cost it up to a fifth. On a network
    /// filesystem each replacement waits a round trip, so that the bound would
    /// keep most directories idle. Every other filesystem is bounded: the
    /// collapse it prevents on ext4 costs more than double, and no other
    /// measured filesystem lost anything to it.
    #[cfg(any(target_os = "linux", test))]
    fn bounds_replacement(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.type_facts().bounds_replacement && !self.on_network_file_system()
        }
        #[cfg(not(target_os = "linux"))]
        false
    }

    /// What the root's filesystem type implies, read once; a failed read
    /// is answered as an unknown type and tried again next time.
    #[cfg(target_os = "linux")]
    fn type_facts(&self) -> &'static crate::fs_caps::TypeFacts {
        if let Some(facts) = self.type_facts.get() {
            return facts;
        }
        match crate::fs_caps::file_system_of(&self.directory) {
            Ok(file_system) => self.type_facts.get_or_init(|| file_system.facts()),
            Err(_) => &crate::fs_caps::UNKNOWN_TYPE,
        }
    }

    /// Whether a read lease on `file`, on device `dev`, shows every write
    /// to it (`fsops::leases_show_writers`). On the root's own device, where
    /// the root's type does not trust leases, the answer is no without
    /// asking the filesystem, which on NFS is a request to the server. Only
    /// that conservative answer is taken from the root: a file with its
    /// device number can be on an overlay (see `type_facts`), so a yes is
    /// asked of the file's own filesystem.
    #[cfg(target_os = "linux")]
    pub fn leases_show_writers_on(&self, dev: u64, file: &File) -> bool {
        if dev == self.identity.dev && !crate::fs_caps::leases_trusted(self.type_facts()) {
            return false;
        }
        crate::fs_caps::leases_show_writers(file)
    }

    /// `FileSystem::may_understate_sizes` for a file on device `dev` beneath
    /// this root, where anything can be mounted.
    pub fn may_understate_sizes_on(&self, dev: u64) -> bool {
        #[cfg(target_os = "linux")]
        let may = self.type_facts().may_understate_sizes();
        #[cfg(not(target_os = "linux"))]
        let may = crate::fs_caps::file_system_of(&self.directory)
            .map_or(true, |file_system| file_system.may_understate_sizes());
        may || dev != self.identity.dev
    }

    #[cfg(target_os = "linux")]
    pub fn on_nfs(&self) -> bool {
        self.type_facts().magic == libc::NFS_SUPER_MAGIC as u32
    }

    #[cfg(all(any(test, feature = "test-hooks"), target_os = "linux"))]
    pub fn assume_nfs_for_test(&self) {
        self.type_facts
            .set(crate::fs_caps::type_facts(libc::NFS_SUPER_MAGIC as u32))
            .unwrap();
    }

    /// Whether this root lies on a network filesystem, where each operation
    /// waits a round trip.
    pub fn on_network_file_system(&self) -> bool {
        *self.network.get_or_init(|| {
            crate::fs_traits::on_network_file_system(&self.directory, self.identity.dev)
        })
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub fn assume_network_file_system_for_test(&self) {
        let _ = self.network.set(true);
    }

    /// Whether closing a descriptor of a file on device `dev` beneath this
    /// root may report a write error (see `TypeFacts::quiet_close`). Only
    /// the root's own device can be known to report none: the root's open
    /// directory keeps that filesystem mounted and its device number its
    /// own, so what was read once holds for as long as the root does. A
    /// filesystem mounted beneath the root can be replaced by another that
    /// is given the same number, so a file there always may. A file an
    /// overlay shows with the root's device number (see `type_facts`) is
    /// written through the root's filesystem, whose `flush` is the only
    /// one the overlay calls. After the first, a lookup is one atomic load.
    pub fn close_reports_writes_on(&self, dev: u64) -> bool {
        dev != self.identity.dev || !*self.quiet_close.get_or_init(|| self.close_is_quiet())
    }

    /// Whether a file on device `dev` beneath this root that was made without
    /// a name can get one without a wait (see `TypeFacts::names_soon`). As
    /// for closing one, only the root's own device can be known to.
    #[cfg(target_os = "linux")]
    pub fn names_soon_on(&self, dev: u64) -> bool {
        dev == self.identity.dev && self.type_facts().names_soon
    }

    /// Whether a close on the root's filesystem reports no write error.
    /// Other systems have no filesystem known for it (macOS decides its
    /// own check from the file's filesystem).
    fn close_is_quiet(&self) -> bool {
        // A test that fails the check of a file's writes, or stands in for
        // an unknown filesystem, has the check made.
        #[cfg(debug_assertions)]
        if [
            "SYQ_TEST_FAIL_WRITER_CLOSE",
            "SYQ_TEST_FAIL_FIRST_CLOSE",
            "SYQ_TEST_CONSERVATIVE_FILESYSTEM",
        ]
        .iter()
        .any(|name| std::env::var_os(name).is_some())
        {
            return false;
        }
        #[cfg(target_os = "linux")]
        {
            self.type_facts().quiet_close
        }
        #[cfg(not(target_os = "linux"))]
        false
    }

    /// Stand in for a filesystem whose close does or does not report write
    /// errors, before anything asks.
    #[cfg(all(any(test, feature = "test-hooks"), target_os = "linux"))]
    pub fn assume_quiet_close_for_test(&self, quiet: bool) {
        self.quiet_close.set(quiet).unwrap();
    }

    /// What syq relies on the filesystem `directory`, on device `dev`, is
    /// on for (see `fsops::Profile`): the verified capabilities of a known
    /// filesystem type, or the conservative profile for any other. Cached
    /// per device, with what the filesystem has refused since: on the
    /// root's device a lookup is one atomic load. A profile read through
    /// `directory` is kept only under the device `directory` is on, so a
    /// caller that names another device cannot give it this one's.
    pub fn profile_on(&self, dev: u64, directory: &File) -> crate::fs_caps::Profile {
        #[cfg(any(test, feature = "test-hooks"))]
        if let Some(profile) = *self.test_profile.lock().unwrap() {
            return profile;
        }
        if dev == self.identity.dev {
            let bits = self.root_profile.load(Ordering::Relaxed);
            if bits & PROFILE_KNOWN != 0 {
                return crate::fs_caps::Profile::from_bits(bits as u8);
            }
            let read = crate::fs_caps::profile(&self.directory);
            let known = PROFILE_KNOWN | u16::from(read.to_bits());
            return match self.root_profile.compare_exchange(
                bits,
                known,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => read,
                Err(current) => crate::fs_caps::Profile::from_bits(current as u8),
            };
        }
        if let Some(profile) = self.known_profile(dev) {
            return profile;
        }
        let read = crate::fs_caps::profile(directory);
        if crate::cached_device(directory) != Some(dev) {
            return read;
        }
        *self
            .other_profiles
            .lock()
            .unwrap()
            .entry(dev)
            .or_insert(read)
    }

    /// The profile of device `dev` when it needs no file on that device to
    /// read it: the root's own, or one already read.
    pub fn known_profile(&self, dev: u64) -> Option<crate::fs_caps::Profile> {
        #[cfg(any(test, feature = "test-hooks"))]
        if let Some(profile) = *self.test_profile.lock().unwrap() {
            return Some(profile);
        }
        if dev == self.identity.dev {
            return Some(self.profile());
        }
        self.other_profiles.lock().unwrap().get(&dev).copied()
    }

    /// Whether the filesystem `file`, on device `dev`, is on reports link
    /// counts and inode numbers that checks can rely on
    /// (`link_counts_trusted`), read through `file` itself: below the root
    /// another filesystem can be mounted.
    pub fn link_counts_trusted_on(&self, dev: u64, file: &File) -> bool {
        self.profile_on(dev, file).link_counts_trusted
    }

    /// The profile of the root's own filesystem.
    pub fn profile(&self) -> crate::fs_caps::Profile {
        self.profile_on(self.identity.dev, &self.directory)
    }

    /// Whether the root's filesystem reports link counts and inode numbers
    /// that checks can rely on. Where it does not, a check that needs to
    /// know a file has no other names must assume it may have some. A file
    /// below the root is judged by its own filesystem
    /// (`link_counts_trusted_on`).
    pub fn link_counts_trusted(&self) -> bool {
        self.profile().link_counts_trusted
    }

    /// Whether a file on device `dev`, read through `file`, can be renamed
    /// to a new name atomically without replacing anything.
    pub fn renames_without_replacing_on(&self, dev: u64, file: &File) -> bool {
        self.profile_on(dev, file).atomic_no_replace_rename
    }

    /// Whether a new name (`publish_new_staged`) for a file on device `dev`,
    /// read through `file`, is published by a hard link here: where the
    /// filesystem has links but no no-replace rename, as NFS.
    pub fn links_new_names_on(&self, dev: u64, file: &File) -> bool {
        let profile = self.profile_on(dev, file);
        !profile.atomic_no_replace_rename && profile.hard_links
    }

    /// Ask now whether this process may read and write `file`, as a hard
    /// link to it will. Linux checks that for the link while it holds the
    /// target directory locked, and an NFS client asks its server unless the
    /// answer is cached: asked here, on the thread that wrote the file, the
    /// answer is cached by then. A failure is left for the link to report.
    pub fn prepare_link_from(file: &File) {
        #[cfg(target_os = "linux")]
        if let Ok(path) = CString::new(crate::sys::proc_fd_path(file)) {
            // SAFETY: the path is a NUL-terminated string that outlives the call.
            unsafe {
                libc::faccessat(
                    libc::AT_FDCWD,
                    path.as_ptr(),
                    libc::R_OK | libc::W_OK,
                    libc::AT_EACCESS,
                );
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = file;
    }

    /// How many names this thread published by checking that they were
    /// absent and then renaming, since it last asked.
    #[cfg(all(any(test, feature = "test-hooks"), target_os = "linux"))]
    pub fn take_checked_renames_for_test() -> usize {
        publication::CHECKED_RENAMES.replace(0)
    }

    /// Stand in for a filesystem whose links fail with `error`, on this
    /// thread.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn fail_links_for_test(error: Option<i32>) {
        publication::LINK_ERROR.set(error);
    }

    /// Stand in for a filesystem with `profile`.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn assume_profile_for_test(&self, profile: crate::fs_caps::Profile) {
        *self.test_profile.lock().unwrap() = Some(profile);
    }

    /// Remember that the filesystem `directory` is on refused an operation
    /// its profile allowed (see `fsops::record_refusal`), here and for other
    /// roots on that filesystem. Refusals are rare, so finding the device
    /// here costs a system call that lookups do not.
    fn record_refusal(&self, directory: &File, refusal: crate::fs_caps::Refusal) {
        #[cfg(any(test, feature = "test-hooks"))]
        if let Some(profile) = self.test_profile.lock().unwrap().as_mut() {
            *profile = profile.without(refusal);
            return;
        }
        crate::fs_caps::record_refusal(directory, refusal);
        let Ok(dev) = directory.metadata().map(|metadata| metadata.dev()) else {
            return;
        };
        if dev == self.identity.dev {
            let _ = self
                .root_profile
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |bits| {
                    (bits & PROFILE_KNOWN != 0).then(|| {
                        PROFILE_KNOWN
                            | u16::from(
                                crate::fs_caps::Profile::from_bits(bits as u8)
                                    .without(refusal)
                                    .to_bits(),
                            )
                    })
                });
        } else if let Some(profile) = self.other_profiles.lock().unwrap().get_mut(&dev) {
            *profile = profile.without(refusal);
        }
    }

    /// Give `from` the name `to`, in `directory`, without replacing anything
    /// there, by the steps `profile`, that of `directory`'s filesystem,
    /// allows; see `publication::move_without_replacing`.
    fn move_without_replacing(
        &self,
        profile: &mut crate::fs_caps::Profile,
        directory: &File,
        placement: &publication::Placement<'_>,
    ) -> io::Result<publication::Moved> {
        publication::move_without_replacing(profile, placement, &|refusal| {
            self.record_refusal(directory, refusal)
        })
    }

    /// Like `move_without_replacing`, also removing `from`'s own name after
    /// a link: for names only this publication uses.
    fn move_own_name_without_replacing(
        &self,
        profile: &mut crate::fs_caps::Profile,
        directory: &File,
        placement: &publication::Placement<'_>,
    ) -> io::Result<()> {
        if self.move_without_replacing(profile, directory, placement)? == publication::Moved::Linked
        {
            unlink_at(placement.from_directory, placement.from, 0)?;
        }
        Ok(())
    }

    /// Exchange two names atomically where `profile`, that of `directory`'s
    /// filesystem, says it can. Returns false, having changed nothing, where
    /// it cannot. A filesystem that refuses the call anyway, as OpenZFS
    /// before 2.2 does, is remembered, so later replacements there go
    /// straight to the fallback.
    fn exchange(
        &self,
        profile: &mut crate::fs_caps::Profile,
        directory: &File,
        old_parent: RawFd,
        old_name: &CStr,
        new_parent: RawFd,
        new_name: &CStr,
    ) -> io::Result<bool> {
        if !profile.exchange {
            return Ok(false);
        }
        let exchanged = match publication::simulated_refusal() {
            Some(error) => Err(error),
            None => rename_exchange(old_parent, old_name, new_parent, new_name),
        };
        match exchanged {
            Ok(()) => Ok(true),
            Err(error) if publication::rename_flag_unsupported(&error) => {
                *profile = profile.without(crate::fs_caps::Refusal::Exchange);
                self.record_refusal(directory, crate::fs_caps::Refusal::Exchange);
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    /// Whether to set the times of symlinks in `directory`, on device `dev`:
    /// only where the call is known to set the link itself. An SFTP server
    /// behind SSHFS follows the link and sets the target's times, or fails
    /// when the target does not exist.
    pub fn sets_symlink_times(&self, directory: &File, dev: u64) -> bool {
        self.profile_on(dev, directory).symlink_times
    }

    /// Whether the directory `name` directly beneath this root lies on a
    /// network filesystem: this root's own, or another one mounted there, as
    /// on the target of an exact placement. A missing entry would be created
    /// on this root's filesystem.
    pub fn entry_on_network_file_system(&self, name: &[u8]) -> bool {
        if self.on_network_file_system() {
            return true;
        }
        let Ok(relative) = RelativePath::new(name) else {
            return false;
        };
        let Ok(metadata) = self.metadata(&relative) else {
            return false;
        };
        if !metadata.is_dir()
            || (metadata.dev == self.identity.dev
                && !crate::fs_traits::network_directory_named_for_test())
        {
            return false;
        }
        self.open_directory(&relative).is_ok_and(|directory| {
            crate::fs_traits::on_network_file_system(&directory, metadata.dev)
        })
    }

    /// Wait to replace files beneath this root, where its filesystem needs
    /// that. Take it before a directory turn, and only around publication.
    pub fn replacement_turn(&self) -> ReplacementTurn {
        ReplacementTurn {
            #[cfg(any(target_os = "linux", test))]
            _permit: self
                .bounds_replacement()
                .then(|| directory_gate::replacement(self.identity.dev)),
        }
    }

    /// Take a turn changing the directory that holds `path`, for a caller
    /// about to create or publish several of its entries. Release it before
    /// writing file data: other contenders for the directory wait meanwhile.
    pub fn mutation_turn(&self, path: &RelativePath) -> Result<MutationTurn> {
        let (_parents, _) = path.leaf()?;
        Ok(MutationTurn {
            #[cfg(any(target_os = "linux", test))]
            _turn: self.turn_among(_parents, self.on_network_file_system()),
        })
    }

    /// Whether new files beneath this root may be staged in a directory of
    /// their own and linked from there, to spare their directory a change that
    /// waits a round trip: on network filesystems that have hard links, but
    /// for those with `TypeFacts::stages_beside`.
    #[cfg(target_os = "linux")]
    pub fn stages_apart(&self) -> bool {
        self.on_network_file_system()
            && !self.type_facts().stages_beside
            && self
                .profile_on(self.identity.dev, &self.directory)
                .hard_links
    }

    /// Limit batches only on the root's own APFS volume. Check a nested
    /// parent once per batch in case it is on another mount. This lookup
    /// only affects scheduling. Creation and publication still resolve and
    /// validate their own paths.
    #[cfg(target_os = "macos")]
    pub fn apfs_batch_gate(&self, path: &RelativePath) -> Option<Arc<directory_gate::Gate>> {
        let dev = self.identity.dev;
        if !self.parent_is_apfs(dev, &self.directory).ok()? {
            return None;
        }
        let (parents, _) = path.leaf().ok()?;
        if !parents.is_empty() {
            let parent = self.resolve_parent(path).ok()?;
            if parent.directory.metadata().ok()?.dev() != dev {
                return None;
            }
        }
        Some(directory_gate::apfs_gate(dev))
    }

    pub fn identity(&self) -> RootIdentity {
        self.identity
    }

    /// Open the root or a descendant directory without following any
    /// descendant symlink.
    pub fn open_directory(&self, path: &RelativePath) -> Result<File> {
        self.nearest_to_existing(&path.bytes)
            .and_then(|(start, rest)| Ok(open_directory_components(start, rest)?))
            .with_context(|| format!("open confined directory {}", path.label()))
    }

    /// Open a directory by its root-relative name and require that it is still
    /// the entry previously observed by a caller such as the tree scanner.
    pub fn open_directory_verified(
        &self,
        path: &RelativePath,
        expected: RootMetadata,
    ) -> Result<File> {
        let directory = self.open_directory(path)?;
        require_metadata_identity(
            expected,
            root_metadata_from_std(&directory.metadata()?)?,
            "confined directory",
        )?;
        Ok(directory)
    }

    /// Open an observed child relative to an already-open parent. This lets a
    /// bounded scanner carry authority forward without rewalking from the
    /// root, while the identity check rejects a rename/replacement race.
    pub fn open_child_directory_verified(
        &self,
        parent: &File,
        name: &[u8],
        expected: RootMetadata,
    ) -> Result<File> {
        let directory = open_directory_at(parent, &PathBuffer::new().entry(name)?)
            .context("open confined child directory")?;
        require_metadata_identity(
            expected,
            root_metadata_from_std(&directory.metadata()?)?,
            "confined child directory",
        )?;
        Ok(directory)
    }

    pub fn open_regular_read(&self, path: &RelativePath) -> Result<File> {
        self.open_regular(path, libc::O_RDONLY, false)
    }

    /// The same, with `held` as for `open_metadata_held`, and with the file's metadata.
    pub fn open_regular_read_held(
        &self,
        path: &RelativePath,
        held: &mut Option<HeldParent>,
    ) -> Result<(File, std::fs::Metadata)> {
        let (parent, leaf) = self.hold_parent(path, held)?;
        let (parent, leaf) = (parent.directory.as_raw_fd(), component_cstring(leaf));
        let file = open_at(parent, &leaf, libc::O_RDONLY | UNKNOWN_LEAF, 0)
            .with_context(|| format!("open confined regular file {}", path.label()))?;
        verify_regular(file, path, libc::O_RDONLY)
    }

    /// The same, with the metadata read through the file once it is open.
    pub fn open_regular_read_known(
        &self,
        path: &RelativePath,
    ) -> Result<(File, std::fs::Metadata)> {
        self.open_regular_known(path, libc::O_RDONLY)
    }

    /// Open an existing regular file for mutation. Truncation occurs only after
    /// the opened descriptor has been verified as a regular file.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn open_regular_write(&self, path: &RelativePath, truncate: bool) -> Result<File> {
        self.open_regular(path, libc::O_WRONLY, truncate)
    }

    pub fn open_regular_read_write(&self, path: &RelativePath) -> Result<File> {
        self.open_regular(path, libc::O_RDWR, false)
    }

    /// The same, with the metadata read through the file once it is open.
    pub fn open_regular_read_write_known(
        &self,
        path: &RelativePath,
    ) -> Result<(File, std::fs::Metadata)> {
        self.open_regular_known(path, libc::O_RDWR)
    }

    /// Open only a directory, including one whose search permission its
    /// owner is about to restore. The empty path already has a pinned handle.
    pub fn open_directory_for_metadata(&self, path: &RelativePath) -> Result<File> {
        #[cfg(target_os = "macos")]
        if !path.is_empty() && self.opened_at(path)?.is_none() {
            // O_SEARCH would require search permission on the leaf itself.
            return self.open_leaf(
                path,
                libc::O_EVTONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0,
            );
        }
        self.open_directory(path)
    }

    pub fn open_metadata(&self, path: &RelativePath) -> Result<File> {
        if let Some(directory) = self.opened_at(path)? {
            return directory
                .try_clone()
                .context("duplicate confined directory metadata handle");
        }
        if path.is_empty() {
            // The root is already selected and pinned. Reopening it through
            // "." requires search permission, including when this handle is
            // needed to add that permission to an owned directory.
            return self
                .directory
                .try_clone()
                .context("duplicate confined root metadata handle");
        }
        self.resolve_parent(path)?
            .open_metadata()
            .with_context(|| format!("open confined metadata handle {}", path.label()))
    }

    /// `open_metadata`, with `held` keeping the last parent open for the next
    /// name in the same directory.
    pub fn open_metadata_held(
        &self,
        path: &RelativePath,
        held: &mut Option<HeldParent>,
    ) -> Result<File> {
        if path.is_empty() || self.opened_at(path)?.is_some() {
            return self.open_metadata(path);
        }
        let (parents, leaf) = path.leaf()?;
        let directory = if parents.is_empty() {
            &self.directory
        } else {
            &self.hold_parent(path, held)?.0.directory
        };
        open_metadata_at(directory, &PathBuffer::new().relative(leaf))
            .with_context(|| format!("open confined metadata handle {}", path.label()))
    }

    /// Look at `path` itself without opening it, with `held` as for
    /// `open_metadata_held`.
    pub fn metadata_held(
        &self,
        path: &RelativePath,
        held: &mut Option<HeldParent>,
    ) -> Result<RootMetadata> {
        let (parent, leaf) = self.hold_parent(path, held)?;
        metadata_at(
            parent.directory.as_raw_fd(),
            &PathBuffer::new().relative(leaf),
        )
        .with_context(|| format!("stat confined path {}", path.label()))
    }

    /// Whether `held` keeps open the directory that `path` is in.
    pub fn holds_parent(&self, path: &RelativePath, held: &Option<HeldParent>) -> Result<bool> {
        let (parents, _) = path.leaf()?;
        let holds = |held: &HeldParent| held.root == self.instance && held.components == parents;
        Ok(held.as_ref().is_some_and(holds))
    }

    /// The directory `path` is in, which `held` keeps open for the next name
    /// in it.
    pub fn held_parent<'a>(
        &self,
        path: &RelativePath,
        held: &'a mut Option<HeldParent>,
    ) -> Result<&'a mut HeldParent> {
        Ok(self.hold_parent(path, held)?.0)
    }

    // The Linux syscall resolves the parent and opens the leaf under the same
    // no-symlink restrictions, without allocating a temporary parent fd. Keep
    // the descriptor walk for unsupported syscalls and paths it cannot handle
    // (for example, paths longer than a single syscall accepts).
    fn open_leaf(&self, path: &RelativePath, flags: libc::c_int, mode: u32) -> Result<File> {
        #[cfg(all(any(test, feature = "test-hooks"), target_os = "linux"))]
        self.check_test_name_limit(path)?;
        path.leaf()?;
        if let Some(directory) = self.opened_at(path)? {
            return open_at(directory.as_raw_fd(), c".", flags, mode).map_err(Into::into);
        }
        #[cfg(target_os = "linux")]
        {
            let (start, rest) = self.nearest(&path.bytes)?;
            match open_components_openat2(start, rest, flags, mode) {
                Ok(file) => return Ok(file),
                Err(error) if expected_open_failure(&error) => return Err(error.into()),
                Err(_) => {}
            }
        }
        let parent = self.resolve_parent(path)?;
        open_at(parent.directory.as_raw_fd(), &parent.leaf, flags, mode).map_err(Into::into)
    }

    fn open_regular(
        &self,
        path: &RelativePath,
        access: libc::c_int,
        truncate: bool,
    ) -> Result<File> {
        let (file, _) = self.open_regular_known(path, access)?;
        if truncate {
            file.set_len(0)
                .with_context(|| format!("truncate confined file {}", path.label()))?;
        }
        Ok(file)
    }

    fn open_regular_known(
        &self,
        path: &RelativePath,
        access: libc::c_int,
    ) -> Result<(File, std::fs::Metadata)> {
        let file = self
            .open_leaf(path, access | UNKNOWN_LEAF, 0)
            .with_context(|| format!("open confined regular file {}", path.label()))?;
        verify_regular(file, path, access)
    }

    /// Create a new regular leaf. Existing leaves of every type are refused.
    /// Special permission bits require the explicit metadata operations.
    pub fn create_file(&self, path: &RelativePath, mode: u32) -> Result<File> {
        self.create_file_with_access(path, mode, libc::O_RDWR)
    }

    /// Create a new regular leaf for a writer that never reads it back. An
    /// NFS server can answer a read-write open with a delegation, which the
    /// client must return before the file is renamed into place.
    pub fn create_write_only_file(&self, path: &RelativePath, mode: u32) -> Result<File> {
        self.create_file_with_access(path, mode, libc::O_WRONLY)
    }

    /// Open a leaf for a writer that never reads it back, creating it when
    /// absent, and read its metadata before anything is written to it. An
    /// existing leaf is opened rather than refused, so the caller decides
    /// from the metadata whether the file is one it may write to. The open
    /// follows no symlink and cannot block on a FIFO. Creating without
    /// `O_EXCL` spares an NFS client the SETATTR that follows an exclusive
    /// create there, and reading the metadata at once costs it nothing.
    pub fn open_or_create_write_only_file(
        &self,
        path: &RelativePath,
        mode: u32,
    ) -> Result<(File, std::fs::Metadata)> {
        self.open_or_create_file_with_access(path, mode, libc::O_WRONLY)
    }

    /// `open_or_create_write_only_file`, read-write.
    pub fn open_or_create_file(
        &self,
        path: &RelativePath,
        mode: u32,
    ) -> Result<(File, std::fs::Metadata)> {
        self.open_or_create_file_with_access(path, mode, libc::O_RDWR)
    }

    fn open_or_create_file_with_access(
        &self,
        path: &RelativePath,
        mode: u32,
        access: libc::c_int,
    ) -> Result<(File, std::fs::Metadata)> {
        #[cfg(any(target_os = "linux", test))]
        let permit = self.mutation_permit(path)?;
        let file = self
            .open_leaf(
                path,
                access
                    | libc::O_CREAT
                    | libc::O_NOFOLLOW
                    | libc::O_NONBLOCK
                    | libc::O_NOCTTY
                    | libc::O_CLOEXEC,
                mode & 0o777,
            )
            .with_context(|| format!("create confined file {}", path.label()))?;
        #[cfg(any(target_os = "linux", test))]
        drop(permit);
        let metadata = file.metadata()?;
        clear_nonblocking_after_open(&file, access, &path.bytes)
            .with_context(|| format!("normalize confined file flags for {}", path.label()))?;
        Ok((file, metadata))
    }

    fn create_file_with_access(
        &self,
        path: &RelativePath,
        mode: u32,
        access: libc::c_int,
    ) -> Result<File> {
        #[cfg(any(target_os = "linux", test))]
        let permit = self.mutation_permit(path)?;
        // O_CREAT | O_EXCL either creates a new regular file or fails. Unlike
        // opening an existing leaf, this cannot open a FIFO/device or follow a
        // raced symlink, so no nonblocking flag or file-type check is needed.
        let file = self
            .open_leaf(
                path,
                access
                    | libc::O_CREAT
                    | libc::O_EXCL
                    | libc::O_NOFOLLOW
                    | libc::O_NOCTTY
                    | libc::O_CLOEXEC,
                mode & 0o777,
            )
            .with_context(|| format!("create confined file {}", path.label()))?;
        #[cfg(any(target_os = "linux", test))]
        drop(permit);
        Ok(file)
    }

    /// Create an ACL-copy sidecar without ever exposing a readable file through
    /// an inherited ACL. Clearing an ACL after file creation would leave a window
    /// in which another account could open it and retain access to later writes.
    #[cfg(target_os = "macos")]
    pub fn create_private_file(&self, path: &RelativePath) -> Result<File> {
        let parent = self.resolve_parent(path)?;
        match metadata_at(parent.directory.as_raw_fd(), &parent.leaf) {
            Ok(_) => return Err(io::Error::from(io::ErrorKind::AlreadyExists).into()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let temporary = create_temporary(&parent, |fd, name| {
            retry_zero(|| unsafe { libc::mkdirat(fd, name.as_ptr(), 0o700) })
        })?;
        let leaf = c"data";
        let mut held_directory = None;
        let result = (|| -> Result<File> {
            // Event-only access lets the owner repair an empty directory even
            // when umask removed search permission. Descendant creation below
            // still requires search access after its permissions are restored.
            let directory = open_at(
                parent.directory.as_raw_fd(),
                &temporary,
                libc::O_EVTONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0,
            )?;
            let metadata = directory.metadata()?;
            anyhow::ensure!(
                metadata.uid() == unsafe { libc::geteuid() },
                "staging directory owner changed"
            );
            held_directory = Some(directory);
            let directory = held_directory.as_ref().unwrap();
            // Preserve the destination parent's setgid inheritance.
            let mode = 0o700 | (metadata.mode() & 0o2000);
            crate::inode_metadata::make_staging_private(directory, mode)?;
            anyhow::ensure!(
                directory.metadata()?.mode() & 0o777 == 0o700
                    && crate::inode_metadata::staging_acl_is_empty(directory)?,
                "filesystem cannot make an ACL staging directory private"
            );
            // No file exists until the directory is private. Holding a directory
            // fd from before the ACL change does not bypass child search checks.
            let file = open_at(
                directory.as_raw_fd(),
                leaf,
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )?;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            // Published without replacing, by the steps the filesystem's
            // profile allows: RENAME_EXCL only on volume types where tests
            // show it working.
            let mut profile = self.profile_on(metadata.dev(), directory);
            self.move_own_name_without_replacing(
                &mut profile,
                &parent.directory,
                &publication::Placement {
                    from_directory: directory.as_raw_fd(),
                    from: leaf,
                    to_directory: parent.directory.as_raw_fd(),
                    to: &parent.leaf,
                    link: publication::Link::Staged,
                    descriptor: None,
                },
            )?;
            Ok(file)
        })();
        let cleanup = (|| -> Result<()> {
            if result.is_err() {
                if let Some(directory) = held_directory.as_ref() {
                    match unlink_at(directory.as_raw_fd(), leaf, 0) {
                        Ok(()) => {}
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Err(error) => return Err(error).context("remove unpublished ACL stage"),
                    }
                }
            }
            unlink_at(parent.directory.as_raw_fd(), &temporary, libc::AT_REMOVEDIR)
                .context("remove private ACL staging directory")
        })();
        match (result, cleanup) {
            (Err(error), Err(cleanup)) => {
                Err(error.context(format!("ACL staging cleanup failed: {cleanup:#}")))
            }
            (Ok(_), Err(error)) | (Err(error), Ok(())) => Err(error),
            (Ok(file), Ok(())) => Ok(file),
        }
    }

    /// Clone data into a new private sidecar, removing copied xattrs and user
    /// flags to match byte-copy metadata behavior.
    /// The private directory hides the source mode until it has been normalized.
    #[cfg(all(target_os = "macos", any(test, feature = "test-hooks")))]
    pub fn clone_file(
        &self,
        source: &File,
        source_metadata: &std::fs::Metadata,
        path: &RelativePath,
        size: u64,
    ) -> Result<CopyLocalOutcome> {
        Ok(
            match self.clone_file_open(source, source_metadata, path, size)? {
                Some(_) => CopyLocalOutcome::Copied,
                None => CopyLocalOutcome::Unsupported,
            },
        )
    }

    /// Whether `parent` (on `dev`) lies on APFS, caching only the root's own
    /// pinned filesystem so a remounted descendant cannot reuse a stale answer.
    #[cfg(target_os = "macos")]
    fn parent_is_apfs(&self, dev: u64, parent: &File) -> io::Result<bool> {
        if dev == self.identity.dev {
            if let Some(&cached) = self.root_is_apfs.get() {
                return Ok(cached);
            }
            let apfs = filesystem_is(&self.directory, b"apfs")?;
            return Ok(*self.root_is_apfs.get_or_init(|| apfs));
        }
        filesystem_is(parent, b"apfs")
    }

    /// The same, returning the clone published at `path`, opened for reading
    /// and writing; None when the file is not cloned.
    #[cfg(target_os = "macos")]
    pub fn clone_file_open(
        &self,
        source: &File,
        source_metadata: &std::fs::Metadata,
        path: &RelativePath,
        size: u64,
    ) -> Result<Option<File>> {
        self.clone_file_open_cached(source, source_metadata, path, size, None)
    }

    /// Like [`Self::clone_file_open`], optionally reusing a verified private `0700`
    /// staging directory parked in `cache` for the same `(dev, ino)` parent.
    /// The caller must flush `cache` before finalizing directories or ending
    /// the copy so deferred `rmdir` failures stay visible.
    #[cfg(target_os = "macos")]
    pub fn clone_file_open_cached(
        &self,
        source: &File,
        source_metadata: &std::fs::Metadata,
        path: &RelativePath,
        size: u64,
        cache: Option<&CloneStagingCache>,
    ) -> Result<Option<File>> {
        if !clone_flags_can_be_removed(source_metadata) {
            return Ok(None);
        }
        let fallback = |error: anyhow::Error| {
            if crate::output::debug() {
                crate::output::diagnostic!(
                    "syq: clone {} unavailable; using byte copying: {error:#}",
                    path.label()
                );
            }
            Ok(None)
        };
        let parent = match self.resolve_parent(path) {
            Ok(parent) => parent,
            Err(error) => return fallback(error),
        };
        // Reuse the held parent for the partial check and clone publication.
        // RENAME_EXCL below also protects a partial created after this check.
        match metadata_at(parent.directory.as_raw_fd(), &parent.leaf) {
            Ok(_) => return Ok(None),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return fallback(error.into()),
        }
        // Inspect the actual destination parent: a descendant mount can differ
        // from the root, and a device number can be reused after a remount.
        let parent_metadata = match parent.directory.metadata() {
            Ok(metadata) => metadata,
            Err(error) => return fallback(error.into()),
        };
        let parent_dev = parent_metadata.dev();
        let parent_ino = parent_metadata.ino();
        if source_metadata.dev() != parent_dev {
            return Ok(None);
        }
        // Reject non-APFS destinations before inspecting ACLs or staging data.
        let supported = match self.parent_is_apfs(parent_dev, &parent.directory) {
            Ok(supported) => supported,
            Err(error) => {
                return fallback(anyhow::Error::new(error).context("inspect clone filesystem"));
            }
        };
        #[cfg(debug_assertions)]
        let supported =
            supported && std::env::var_os("SYQ_TEST_CLONE_UNSUPPORTED_VOLUME").is_none();
        if !supported {
            return Ok(None);
        }
        // An extra staging directory must not change destination ACL inheritance.
        match clone_directory_has_no_inheritable_acl(&parent.directory) {
            Ok(true) => {}
            Ok(false) => {
                if let Some(evicted) = cache.and_then(|c| c.take_if_parent(parent_dev, parent_ino))
                {
                    remove_verified_clone_staging_dir(&evicted)?;
                }
                return Ok(None);
            }
            Err(error) => return fallback(error),
        }
        let euid = unsafe { libc::geteuid() };
        let mut reused: Option<CloneStagingDir> = None;
        if let Some(cache) = cache {
            let (matched, other_parent) = cache.take_for_parent(parent_dev, parent_ino);
            if let Some(stale) = other_parent {
                // Evict before creating another staging directory so each
                // connection holds at most one directory and its two FDs.
                remove_verified_clone_staging_dir(&stale)?;
            }
            if let Some(slot) = matched {
                // The descriptor pins the inode, but it may have been renamed
                // out of this parent. Check the name before using the descriptor.
                match metadata_at(parent.directory.as_raw_fd(), &slot.name) {
                    Ok(meta) if (meta.dev, meta.ino) == (slot.dev, slot.ino) => {
                        if !meta.is_dir()
                            || meta.uid != euid
                            || meta.gid != parent_metadata.gid()
                            || meta.mode & 0o7777 != slot.private_mode
                            || meta.nlink < 2
                            || !crate::inode_metadata::staging_acl_is_empty(&slot.directory)
                                .unwrap_or(false)
                        {
                            remove_verified_clone_staging_dir(&slot)?;
                            return Ok(None);
                        }
                        reused = Some(slot);
                    }
                    // Replaced or already gone. Allocate a fresh directory.
                    Ok(_) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => {
                        remove_verified_clone_staging_dir(&slot)?;
                        return fallback(
                            anyhow::Error::new(error).context("verify private clone directory"),
                        );
                    }
                }
            }
        }
        let mut temporary: Option<CString> = None;
        let leaf = c"data";
        let mut fresh_directory: Option<(File, u64, u64, u32)> = None;
        let mut created_leaf = false;
        let create_and_verify_fresh = |temporary: &mut Option<CString>,
                                       fresh_directory: &mut Option<(File, u64, u64, u32)>|
         -> Result<bool> {
            let name = create_temporary(&parent, |fd, name| {
                #[cfg(debug_assertions)]
                fail_clone_for_test("SYQ_TEST_CLONE_MKDIR_ERROR")?;
                retry_zero(|| unsafe { libc::mkdirat(fd, name.as_ptr(), 0o700) })
            })
            .context("create private clone directory")?;
            *temporary = Some(name);
            #[cfg(debug_assertions)]
            fail_clone_for_test("SYQ_TEST_FAIL_CLONE_AFTER_MKDIR")
                .context("test clone directory failure")?;
            // Open with search access, then restore owner permissions on the
            // empty directory when umask cleared any. If umask also removed
            // search access, opening can fail; cleanup below still removes it
            // before byte copying begins.
            let directory = open_directory_at(&parent.directory, temporary.as_ref().unwrap())
                .context("open private clone directory")?;
            let metadata = directory.metadata()?;
            if metadata.uid() != euid {
                return Ok(false);
            }
            // Preserve inherited setgid while keeping group/other bits zero.
            let private_mode = 0o700 | (metadata.mode() as libc::mode_t & 0o2000);
            let expected_mode = u32::from(private_mode);
            #[cfg(debug_assertions)]
            let force_chmod = std::env::var_os("SYQ_TEST_CLONE_PUBLIC_DIRECTORY").is_some();
            #[cfg(not(debug_assertions))]
            let force_chmod = false;
            if force_chmod || metadata.mode() & 0o7777 != expected_mode {
                retry_zero(|| unsafe { libc::fchmod(directory.as_raw_fd(), private_mode) })
                    .context("set private clone directory permissions")?;
                #[cfg(debug_assertions)]
                make_clone_directory_public_for_test(&directory)?;
                if directory.metadata()?.mode() & 0o7777 != expected_mode {
                    // Some filesystems synthesize permissions. Fall back without
                    // putting source data into a directory we cannot keep private.
                    return Ok(false);
                }
            }
            *fresh_directory = Some((directory, metadata.dev(), metadata.ino(), expected_mode));
            Ok(true)
        };
        let result = (|| -> Result<Option<File>> {
            if reused.is_none() && !create_and_verify_fresh(&mut temporary, &mut fresh_directory)? {
                return Ok(None);
            }
            // CLONE_NOOWNERCOPY from <sys/clonefile.h>; libc exposes the
            // function but not this constant. Do not request source ACLs.
            const CLONE_NOOWNERCOPY: u32 = 0x0002;
            #[cfg(debug_assertions)]
            record_clone_attempt_for_test().context("clone local file")?;
            let clone_into = |dir_fd: RawFd| unsafe {
                libc::fclonefileat(source.as_raw_fd(), dir_fd, leaf.as_ptr(), CLONE_NOOWNERCOPY)
            };
            let directory_fd = reused
                .as_ref()
                .map(|slot| slot.directory.as_raw_fd())
                .unwrap_or_else(|| fresh_directory.as_ref().unwrap().0.as_raw_fd());
            if clone_into(directory_fd) != 0 {
                let error = io::Error::last_os_error();
                // APFS keeps `st_nlink == 2` on an open directory descriptor
                // even after `rmdir`, so a concurrently removed parked
                // directory surfaces here as `ENOENT`. Retry once with a fresh
                // staging directory.
                if reused.is_some()
                    && matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ESTALE))
                {
                    let _ = reused.take();
                    if !create_and_verify_fresh(&mut temporary, &mut fresh_directory)? {
                        return Ok(None);
                    }
                    let fresh_fd = fresh_directory.as_ref().unwrap().0.as_raw_fd();
                    if clone_into(fresh_fd) != 0 {
                        return Err(io::Error::last_os_error()).context("clone local file");
                    }
                } else {
                    // The device/filesystem probe established volume eligibility.
                    // Even an unsupported errno here may describe just this inode;
                    // it must not disable cloning for other files on the volume.
                    return Err(error).context("clone local file");
                }
            }
            let directory = reused
                .as_ref()
                .map(|slot| &slot.directory)
                .unwrap_or_else(|| &fresh_directory.as_ref().unwrap().0);
            created_leaf = true;
            // Clear inherited flags before chmod or opening another descriptor:
            // descriptor pressure must not leave an immutable, undeletable clone.
            // The private directory and fixed leaf keep this operation confined.
            clear_clone_flags_at(directory, leaf)?;
            retry_zero(|| unsafe {
                libc::fchmodat(
                    directory.as_raw_fd(),
                    leaf.as_ptr(),
                    0o600,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            })
            .context("set private clone permissions")?;
            let file = open_clone_for_copy(directory, leaf).context("open normalized clone")?;
            if !strip_clone_xattrs(&file)? {
                return Ok(None);
            }
            if file.metadata()?.len() != size {
                // Streaming and the final source re-stat handle concurrent
                // growth/shrinkage using the same retry policy as other copies.
                return Ok(None);
            }
            #[cfg(debug_assertions)]
            fail_clone_for_test("SYQ_TEST_FAIL_CLONE_AFTER_CREATE")
                .context("test clone failure")?;
            retry_zero(|| unsafe { libc::futimens(file.as_raw_fd(), std::ptr::null()) })?;
            // Do not replace an existing resumable partial, including one that
            // appeared after the caller checked. Both directory fds stay pinned.
            // RENAME_EXCL is called directly, not through the filesystem's
            // profile: clones are staged only on APFS (checked above), where
            // tests show it working.
            let published = unsafe {
                libc::renameatx_np(
                    directory.as_raw_fd(),
                    leaf.as_ptr(),
                    parent.directory.as_raw_fd(),
                    parent.leaf.as_ptr(),
                    libc::RENAME_EXCL,
                )
            };
            if published != 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::AlreadyExists {
                    return Ok(None);
                }
                return Err(error).context("stage cloned local file");
            }
            Ok(Some(file))
        })();
        // Only park an empty, verified staging directory after a successful
        // publication; any fallback or error cleans up immediately.
        if let (Ok(Some(file)), Some(cache)) = (&result, cache) {
            let _ = file;
            let to_park = if let Some(slot) = reused.take() {
                Some(slot)
            } else if let Some((directory, dev, ino, private_mode)) = fresh_directory.take() {
                let parent_fd = match parent.directory {
                    DirectoryHandle::Owned(ref owned) => owned.try_clone().ok(),
                    DirectoryHandle::Borrowed(_) => self.directory.try_clone().ok(),
                };
                if let Some(parent_file) = parent_fd {
                    Some(CloneStagingDir {
                        parent: parent_file,
                        parent_dev,
                        parent_ino,
                        name: temporary
                            .take()
                            .expect("fresh clone staging directory name"),
                        directory,
                        dev,
                        ino,
                        private_mode,
                    })
                } else {
                    fresh_directory = Some((directory, dev, ino, private_mode));
                    None
                }
            } else {
                None
            };
            if let Some(slot) = to_park {
                if let Some(displaced) = cache.park(slot) {
                    remove_verified_clone_staging_dir(&displaced)?;
                }
                return result;
            }
        }
        let cleanup = (|| -> Result<()> {
            if created_leaf && !matches!(result, Ok(Some(_))) {
                let dir_fd = reused
                    .as_ref()
                    .map(|slot| slot.directory.as_raw_fd())
                    .or_else(|| fresh_directory.as_ref().map(|(dir, ..)| dir.as_raw_fd()));
                if let Some(dir_fd) = dir_fd {
                    match unlink_at(dir_fd, leaf, 0) {
                        Ok(()) => {}
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Err(error) => return Err(error).context("remove unpublished clone"),
                    }
                }
            }
            if let Some(slot) = reused.as_ref() {
                return remove_verified_clone_staging_dir(slot);
            }
            let Some(temporary) = temporary.as_ref() else {
                return Ok(());
            };
            // Also runs when opening or checking the new directory failed.
            // rmdir cannot traverse a replacement or delete its contents.
            #[cfg(debug_assertions)]
            fail_clone_for_test("SYQ_TEST_FAIL_CLONE_RMDIR")
                .context("test clone staging rmdir failure")?;
            if let Some((_, dev, ino, _)) = fresh_directory.as_ref() {
                remove_verified_clone_dir_at(parent.directory.as_raw_fd(), temporary, *dev, *ino)?;
            } else {
                unlink_at(parent.directory.as_raw_fd(), temporary, libc::AT_REMOVEDIR)
                    .context("remove private clone directory")?;
            }
            #[cfg(debug_assertions)]
            fail_clone_for_test("SYQ_TEST_FAIL_CLONE_CLEANUP")
                .context("test clone cleanup failure")?;
            Ok(())
        })();
        match (result, cleanup) {
            (Err(copy_error), Err(cleanup_error)) => {
                let original = format!("{copy_error:#}");
                Err(copy_error.context(format!(
                    "{original}; additionally, clone cleanup failed: {cleanup_error:#}"
                )))
            }
            // Publication here only names the resumable partial, not the final
            // destination. Keep cleanup failure visible; rerunning verifies and
            // finishes that partial through the ordinary resume path.
            (Ok(_), Err(cleanup_error)) => Err(cleanup_error),
            // Cloning is optional, but falling back is safe only once its
            // unpublished data and private directory have been removed.
            (Err(copy_error), Ok(())) => fallback(copy_error),
            (Ok(outcome), Ok(())) => Ok(outcome),
        }
    }

    /// Create exactly one directory. Parents must already exist and be real
    /// directories beneath this root.
    pub fn create_directory(&self, path: &RelativePath, mode: u32) -> Result<()> {
        if self
            .awaited
            .iter()
            .any(|awaited| awaited.path == path.bytes)
        {
            // Its parents are for the caller to create.
            drop(self.resolve_parent(path)?);
            let created = self
                .open_awaited(&path.bytes, &mut |_| mode)
                .with_context(|| format!("create confined directory {}", path.label()))?;
            return if created {
                Ok(())
            } else {
                Err(io::Error::from(io::ErrorKind::AlreadyExists))
                    .with_context(|| format!("create confined directory {}", path.label()))
            };
        }
        self.resolve_parent(path)?
            .create_directory(mode)
            .with_context(|| format!("create confined directory {}", path.label()))
    }

    /// `create_directory` and its missing parents, and open that very
    /// directory.
    pub fn create_open_directory(&self, path: &RelativePath, mode: u32) -> Result<File> {
        let parent = self.resolve_parent_creating_with(path, &mut |_| mode, true)?;
        let create = || -> Result<File> {
            parent.create_directory(mode)?;
            let directory = open_directory_at(parent.directory(), &parent.leaf)?;
            check_created_directory(parent.directory(), &directory)?;
            Ok(directory)
        };
        create().with_context(|| format!("create confined directory {}", path.label()))
    }

    /// Create any missing parents of `path`, walking only through real
    /// directories retained beneath this root. Concurrent creators are
    /// accepted only when the resulting component opens as a directory.
    pub fn create_missing_parents(&self, path: &RelativePath, mode: u32) -> Result<()> {
        self.resolve_parent_creating(path, mode).map(drop)
    }

    /// The same, asking `mode_for` for each missing parent's creation mode
    /// just before creating it. It receives that parent's path beneath this
    /// root, with components joined by `/`.
    pub fn create_missing_parents_with(
        &self,
        path: &RelativePath,
        mode_for: &mut dyn FnMut(&[u8]) -> u32,
    ) -> Result<()> {
        self.resolve_parent_creating_with(path, mode_for, false)
            .map(drop)
    }

    /// Keep the parent opened while creating missing ancestors so the caller
    /// can create the leaf without resolving and opening that parent again.
    pub fn resolve_parent_creating(
        &self,
        path: &RelativePath,
        mode: u32,
    ) -> Result<ResolvedParent<'_>> {
        self.resolve_parent_creating_with(path, &mut |_| mode, false)
    }

    /// With `check`, each directory created here must be the one opened.
    fn resolve_parent_creating_with(
        &self,
        path: &RelativePath,
        mode_for: &mut dyn FnMut(&[u8]) -> u32,
        check: bool,
    ) -> Result<ResolvedParent<'_>> {
        let (parents, leaf) = path.leaf()?;
        if parents.is_empty() {
            return self.resolve_parent(path);
        }
        #[cfg(all(any(test, feature = "test-hooks"), target_os = "linux"))]
        self.check_test_name_limit(path)?;
        self.open_awaited(parents, mode_for)
            .with_context(|| format!("create confined parent for {}", path.label()))?;
        let (start, rest) = self.nearest(parents)?;
        let directory = match open_directory_components_fast(start, rest) {
            Ok(directory) => directory,
            Err(_) => {
                create_components(start, parents, rest, mode_for, check, &mut false)
                    .with_context(|| format!("resolve confined parent for {}", path.label()))?
                    .0
            }
        };
        Ok(ResolvedParent {
            directory: DirectoryHandle::Owned(directory),
            leaf: component_cstring(leaf),
        })
    }

    pub fn metadata(&self, path: &RelativePath) -> Result<RootMetadata> {
        if path.is_empty() {
            return root_metadata_from_std(&self.directory.metadata()?);
        }
        let opened = self
            .opened_at(path)
            .with_context(|| format!("stat confined path {}", path.label()))?;
        if let Some(directory) = opened {
            return root_metadata_from_std(&directory.metadata()?);
        }
        let parent = self.resolve_parent(path)?;
        metadata_at(parent.directory.as_raw_fd(), &parent.leaf)
            .with_context(|| format!("stat confined path {}", path.label()))
    }

    /// Inspect a name relative to an already-open directory without following
    /// a symlink in that name.
    pub fn metadata_in_directory(&self, directory: &File, name: &[u8]) -> Result<RootMetadata> {
        metadata_at(directory.as_raw_fd(), &PathBuffer::new().entry(name)?)
            .context("stat confined directory entry")
    }

    /// Open a name relative to an already-open directory to read its metadata,
    /// whatever its type, without following a symlink in that name.
    pub fn open_metadata_in_directory(&self, directory: &File, name: &[u8]) -> Result<File> {
        open_metadata_at(directory, &PathBuffer::new().entry(name)?)
            .context("open confined directory entry")
    }

    /// The mode a regular file published at `path` takes when the receiver
    /// chooses it, before its set-ID bits are judged
    /// (`fsops::receiver_mode`): a regular file there keeps its mode, and
    /// is returned too, and a new one gets `proposed` limited as creating it
    /// would limit it, by its directory's default ACL or else the umask.
    /// `held` keeps the last parent open for the next name in the same
    /// directory.
    pub fn receiver_file_mode(
        &self,
        path: &RelativePath,
        proposed: u32,
        held: &mut Option<HeldParent>,
    ) -> Result<(u32, Option<RootMetadata>)> {
        let (parent, leaf) = self.hold_parent(path, held)?;
        match metadata_at(
            parent.directory.as_raw_fd(),
            &PathBuffer::new().relative(leaf),
        ) {
            Ok(metadata) if metadata.is_file() => Ok((metadata.mode & 0o7777, Some(metadata))),
            Ok(_) => Ok((parent.creation_mode(proposed)?, None)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                Ok((parent.creation_mode(proposed)?, None))
            }
            Err(error) => {
                Err(error).with_context(|| format!("stat confined path {}", path.label()))
            }
        }
    }

    /// The directory `path` is in.
    pub fn parent_directory(&self, path: &RelativePath) -> Result<File> {
        self.open_parent(path)
    }

    /// The permission bits a file created at `path` may have: its
    /// directory's default ACL's, when it has one, and otherwise those the
    /// umask leaves.
    pub fn creation_permissions(&self, path: &RelativePath) -> Result<u32> {
        crate::inode_metadata::default_permissions(&self.open_parent(path)?)
    }

    fn open_parent(&self, path: &RelativePath) -> Result<File> {
        let (parents, _) = path.leaf()?;
        self.nearest_to_existing(parents)
            .and_then(|(start, rest)| Ok(open_directory_components(start, rest)?))
            .with_context(|| format!("resolve confined parent for {}", path.label()))
    }

    fn hold_parent<'a, 'p>(
        &self,
        path: &'p RelativePath,
        held: &'a mut Option<HeldParent>,
    ) -> Result<(&'a mut HeldParent, &'p [u8])> {
        let (parents, leaf) = path.leaf()?;
        if !self.holds_parent(path, held)? {
            // One open parent at a time, whatever the number of threads.
            *held = None;
            *held = Some(HeldParent {
                root: self.instance,
                components: parents.to_vec(),
                directory: self.open_parent(path)?,
                permitted: None,
                metadata: None,
                inherited: None,
            });
        }
        Ok((held.as_mut().expect("the parent was just held"), leaf))
    }

    pub fn metadata_optional(&self, path: &RelativePath) -> Result<Option<RootMetadata>> {
        match self.opened_at(path) {
            Ok(None) if !path.is_empty() => {}
            Err(error)
                if error
                    .downcast_ref::<io::Error>()
                    .is_some_and(|error| error.kind() == io::ErrorKind::NotFound) =>
            {
                return Ok(None)
            }
            _ => return self.metadata(path).map(Some),
        }
        let parent = self.resolve_parent(path)?;
        match metadata_at(parent.directory.as_raw_fd(), &parent.leaf) {
            Ok(metadata) => Ok(Some(metadata)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => {
                Err(error).with_context(|| format!("stat confined path {}", path.label()))
            }
        }
    }

    /// List raw names from an opened descendant directory. The fdopendir walk
    /// owns a duplicate descriptor and never reconstructs a pathname.
    pub fn read_directory(&self, path: &RelativePath) -> Result<Vec<Vec<u8>>> {
        let directory = self.open_directory(path)?;
        self.read_open_directory(&directory)
            .with_context(|| format!("read confined directory {}", path.label()))
    }

    /// Visit raw names under an opened descendant directory, excluding
    /// `.` and `..`. A read error can follow any number of visits.
    pub fn visit_directory_names(
        &self,
        path: &RelativePath,
        visit: impl FnMut(&[u8]),
    ) -> Result<()> {
        let directory = self.open_directory(path)?;
        let readable =
            reopen_readable_directory(&directory).context("open readable confined directory")?;
        crate::sys::visit_directory_names(readable, visit)
            .with_context(|| format!("read confined directory {}", path.label()))
    }

    /// List raw names from a directory already retained by the caller. The
    /// stream gets its own open-file description, so retries and concurrent
    /// scans never share a directory offset.
    pub fn read_open_directory(&self, directory: &File) -> Result<Vec<Vec<u8>>> {
        // dup()/try_clone() would share the directory open-file-description
        // offset. Reopen `.` so concurrent scans and retries each start with
        // an independent readable stream, including when the authority is an
        // O_PATH/O_SEARCH descriptor.
        let readable =
            reopen_readable_directory(directory).context("open readable confined directory")?;
        directory_names(readable).context("read confined directory")
    }

    /// List entries from a retained directory with optional file-type hints
    /// (`getdents64` `d_type` on Linux, `ATTR_CMN_OBJTYPE` on macOS) and, on
    /// macOS, bulk non-directory metadata via `getattrlistbulk(2)`. Falls back
    /// to a fresh readable descriptor with `readdir(3)` when bulk attributes
    /// are unsupported or incomplete.
    pub fn read_open_directory_entries(&self, directory: &File) -> Result<Vec<RootDirectoryEntry>> {
        let readable =
            reopen_readable_directory(directory).context("open readable confined directory")?;
        #[cfg(target_os = "macos")]
        {
            if let Some(entries) =
                read_directory_bulk(&readable).context("read confined directory")?
            {
                return Ok(entries
                    .into_iter()
                    .map(RootDirectoryEntry::from_sys)
                    .collect());
            }
            // Never mix getattrlistbulk(2) and readdir(3) on one open directory fd.
            drop(readable);
            let readable =
                reopen_readable_directory(directory).context("open readable confined directory")?;
            Ok(directory_entries(readable)
                .context("read confined directory")?
                .into_iter()
                .map(RootDirectoryEntry::from_sys)
                .collect())
        }
        #[cfg(not(target_os = "macos"))]
        Ok(directory_entries(readable)
            .context("read confined directory")?
            .into_iter()
            .map(RootDirectoryEntry::from_sys)
            .collect())
    }

    /// Start what `read_open_directory_entries` does, and stop after about
    /// `most` entries, for `finish_listing` to read the rest.
    pub fn start_listing(&self, directory: &File, most: usize) -> Result<Listing> {
        let mut entries = Vec::new();
        let readable =
            reopen_readable_directory(directory).context("open readable confined directory")?;
        let more = add_directory_entries(&readable, most, &mut entries)
            .context("read confined directory")?;
        let rest = match more {
            Some(true) => Rest::Following(readable),
            Some(false) => Rest::Nothing,
            None => {
                // Never mix two ways to read on one open directory.
                drop(readable);
                let readable = reopen_readable_directory(directory)
                    .context("open readable confined directory")?;
                let whole =
                    directory_entries_up_to(readable, most).context("read confined directory")?;
                let rest = match whole {
                    Some(_) => Rest::Nothing,
                    None => Rest::Everything(
                        directory
                            .try_clone()
                            .context("retain confined directory for its listing")?,
                    ),
                };
                entries = whole.unwrap_or_default();
                rest
            }
        };
        let entries = entries.into_iter().map(RootDirectoryEntry::from_sys);
        Ok(Listing {
            entries: entries.collect(),
            rest,
        })
    }

    /// Every entry of the directory that `listing` was started for.
    pub fn finish_listing(&self, listing: Listing) -> Result<Vec<RootDirectoryEntry>> {
        let mut entries = listing.entries;
        let directory = match listing.rest {
            Rest::Nothing => return Ok(entries),
            Rest::Following(readable) => {
                let mut rest = Vec::new();
                let read = add_directory_entries(&readable, usize::MAX, &mut rest)
                    .context("read confined directory")?;
                if read.is_some() {
                    entries.extend(rest.into_iter().map(RootDirectoryEntry::from_sys));
                    return Ok(entries);
                }
                readable
            }
            Rest::Everything(directory) => directory,
        };
        // Start over with what reads any directory.
        drop(entries);
        let readable =
            reopen_readable_directory(&directory).context("open readable confined directory")?;
        drop(directory);
        let entries = directory_entries(readable).context("read confined directory")?;
        let entries = entries.into_iter().map(RootDirectoryEntry::from_sys);
        Ok(entries.collect())
    }

    /// Whether a retained directory has no entries, reading only as far as
    /// the first.
    pub fn open_directory_is_empty(&self, directory: &File) -> Result<bool> {
        let readable =
            reopen_readable_directory(directory).context("open readable confined directory")?;
        directory_is_empty(readable).context("read confined directory")
    }

    /// Read up to about `limit` entries of a retained directory, keeping
    /// nothing. Return whether the read reached the end of the directory.
    #[cfg(target_os = "linux")]
    pub fn walk_open_directory(&self, directory: &File, limit: usize) -> Result<bool> {
        let readable =
            reopen_readable_directory(directory).context("open readable confined directory")?;
        crate::sys::walk_directory_entries(readable, limit).context("read confined directory")
    }

    /// Start with the common Linux limit, independent of previous failures.
    /// Some filesystems report a conservative limit but accept longer names;
    /// learning a limit must not change a name that already opened successfully.
    pub fn partial_name_max(&self, path: &RelativePath) -> Result<usize> {
        path.leaf()?;
        #[cfg(target_os = "linux")]
        {
            Ok(COMMON_NAME_MAX)
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.name_max_for_parent(path)
        }
    }

    /// Query or reuse the smaller limit only after ENAMETOOLONG. The cache
    /// belongs to this retained root, so separate mount views cannot share it.
    pub fn rejected_partial_name_max(&self, path: &RelativePath) -> Result<usize> {
        #[cfg(target_os = "linux")]
        {
            let (parents, _) = path.leaf()?;
            if let Some(limit) = self
                .partial_name_limits
                .get()
                .and_then(|limits| limits.lock().unwrap().get(parents).copied())
            {
                return Ok(limit);
            }
        }
        let actual = self.name_max_for_parent(path)?;
        #[cfg(target_os = "linux")]
        if actual < COMMON_NAME_MAX {
            let (parents, _) = path.leaf()?;
            let mut limits = self
                .partial_name_limits
                .get_or_init(|| Mutex::new(HashMap::new()))
                .lock()
                .unwrap();
            if limits.len() >= NAME_MAX_CACHE_CAP {
                limits.clear();
            }
            limits.insert(parents.to_vec(), actual);
        }
        Ok(actual)
    }

    #[cfg(all(any(test, feature = "test-hooks"), target_os = "linux"))]
    fn check_test_name_limit(&self, path: &RelativePath) -> Result<()> {
        let limit = self.test_name_limit.load(Ordering::Relaxed);
        if limit != 0
            && path
                .bytes
                .split(|&b| b == b'/')
                .any(|part| part.len() > limit)
        {
            return Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG).into());
        }
        Ok(())
    }

    /// Component limit for a sidecar beside `path`. Missing or non-directory
    /// suffixes are walked back to the nearest existing real directory, never
    /// through a symlink.
    pub fn name_max_for_parent(&self, path: &RelativePath) -> Result<usize> {
        #[cfg(all(any(test, feature = "test-hooks"), target_os = "linux"))]
        {
            self.test_name_queries.fetch_add(1, Ordering::Relaxed);
            let limit = self.test_name_limit.load(Ordering::Relaxed);
            if limit != 0 {
                return Ok(limit);
            }
        }
        static CACHE: OnceLock<Mutex<HashMap<u64, usize>>> = OnceLock::new();
        let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        self.name_max_for_parent_cached(path, cache, &|directory| {
            set_errno(0);
            let limit = unsafe { libc::fpathconf(directory.as_raw_fd(), libc::_PC_NAME_MAX) };
            if limit > 0 {
                return Ok(limit as usize);
            }
            let errno = get_errno();
            if errno == 0 {
                return Ok(COMMON_NAME_MAX);
            }
            Err(io::Error::from_raw_os_error(errno))
                .context("query confined directory component limit")
        })
    }

    fn name_max_for_parent_cached(
        &self,
        path: &RelativePath,
        cache: &Mutex<HashMap<u64, usize>>,
        query: &impl Fn(&File) -> Result<usize>,
    ) -> Result<usize> {
        let (parents, _) = path.leaf()?;
        let mut ancestor = parents;
        loop {
            let candidate = RelativePath {
                bytes: ancestor.to_vec(),
            };
            #[cfg(not(target_os = "macos"))]
            let directory = if candidate.is_empty() {
                Ok(DirectoryHandle::Borrowed(&self.directory))
            } else {
                self.open_directory(&candidate).map(DirectoryHandle::Owned)
            };
            #[cfg(target_os = "macos")]
            let directory = if candidate.is_empty() {
                Ok(DirectoryHandle::Borrowed(&self.directory))
            } else {
                let directory = self.opened_at(&candidate).and_then(|opened| match opened {
                    Some(directory) => directory.try_clone().map_err(anyhow::Error::from),
                    None => self.resolve_parent(&candidate).and_then(|parent| {
                        open_directory_metadata_at(&parent.directory, parent.leaf.as_bytes())
                            .map_err(anyhow::Error::from)
                    }),
                });
                directory.map(DirectoryHandle::Owned)
            };
            match directory {
                Ok(directory) => {
                    // The retained root's device cannot change while its
                    // descriptor is open. Only newly opened descendants need
                    // another stat to identify their filesystem.
                    let device = match &directory {
                        DirectoryHandle::Borrowed(_) => self.identity.dev,
                        DirectoryHandle::Owned(directory) => directory.metadata()?.dev(),
                    };
                    // Serialize the first query too: a batch may resolve in
                    // parallel, and every worker must reuse the first
                    // fpathconf result instead of issuing the same filesystem
                    // round trip concurrently.
                    let mut cache = cache.lock().unwrap();
                    if let Some(limit) = cache.get(&device).copied() {
                        return Ok(limit);
                    }
                    let limit = query(&directory)?;
                    if cache.len() >= NAME_MAX_CACHE_CAP {
                        cache.clear();
                    }
                    cache.insert(device, limit);
                    return Ok(limit);
                }
                Err(error) if absent_or_nondirectory(&error) && !ancestor.is_empty() => {
                    ancestor = split_leaf(ancestor).0;
                }
                Err(error) => return Err(error),
            }
        }
    }

    pub fn read_link(&self, path: &RelativePath) -> Result<Vec<u8>> {
        let parent = self.resolve_parent(path)?;
        self.read_link_in_directory(&parent.directory, parent.leaf.as_bytes())
            .with_context(|| format!("read confined symlink {}", path.label()))
    }

    pub fn read_link_in_directory(&self, directory: &File, name: &[u8]) -> Result<Vec<u8>> {
        let mut path = PathBuffer::new();
        let name = path.entry(name)?;
        let read_into = |buffer: &mut [u8]| loop {
            let result = unsafe {
                libc::readlinkat(
                    directory.as_raw_fd(),
                    name.as_ptr(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                )
            };
            if result >= 0 {
                return Ok(result as usize);
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error).context("read confined directory-entry symlink");
            }
        };

        // A scan can keep many targets at once. For a short link, keep
        // just its bytes. A full buffer may mean the target was truncated.
        let mut short = [0; 256];
        let read = read_into(&mut short)?;
        if read < short.len() {
            return Ok(short[..read].to_vec());
        }

        let mut buffer = vec![0; short.len() * 2];
        loop {
            let read = read_into(&mut buffer)?;
            if read < buffer.len() {
                buffer.truncate(read);
                return Ok(buffer);
            }
            if buffer.len() >= 1024 * 1024 {
                bail!("confined symlink target exceeds size limit");
            }
            buffer.resize(buffer.len() * 2, 0);
        }
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub fn create_symlink(&self, path: &RelativePath, target: &[u8]) -> Result<()> {
        let parent = self.resolve_parent(path)?;
        let target = CString::new(target).context("symlink target contains NUL")?;
        retry_zero(|| unsafe {
            libc::symlinkat(
                target.as_ptr(),
                parent.directory.as_raw_fd(),
                parent.leaf.as_ptr(),
            )
        })
        .with_context(|| format!("create confined symlink {}", path.label()))
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub fn create_node(&self, path: &RelativePath, mode: u32, rdev: u64) -> Result<()> {
        let parent = self.resolve_parent(path)?;
        retry_zero(|| unsafe {
            libc::mknodat(
                parent.directory.as_raw_fd(),
                parent.leaf.as_ptr(),
                mode as libc::mode_t,
                rdev as libc::dev_t,
            )
        })
        .with_context(|| format!("create confined node {}", path.label()))
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub fn replace_symlink(&self, path: &RelativePath, target: &[u8]) -> Result<()> {
        self.publish_symlink(path, target, LeafReplacement::Any, |_, _| Ok(()))
    }

    /// Make the symlink `path` pointing at `target`: created at a temporary
    /// name in its directory, given what `prepare` gives it there through
    /// that directory (`directory`, `name`), and then published as
    /// `replacement` allows. Its metadata is so in place before anyone can
    /// reach it by its name, and nothing is ever applied by that name.
    pub fn publish_symlink(
        &self,
        path: &RelativePath,
        target: &[u8],
        replacement: LeafReplacement,
        prepare: impl FnOnce(&File, &CStr) -> Result<()>,
    ) -> Result<()> {
        self.publish_leaf(
            path,
            MODE_SYMLINK,
            replacement,
            symlink_creator(target)?,
            prepare,
        )
    }

    /// Replace the symlink with the expected (device, inode) as in
    /// [`Self::publish_symlink`], but only if the prepared link has `group`.
    /// Otherwise remove the temporary link and return false.
    pub fn try_replace_symlink_with_group(
        &self,
        path: &RelativePath,
        target: &[u8],
        expected: (u64, u64),
        group: u32,
        prepare: impl FnOnce(&File, &CStr) -> Result<()>,
    ) -> Result<bool> {
        self.replace_leaf_if_same(
            path,
            expected,
            MODE_SYMLINK,
            symlink_creator(target)?,
            prepare,
            Some(group),
        )
    }

    /// Make the device node, FIFO or socket `path` as `publish_symlink`
    /// makes a symlink.
    pub fn publish_node(
        &self,
        path: &RelativePath,
        mode: u32,
        rdev: u64,
        replacement: LeafReplacement,
        prepare: impl FnOnce(&File, &CStr) -> Result<()>,
    ) -> Result<()> {
        self.publish_leaf(
            path,
            mode & MODE_TYPE_MASK,
            replacement,
            |fd, name| {
                retry_zero(|| unsafe {
                    libc::mknodat(fd, name.as_ptr(), mode as libc::mode_t, rdev as libc::dev_t)
                })
            },
            prepare,
        )
    }

    fn publish_leaf(
        &self,
        path: &RelativePath,
        expected_type: u32,
        replacement: LeafReplacement,
        create: impl Fn(RawFd, &CString) -> io::Result<()>,
        prepare: impl FnOnce(&File, &CStr) -> Result<()>,
    ) -> Result<()> {
        match replacement {
            LeafReplacement::Nothing => self.create_leaf_new(path, create, prepare),
            LeafReplacement::Any => self.replace_entry(path, create, prepare),
            LeafReplacement::Same { dev, ino } => self
                .replace_leaf_if_same(path, (dev, ino), expected_type, create, prepare, None)
                .map(drop),
        }
    }

    /// Publish a new leaf without replacing anything at `path`.
    fn create_leaf_new(
        &self,
        path: &RelativePath,
        create: impl Fn(RawFd, &CString) -> io::Result<()>,
        prepare: impl FnOnce(&File, &CStr) -> Result<()>,
    ) -> Result<()> {
        let parent = self.resolve_parent(path)?;
        let directory = parent.directory.as_raw_fd();
        let temporary = create_temporary(&parent, create)?;
        let result = (|| -> Result<()> {
            prepare(&parent.directory, &temporary)?;
            let created = metadata_at(directory, &temporary)?;
            // The new leaf was created in the parent, on its filesystem.
            let mut profile = self.profile_on(created.dev, &parent.directory);
            let link = publication::Link::new_entry(profile);
            #[cfg(any(target_os = "linux", test))]
            let _permit = self.mutation_permit(path)?;
            self.move_own_name_without_replacing(
                &mut profile,
                &parent.directory,
                &publication::Placement {
                    from_directory: directory,
                    from: &temporary,
                    to_directory: directory,
                    to: &parent.leaf,
                    link,
                    descriptor: None,
                },
            )
            .map_err(|error| {
                // Something holds the name: nothing was published.
                if error.kind() == io::ErrorKind::AlreadyExists {
                    crate::condition_not_met_by(
                        error,
                        format!(
                            "destination {} appeared before no-replace creation",
                            path.label()
                        ),
                    )
                } else {
                    anyhow::Error::new(error)
                        .context(format!("publish new confined path {}", path.label()))
                }
            })
        })();
        if result.is_err() {
            let _ = unlink_at(directory, &temporary, 0);
        }
        result
    }

    fn replace_entry(
        &self,
        path: &RelativePath,
        create: impl Fn(RawFd, &CString) -> io::Result<()>,
        prepare: impl FnOnce(&File, &CStr) -> Result<()>,
    ) -> Result<()> {
        let parent = self.resolve_parent(path)?;
        // Stage the new leaf before touching the old one. renameat refuses
        // a directory at the destination.
        let temporary = create_temporary(&parent, create)?;
        let result = prepare(&parent.directory, &temporary).and_then(|()| {
            retry_zero(|| unsafe {
                libc::renameat(
                    parent.directory.as_raw_fd(),
                    temporary.as_ptr(),
                    parent.directory.as_raw_fd(),
                    parent.leaf.as_ptr(),
                )
            })
            .map_err(|error| {
                if matches!(error.raw_os_error(), Some(libc::EISDIR | libc::ENOTEMPTY)) {
                    anyhow::anyhow!(
                        "cannot replace directory {} with a non-directory",
                        path.label()
                    )
                } else {
                    anyhow::Error::new(error)
                        .context(format!("publish replacement for {}", path.label()))
                }
            })
        });
        if result.is_err() {
            let _ = unlink_at(parent.directory.as_raw_fd(), &temporary, 0);
        }
        result
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub fn replace_symlink_if_same(
        &self,
        path: &RelativePath,
        target: &[u8],
        expected_dev: u64,
        expected_ino: u64,
    ) -> Result<()> {
        self.publish_symlink(
            path,
            target,
            LeafReplacement::Same {
                dev: expected_dev,
                ino: expected_ino,
            },
            |_, _| Ok(()),
        )
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub fn replace_node_if_same(
        &self,
        path: &RelativePath,
        mode: u32,
        rdev: u64,
        expected_dev: u64,
        expected_ino: u64,
    ) -> Result<()> {
        self.publish_node(
            path,
            mode,
            rdev,
            LeafReplacement::Same {
                dev: expected_dev,
                ino: expected_ino,
            },
            |_, _| Ok(()),
        )
    }

    fn replace_leaf_if_same(
        &self,
        path: &RelativePath,
        (expected_dev, expected_ino): (u64, u64),
        expected_type: u32,
        create: impl Fn(RawFd, &CString) -> io::Result<()>,
        prepare: impl FnOnce(&File, &CStr) -> Result<()>,
        only_with_group: Option<u32>,
    ) -> Result<bool> {
        let parent = self.resolve_parent(path)?;
        let before = metadata_at(parent.directory.as_raw_fd(), &parent.leaf)?;
        if before.dev != expected_dev
            || before.ino != expected_ino
            || before.file_type() != expected_type
        {
            bail!(
                "confined destination {} changed before replacement",
                path.label()
            );
        }
        let temporary = create_temporary(&parent, create)?;
        if let Err(error) = prepare(&parent.directory, &temporary) {
            let _ = unlink_at(parent.directory.as_raw_fd(), &temporary, 0);
            return Err(error);
        }
        let replacement = metadata_at(parent.directory.as_raw_fd(), &temporary)?;
        if replacement.file_type() != expected_type || replacement.nlink != 1 {
            let _ = unlink_at(parent.directory.as_raw_fd(), &temporary, 0);
            bail!("confined replacement for {} is not safe", path.label());
        }
        if only_with_group.is_some_and(|group| replacement.gid != group) {
            unlink_at(parent.directory.as_raw_fd(), &temporary, 0)
                .with_context(|| format!("remove unused replacement for {}", path.label()))?;
            return Ok(false);
        }
        #[cfg(any(test, feature = "test-hooks"))]
        run_publication_test_hook(
            self.identity,
            path,
            PublicationTestPoint::BeforeMatchedExchange,
        );
        let directory = parent.directory.as_raw_fd();
        // The replacement was created in the parent, on its filesystem.
        let mut profile = self.profile_on(replacement.dev, &parent.directory);
        if !self
            .exchange(
                &mut profile,
                &parent.directory,
                directory,
                &temporary,
                directory,
                &parent.leaf,
            )
            .inspect_err(|_| {
                let _ = unlink_at(directory, &temporary, 0);
            })
            .with_context(|| format!("atomically replace confined path {}", path.label()))?
        {
            let link = publication::Link::new_entry(profile);
            let aside = self
                .publish_over_moved_aside(
                    &mut profile,
                    path,
                    &parent,
                    (directory, &temporary, link),
                    |entry| {
                        publication::is_expected(entry, expected_dev, expected_ino, expected_type)
                    },
                )
                .inspect_err(|_| {
                    let _ = unlink_at(directory, &temporary, 0);
                })?;
            let published = metadata_at(directory, &parent.leaf)?;
            if profile.link_counts_trusted
                && (published.dev != replacement.dev
                    || published.ino != replacement.ino
                    || published.file_type() != expected_type
                    || published.nlink != 1)
            {
                bail!(
                    "confined replacement for {} changed during replacement; kept the entry it displaced as {}",
                    path.label(),
                    sibling_label(path, &aside)
                );
            }
            unlink_at(directory, &aside, 0)
                .with_context(|| format!("remove replaced confined path {}", path.label()))?;
            return Ok(true);
        }
        #[cfg(any(test, feature = "test-hooks"))]
        run_publication_test_hook(
            self.identity,
            path,
            PublicationTestPoint::AfterMatchedExchange,
        );
        let published = metadata_at(parent.directory.as_raw_fd(), &parent.leaf)?;
        let swapped = metadata_at(parent.directory.as_raw_fd(), &temporary)?;
        if published.dev != replacement.dev
            || published.ino != replacement.ino
            || published.file_type() != expected_type
            || published.nlink != 1
        {
            // The replacement name was raced before the exchange, or another
            // writer has already updated the target. Either way, the target
            // name must not be touched again.
            bail!(
                "confined replacement for {} changed during replacement; kept the entry it displaced as {}",
                path.label(),
                sibling_label(path, &temporary)
            );
        }
        if swapped.dev != expected_dev
            || swapped.ino != expected_ino
            || swapped.file_type() != expected_type
        {
            // Another writer may already have replaced `path` after our
            // exchange. Never mutate that name again: a compensating exchange
            // could remove the later writer's result. Preserve the displaced
            // entry under the temporary recovery name and report the race.
            bail!(
                "confined destination {} changed during replacement; kept the entry it displaced as {}",
                path.label(),
                sibling_label(path, &temporary)
            );
        }
        unlink_at(parent.directory.as_raw_fd(), &temporary, 0)
            .with_context(|| format!("remove replaced confined path {}", path.label()))?;
        Ok(true)
    }

    /// Rename one leaf to another. Both parents are resolved and retained
    /// beneath this root before the atomic rename. Existing destinations follow
    /// ordinary `rename(2)` replacement rules.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn rename(&self, source: &RelativePath, target: &RelativePath) -> Result<()> {
        let source_parent = self.resolve_parent(source)?;
        let target_parent = self.resolve_parent(target)?;
        retry_zero(|| unsafe {
            libc::renameat(
                source_parent.directory.as_raw_fd(),
                source_parent.leaf.as_ptr(),
                target_parent.directory.as_raw_fd(),
                target_parent.leaf.as_ptr(),
            )
        })
        .with_context(|| {
            format!(
                "rename confined path {} to {}",
                source.label(),
                target.label()
            )
        })
    }

    /// Link a representative through a held object, then publish its new name.
    /// This deliberately does not use the single-link staging-file helpers.
    /// `condition` says what the new name may replace: anything but a
    /// directory (`Any`), nothing (`Absent`), or exactly one object
    /// (`Matches`).
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn publish_hardlink(
        &self,
        source: &RelativePath,
        target: &RelativePath,
        identity: (u64, u64),
        condition: crate::TargetCondition,
    ) -> Result<()> {
        self.publish_hardlink_to(source, target, identity, condition, false)
    }

    /// Like `publish_hardlink`. With `identity_relied_on`, a caller has
    /// checked `identity` itself, as a grant that keeps existing files
    /// checks that a link names a file the copy created, so the link is
    /// made only where inode numbers show that `source` is that file.
    pub fn publish_hardlink_to(
        &self,
        source: &RelativePath,
        target: &RelativePath,
        identity: (u64, u64),
        condition: crate::TargetCondition,
        identity_relied_on: bool,
    ) -> Result<()> {
        let file = self.open_metadata(source)?;
        let opened = root_metadata_from_std(&file.metadata()?)?;
        self.publish_open_hardlink(
            (self, source, &file, opened),
            target,
            identity,
            condition,
            identity_relied_on,
        )
    }

    /// `publish_hardlink_to` from an open file, below another root perhaps,
    /// whose metadata have just been read.
    pub fn publish_open_hardlink(
        &self,
        (source_root, source, file, opened): (&Root, &RelativePath, &File, RootMetadata),
        target: &RelativePath,
        identity: (u64, u64),
        condition: crate::TargetCondition,
        identity_relied_on: bool,
    ) -> Result<()> {
        use crate::TargetCondition::{Absent, Any, Matches, MatchesFingerprint};
        let parent = self.resolve_parent(target)?;
        // A hard link names its file on the file's own filesystem, so the
        // profile is that filesystem's, read through the file itself. A
        // link from another filesystem fails with EXDEV, which teaches
        // nothing.
        let mut profile = source_root.profile_on(opened.dev, file);
        // A filesystem without hard links refuses every link with an error
        // that says little (EPERM from Linux FAT, ENOTSUP from macOS FAT and
        // exFAT, EIO from an rclone mount), so the cause is named instead,
        // before any check that only matters where links can be made.
        let unsupported = |cause: &str| {
            anyhow::anyhow!(
                "{} cannot be linked to {}: the destination filesystem {cause}",
                target.label(),
                source.label()
            )
        };
        if !profile.hard_links {
            return Err(unsupported("does not support hard links"));
        }
        if identity_relied_on && !profile.link_counts_trusted {
            bail!(
                "hard link {} cannot be tied to the file it would name on this filesystem, \
                 and the copy keeps existing files",
                target.label()
            );
        }
        // Where names report their own inode numbers (SSHFS, rclone), the
        // representative's name need not show the number its file was
        // published with, so only its type can be checked.
        if !opened.is_file()
            || (profile.link_counts_trusted && (opened.dev, opened.ino) != identity)
        {
            bail!(
                "hardlink representative {} changed before publication",
                source.label()
            );
        }
        // New names go only to a file owned as the files this process
        // creates on its filesystem show, as the copy made or kept it
        // (`fsops::vouch`). Root's representatives are checked against the
        // owner and group they end with as the copy finishes them.
        // A link to another filesystem fails with EXDEV below, whoever owns
        // the file.
        let euid = unsafe { libc::geteuid() };
        if euid != 0
            && Some(opened.uid) != known_created_owner(opened.dev)
            && parent.directory.metadata()?.dev() == opened.dev
            && Some(opened.uid) != created_owner(&parent.directory, opened.dev)
        {
            bail!(
                "hard link {} would give a new name to {}, which the receiving account does not own",
                target.label(),
                source.label()
            );
        }
        let refused = |error: anyhow::Error| {
            let Some(cause) = error
                .chain()
                .find_map(|cause| cause.downcast_ref::<io::Error>())
            else {
                return error;
            };
            if !std::ptr::eq(self, source_root)
                && (publication::links_unsupported(cause)
                    || matches!(
                        cause.raw_os_error(),
                        Some(libc::EXDEV | libc::EMLINK | libc::EPERM | libc::EACCES | libc::EROFS)
                    ))
            {
                error.context(LinkUnavailable)
            } else if publication::links_unsupported(cause) {
                unsupported("does not support hard links")
            } else if cause.raw_os_error() == Some(libc::EIO) && !profile.audited {
                // As for publication (`publication::link_falls_back`), EIO
                // may mean an I/O error or no hard links here.
                unsupported(&format!("may not support hard links: {cause}"))
            } else {
                error
            }
        };
        #[cfg(target_os = "linux")]
        let source_name = CString::new(crate::sys::proc_fd_path(file))?;
        #[cfg(not(target_os = "linux"))]
        let source_parent = source_root.resolve_parent(source)?;
        #[cfg(any(target_os = "linux", test))]
        let _permit = self.mutation_permit(target)?;
        // On Linux the link is made from the descriptor checked above, so a
        // new name needs no temporary: one link to the final name, which the
        // kernel refuses while the name exists. Elsewhere the source is
        // linked by name, and the temporary lets the receiver check what it
        // linked before publishing it.
        #[cfg(target_os = "linux")]
        let link_final_name = || {
            retry_zero(|| unsafe {
                libc::linkat(
                    libc::AT_FDCWD,
                    source_name.as_ptr(),
                    parent.directory.as_raw_fd(),
                    parent.leaf.as_ptr(),
                    libc::AT_SYMLINK_FOLLOW,
                )
            })
        };
        let publishing = || format!("publish hardlink {}", target.label());
        // Most names are new. What has this one is replaced below.
        #[cfg(target_os = "linux")]
        if condition == Any {
            match link_final_name() {
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                linked => return linked.with_context(publishing).map_err(refused),
            }
        }
        let existing = match metadata_at(parent.directory.as_raw_fd(), &parent.leaf) {
            Ok(existing) => Some(existing),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        // A condition found unmet here changed nothing.
        match (condition, existing) {
            (Absent, Some(_)) => {
                return Err(crate::condition_not_met(format!(
                    "hardlink destination {} already exists",
                    target.label()
                )))
            }
            (Matches { dev, ino }, Some(existing))
                if (existing.dev, existing.ino) != (dev, ino) =>
            {
                return Err(crate::condition_not_met(format!(
                    "hardlink destination {} changed before publication",
                    target.label()
                )))
            }
            (Matches { .. }, None) => {
                return Err(crate::condition_not_met(format!(
                    "hardlink destination {} disappeared before publication",
                    target.label()
                )))
            }
            (MatchesFingerprint { .. }, _) => {
                bail!("hardlink publication accepts no fingerprint condition")
            }
            // Two names that seem to be one file are only taken for one
            // where inode numbers can be trusted; elsewhere the link is made.
            (_, Some(existing))
                if profile.link_counts_trusted && (existing.dev, existing.ino) == identity =>
            {
                return Ok(())
            }
            (_, Some(existing)) if existing.is_dir() => {
                bail!("hardlink destination {} is a directory", target.label())
            }
            (Any | Absent | Matches { .. }, _) => {}
        }
        #[cfg(target_os = "linux")]
        if condition == Absent {
            return link_final_name().with_context(publishing).map_err(refused);
        }
        let temporary = create_temporary(&parent, |fd, name| {
            #[cfg(target_os = "linux")]
            let result = retry_zero(|| unsafe {
                libc::linkat(
                    libc::AT_FDCWD,
                    source_name.as_ptr(),
                    fd,
                    name.as_ptr(),
                    libc::AT_SYMLINK_FOLLOW,
                )
            });
            #[cfg(not(target_os = "linux"))]
            let result = retry_zero(|| unsafe {
                libc::linkat(
                    source_parent.directory.as_raw_fd(),
                    source_parent.leaf.as_ptr(),
                    fd,
                    name.as_ptr(),
                    0,
                )
            });
            result
        })
        .map_err(refused)?;
        let directory = parent.directory.as_raw_fd();
        // Set once a matched exchange has displaced the old destination
        // into the temporary name.
        let exchanged = std::cell::Cell::new(false);
        // Set once the temporary name has been renamed to the target.
        let consumed = std::cell::Cell::new(false);
        #[cfg(any(test, feature = "test-hooks"))]
        run_publication_test_hook(
            self.identity,
            target,
            PublicationTestPoint::AfterHardlinkTemporary,
        );
        let result = (|| {
            // On platforms without fd-relative link creation, a raced source
            // name can create a different temporary inode, and anywhere the
            // temporary name can be replaced before it is published. Never
            // publish another file. Where each name of a file reports its
            // own inode number, as on SSHFS, the check cannot be made; on
            // Linux the link was still made from the checked descriptor.
            let linked = metadata_at(directory, &temporary)?;
            if !linked.is_file()
                || (profile.link_counts_trusted && (linked.dev, linked.ino) != identity)
            {
                bail!(
                    "hardlink representative {} changed while linking",
                    source.label()
                );
            }
            match condition {
                // A second link fails rather than replace a name that
                // appeared since the check above.
                Absent => retry_zero(|| unsafe {
                    libc::linkat(
                        directory,
                        temporary.as_ptr(),
                        directory,
                        parent.leaf.as_ptr(),
                        0,
                    )
                })
                .with_context(publishing),
                Matches { dev, ino } => {
                    if !self
                        .exchange(
                            &mut profile,
                            &parent.directory,
                            directory,
                            &temporary,
                            directory,
                            &parent.leaf,
                        )
                        .with_context(publishing)?
                    {
                        let aside = self.publish_over_moved_aside(
                            &mut profile,
                            target,
                            &parent,
                            (directory, &temporary, publication::Link::Entry),
                            |entry| (entry.dev, entry.ino) == (dev, ino),
                        )?;
                        consumed.set(true);
                        return unlink_at(directory, &aside, 0).with_context(|| {
                            format!("remove the entry hardlink {} replaced", target.label())
                        });
                    }
                    exchanged.set(true);
                    let swapped = metadata_at(directory, &temporary)?;
                    if (swapped.dev, swapped.ino) != (dev, ino) {
                        // As for other matched replacements, never touch the
                        // name again: keep what was displaced and report it.
                        bail!(
                            "hardlink destination {} changed during publication",
                            target.label()
                        );
                    }
                    Ok(())
                }
                _ => retry_zero(|| unsafe {
                    libc::renameat(
                        directory,
                        temporary.as_ptr(),
                        directory,
                        parent.leaf.as_ptr(),
                    )
                })
                .with_context(publishing),
            }
        })();
        match (&result, condition) {
            // A rename consumed the temporary name, unless the target was
            // already a link to the same file: then POSIX makes the rename
            // do nothing. That happens only where inode numbers cannot be
            // trusted, as such names are not taken for one file there.
            (Ok(()), Any) if profile.link_counts_trusted || existing.is_none() => {}
            (Ok(()), Any) => {
                let _ = unlink_at(directory, &temporary, 0);
            }
            _ if consumed.get() => {}
            // What an exchange displaced is not ours to remove.
            (Err(_), Matches { dev, ino })
                if exchanged.get()
                    && metadata_at(directory, &temporary)
                        .is_ok_and(|entry| (entry.dev, entry.ino) != (dev, ino)) => {}
            _ => {
                let _ = unlink_at(directory, &temporary, 0);
            }
        }
        result
    }

    /// Atomically publish a staged regular file with ordinary rename
    /// replacement semantics. Both parents are retained before the rename, so
    /// a concurrent ancestor replacement cannot redirect either side. A later
    /// writer may replace this complete file immediately after publication.
    pub fn rename_regular_if_same(
        &self,
        source: &RelativePath,
        target: &RelativePath,
        staged_identity: (u64, u64),
    ) -> Result<()> {
        self.rename_regular_in(source, target, staged_identity, None)
    }

    /// Hold the verified parent of a burst of sibling renames. The handle is
    /// acquired at publication, after all writes and metadata changes.
    pub fn sibling_directory<'a>(&'a self, path: &'a RelativePath) -> Result<SiblingDirectory<'a>> {
        Ok(SiblingDirectory {
            root: self,
            path: path.leaf()?.0,
            directory: self.parent_directory(path)?,
        })
    }

    pub fn rename_regular_in(
        &self,
        source: &RelativePath,
        target: &RelativePath,
        (staged_dev, staged_ino): (u64, u64),
        siblings: Option<&SiblingDirectory<'_>>,
    ) -> Result<()> {
        let (parent, leaf) = source.leaf()?;
        let source_parent = match siblings {
            Some(held) if std::ptr::eq(self, held.root) && parent == held.path => ResolvedParent {
                directory: DirectoryHandle::Borrowed(&held.directory),
                leaf: component_cstring(leaf),
            },
            _ => self.resolve_parent(source)?,
        };
        let target_parent = self.resolve_publish_target(source, &source_parent, target)?;
        let staged = metadata_at(source_parent.directory.as_raw_fd(), &source_parent.leaf)?;
        require_safe_staged_identity(staged, staged_dev, staged_ino, source)?;
        #[cfg(any(target_os = "linux", test))]
        let permit = self.mutation_permit(target)?;
        retry_zero(|| unsafe {
            libc::renameat(
                source_parent.directory.as_raw_fd(),
                source_parent.leaf.as_ptr(),
                target_parent.directory.as_raw_fd(),
                target_parent.leaf.as_ptr(),
            )
        })
        .with_context(|| format!("publish confined path {}", target.label()))?;
        #[cfg(any(target_os = "linux", test))]
        drop(permit);
        #[cfg(any(test, feature = "test-hooks"))]
        run_publication_test_hook(self.identity, target, PublicationTestPoint::AfterAnyRename);
        Ok(())
    }

    /// Publish a staged regular file only if the target name is still absent,
    /// by the first of these the filesystem supports (see
    /// `publication::move_without_replacing`): a no-replace rename, a hard
    /// link and then removal of the staged name, or a check that the name
    /// is absent and then a rename.
    pub fn publish_new_regular(
        &self,
        source: &RelativePath,
        target: &RelativePath,
        staged_identity: (u64, u64),
    ) -> Result<()> {
        match self.publish_new_staged(source, target, staged_identity, None)? {
            Some(link) => self.remove_staged_link(link),
            None => Ok(()),
        }
    }

    /// `publish_new_regular`, leaving the staged name of a file published by
    /// a hard link for `remove_staged_link` once the caller has closed the
    /// file: an NFS client only renames an open file's removed name, and
    /// removes it when the file is closed, with the lookups that takes.
    /// Given the staged file itself (`staged`), a hard link is made from
    /// that descriptor on Linux, so it links exactly that file, and nothing
    /// needs checking after it: the link fails if the name exists.
    pub fn publish_new_staged(
        &self,
        source: &RelativePath,
        target: &RelativePath,
        staged_identity: (u64, u64),
        staged: Option<&File>,
    ) -> Result<Option<StagedLink>> {
        let (staged_dev, staged_ino) = staged_identity;
        let source_parent = self.resolve_parent(source)?;
        let target_parent = self.resolve_publish_target(source, &source_parent, target)?;
        let staged_entry = metadata_at(source_parent.directory.as_raw_fd(), &source_parent.leaf)?;
        require_safe_staged_identity(staged_entry, staged_dev, staged_ino, source)?;
        // A staged file is published by renaming or linking it, which stays
        // on its filesystem.
        let mut profile = self.profile_on(staged_dev, &source_parent.directory);
        #[cfg(target_os = "linux")]
        let descriptor = staged
            .map(|file| CString::new(crate::sys::proc_fd_path(file)))
            .transpose()?;
        #[cfg(not(target_os = "linux"))]
        let descriptor: Option<CString> = {
            let _ = staged;
            None
        };
        #[cfg(any(target_os = "linux", test))]
        let permit = self.mutation_permit(target)?;
        let moved = self
            .move_without_replacing(
                &mut profile,
                &target_parent.directory,
                &publication::Placement {
                    from_directory: source_parent.directory.as_raw_fd(),
                    from: &source_parent.leaf,
                    to_directory: target_parent.directory.as_raw_fd(),
                    to: &target_parent.leaf,
                    link: publication::Link::Staged,
                    descriptor: descriptor.as_deref(),
                },
            )
            .map_err(|error| {
                let message = format!(
                    "publish new confined path {} as {}",
                    source.label(),
                    target.label()
                );
                // Something holds the name: nothing was published.
                if error.kind() == io::ErrorKind::AlreadyExists {
                    crate::condition_not_met_by(error, message)
                } else {
                    anyhow::Error::new(error).context(message)
                }
            })?;
        #[cfg(any(target_os = "linux", test))]
        drop(permit);
        #[cfg(any(test, feature = "test-hooks"))]
        run_publication_test_hook(self.identity, target, PublicationTestPoint::AfterAbsentLink);
        // A link from the staged file's descriptor published that file and
        // no other, and an atomic no-replace rename the staged name checked
        // just before. Otherwise (a link by name, or a check that the name
        // was free and then a rename), where inode numbers can show it, the
        // published name is compared with the staged file; where each name
        // reports its own number and one link, as on SSHFS, it cannot be.
        let by_descriptor = moved == publication::Moved::Linked && descriptor.is_some();
        let atomic_rename =
            moved == publication::Moved::Renamed && profile.atomic_no_replace_rename;
        if profile.link_counts_trusted && !by_descriptor && !atomic_rename {
            let published = metadata_at(target_parent.directory.as_raw_fd(), &target_parent.leaf)?;
            let expected = match moved {
                publication::Moved::Renamed => {
                    is_safe_staged_identity(published, staged_dev, staged_ino)
                }
                publication::Moved::Linked => {
                    is_safe_staged_identity_after_link(published, staged_dev, staged_ino)
                }
            };
            if !expected {
                bail!(
                    "confined staged path {} changed during publication",
                    source.label()
                );
            }
        }
        Ok((moved == publication::Moved::Linked).then(|| StagedLink {
            source: source.clone(),
        }))
    }

    /// Remove the staged name a publication by hard link left
    /// (`publish_new_staged`). The name is this receiver's own, made for
    /// the stage alone, so whatever is there goes without another look:
    /// on NFS that look is a request.
    pub fn remove_staged_link(&self, link: StagedLink) -> Result<()> {
        let StagedLink { source } = link;
        let parent = self.resolve_parent(&source)?;
        #[cfg(any(target_os = "linux", test))]
        let _permit = self.mutation_permit(&source)?;
        match unlink_at(parent.directory.as_raw_fd(), &parent.leaf, 0) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            removed => {
                removed.with_context(|| format!("remove staged confined path {}", source.label()))
            }
        }
    }

    /// Atomically replace exactly one previously observed regular-file inode.
    /// The exchange retains the displaced inode under the staged name long
    /// enough to verify it. After the exchange, mismatch handling never
    /// touches the target name again, so a later writer cannot be rolled back.
    pub fn replace_regular_if_same(
        &self,
        source: &RelativePath,
        target: &RelativePath,
        staged_identity: (u64, u64),
        expected_dev: u64,
        expected_ino: u64,
        expected_ctime: Option<(i64, u32)>,
    ) -> Result<()> {
        let expected = (expected_dev, expected_ino, expected_ctime);
        match self.replace_staged_if_same(source, target, staged_identity, expected)? {
            Some(link) => self.remove_staged_link(link),
            None => Ok(()),
        }
    }

    /// `replace_regular_if_same`, leaving the staged name of a file
    /// published by a hard link for `remove_staged_link`, as
    /// `publish_new_staged` does.
    pub fn replace_staged_if_same(
        &self,
        source: &RelativePath,
        target: &RelativePath,
        staged_identity: (u64, u64),
        (expected_dev, expected_ino, expected_ctime): (u64, u64, Option<(i64, u32)>),
    ) -> Result<Option<StagedLink>> {
        let (staged_dev, staged_ino) = staged_identity;
        let source_parent = self.resolve_parent(source)?;
        let target_parent = self.resolve_publish_target(source, &source_parent, target)?;
        let staged = metadata_at(source_parent.directory.as_raw_fd(), &source_parent.leaf)?;
        require_safe_staged_identity(staged, staged_dev, staged_ino, source)?;
        let before = match metadata_at(target_parent.directory.as_raw_fd(), &target_parent.leaf) {
            Ok(before) => before,
            // Gone: nothing was replaced.
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(crate::condition_not_met(format!(
                    "confined destination {} was removed before publication",
                    target.label()
                )))
            }
            Err(error) => return Err(error.into()),
        };
        let has_expected_identity = |metadata: RootMetadata| {
            metadata.is_file() && metadata.dev == expected_dev && metadata.ino == expected_ino
        };
        if !has_expected_identity(before)
            || !expected_ctime.is_none_or(|(ctime, ctime_nsec)| {
                (before.ctime, before.ctime_nsec) == (ctime, ctime_nsec)
            })
        {
            return Err(crate::condition_not_met(format!(
                "confined destination {} changed before publication",
                target.label()
            )));
        }
        #[cfg(any(test, feature = "test-hooks"))]
        run_publication_test_hook(
            self.identity,
            target,
            PublicationTestPoint::BeforeMatchedExchange,
        );
        let mut profile = self.profile_on(staged_dev, &source_parent.directory);
        #[cfg(any(target_os = "linux", test))]
        let permit = self.mutation_permit(target)?;
        if !self
            .exchange(
                &mut profile,
                &target_parent.directory,
                source_parent.directory.as_raw_fd(),
                &source_parent.leaf,
                target_parent.directory.as_raw_fd(),
                &target_parent.leaf,
            )
            .with_context(|| format!("atomically publish confined path {}", target.label()))?
        {
            let (aside, moved) = self.publish_over_moved_aside_keeping_link(
                &mut profile,
                target,
                &target_parent,
                (
                    source_parent.directory.as_raw_fd(),
                    &source_parent.leaf,
                    publication::Link::Staged,
                ),
                has_expected_identity,
            )?;
            #[cfg(any(target_os = "linux", test))]
            drop(permit);
            #[cfg(any(test, feature = "test-hooks"))]
            run_publication_test_hook(
                self.identity,
                target,
                PublicationTestPoint::AfterMovedAsidePublication,
            );
            // A linked file still has its staged name, so it has two links
            // here; checked before that name goes, as `publish_new_regular`
            // checks. A check that cannot be made counts as failed.
            let linked = moved == publication::Moved::Linked;
            let verified = !profile.link_counts_trusted
                || metadata_at(target_parent.directory.as_raw_fd(), &target_parent.leaf).is_ok_and(
                    |published| {
                        if linked {
                            is_safe_staged_identity_after_link(published, staged_dev, staged_ino)
                        } else {
                            is_safe_staged_identity(published, staged_dev, staged_ino)
                        }
                    },
                );
            if !verified {
                // The staged name is this copy's own, whatever the target
                // name holds now.
                if linked {
                    let _ = unlink_at(source_parent.directory.as_raw_fd(), &source_parent.leaf, 0);
                }
                bail!(
                    "confined staged path {} changed during publication; kept the entry it displaced as {}",
                    source.label(),
                    sibling_label(target, &aside)
                );
            }
            // The replacement is published. A displaced file that cannot be
            // removed stays under its recovery name, as an interrupted
            // replacement leaves one.
            let _ = unlink_at(target_parent.directory.as_raw_fd(), &aside, 0);
            return Ok(linked.then(|| StagedLink {
                source: source.clone(),
            }));
        }
        #[cfg(any(target_os = "linux", test))]
        drop(permit);
        #[cfg(any(test, feature = "test-hooks"))]
        run_publication_test_hook(
            self.identity,
            target,
            PublicationTestPoint::AfterMatchedExchange,
        );
        // A check that cannot be made, as when another program removes the
        // published file first, counts as failed: the staged name must not
        // keep whatever the exchange put there.
        let observed = metadata_at(target_parent.directory.as_raw_fd(), &target_parent.leaf)
            .and_then(|published| {
                let displaced =
                    metadata_at(source_parent.directory.as_raw_fd(), &source_parent.leaf)?;
                Ok((published, displaced))
            });
        let (published, displaced) = match observed {
            Ok(observed) => observed,
            Err(error) => {
                let race = format!(
                    "confined destination {} could not be checked after publication: {error}",
                    target.label()
                );
                return Err(self.keep_displaced(source, &source_parent, race));
            }
        };
        if !is_safe_staged_identity(published, staged_dev, staged_ino) {
            return Err(self.keep_displaced(
                source,
                &source_parent,
                format!(
                    "confined staged path {} changed during publication",
                    source.label()
                ),
            ));
        }
        // The exchange itself may update the displaced inode's ctime. Its
        // dev/inode identity cannot be recycled while the link still exists,
        // so the pre-exchange fingerprint plus this identity check is enough.
        if !has_expected_identity(displaced) {
            // The target may already contain a still-later writer's result.
            // Never exchange it again after publication; keep the displaced
            // entry and report the race.
            return Err(self.keep_displaced(
                source,
                &source_parent,
                format!(
                    "confined destination {} changed during publication",
                    target.label()
                ),
            ));
        }
        // The replacement is published: a displaced file that cannot be
        // removed stays under the staged name, which a later copy's sweep
        // removes.
        #[cfg(any(target_os = "linux", test))]
        let _permit = self.mutation_permit(source)?;
        let _ = unlink_at(source_parent.directory.as_raw_fd(), &source_parent.leaf, 0);
        Ok(None)
    }

    /// After an exchange whose result failed its checks, the staged name
    /// holds whatever was at the target, usually another writer's file. Move
    /// it to a fresh recovery name and return `race` naming where it went.
    ///
    /// The staged name is one a later attempt adopts: a retry, a grouped put
    /// or a resume search reopens a sidecar this account owns and writes the
    /// copy's contents into it, and replaces one it cannot reuse. Writing
    /// into another writer's file shows the copy's data to whoever holds
    /// that file open, and its permissions and ACL would come with it to the
    /// published file; replacing it loses that writer's data. Recovery names
    /// are never adopted, cleaned up by `clean-partials` or pruned.
    fn keep_displaced(
        &self,
        staged: &RelativePath,
        parent: &ResolvedParent<'_>,
        race: String,
    ) -> anyhow::Error {
        #[cfg(any(target_os = "linux", test))]
        let _permit = match self.mutation_permit(staged) {
            Ok(permit) => permit,
            Err(error) => return error.context(race),
        };
        let dev = match parent.directory.metadata() {
            Ok(metadata) => metadata.dev(),
            Err(error) => return anyhow::Error::new(error).context(race),
        };
        let mut profile = self.profile_on(dev, &parent.directory);
        match self.move_to_recovery_name(&mut profile, &parent.directory, &parent.leaf) {
            Ok(Some(name)) => anyhow::anyhow!(
                "{race}; kept the entry it displaced as {}",
                sibling_label(staged, &name)
            ),
            Ok(None) => anyhow::anyhow!(race),
            Err(error) => anyhow::anyhow!(
                "{race}; the entry it displaced is still at {}: {error:#}",
                staged.label()
            ),
        }
    }

    /// Rename the entry `name` in `directory` to a new recovery name beside
    /// it, never replacing anything there. `None` when the name is already
    /// empty. A rename moves exactly the entry at the name, whatever another
    /// writer may do to the name meanwhile; the recovery name is fresh.
    fn move_to_recovery_name(
        &self,
        profile: &mut crate::fs_caps::Profile,
        directory: &File,
        name: &CStr,
    ) -> Result<Option<CString>> {
        for _ in 0..32 {
            let counter = NEXT_SWAP_NAME.fetch_add(1, Ordering::Relaxed);
            let recovery = CString::new(crate::recovery_name(std::process::id(), counter))
                .expect("generated swap name contains no NUL");
            match self.move_without_replacing(
                profile,
                directory,
                &publication::Placement {
                    from_directory: directory.as_raw_fd(),
                    from: name,
                    to_directory: directory.as_raw_fd(),
                    to: &recovery,
                    link: publication::Link::Never,
                    descriptor: None,
                },
            ) {
                Ok(_) => return Ok(Some(recovery)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(error).context("rename it to a recovery name"),
            }
        }
        bail!("could not allocate a recovery name")
    }

    /// Replace the entry at `target` with `replacement` only while that
    /// entry is the one expected, on a filesystem without atomic exchange.
    /// The entry is first moved aside to a fresh recovery name, so that
    /// what is checked is exactly what was moved; `replacement` then takes
    /// the name without replacing whatever may have appeared there since.
    /// Readers briefly find the name missing.
    ///
    /// An unexpected entry is put back, or kept at its recovery name, and
    /// reported, as is the expected one when a new entry took the name
    /// meanwhile. Publishing and putting back never replace what another
    /// writer put at the name wherever the filesystem has an atomic
    /// no-replace rename or hard links; only without both can a name created
    /// in the moment between a check and a rename be replaced. On success
    /// the expected entry is left at the returned recovery name for the
    /// caller to check the publication and remove it.
    ///
    /// `replacement` is its directory, its name, and whether it may be
    /// linked (see `publication::Link`).
    fn publish_over_moved_aside(
        &self,
        profile: &mut crate::fs_caps::Profile,
        target: &RelativePath,
        target_parent: &ResolvedParent<'_>,
        replacement: (RawFd, &CStr, publication::Link),
        expected: impl Fn(RootMetadata) -> bool,
    ) -> Result<CString> {
        let (aside, moved) = self.publish_over_moved_aside_keeping_link(
            profile,
            target,
            target_parent,
            replacement,
            expected,
        )?;
        if moved == publication::Moved::Linked {
            unlink_at(replacement.0, replacement.1, 0).with_context(|| {
                format!(
                    "remove the replacement's own name after publishing {}; kept the entry it displaced as {}",
                    target.label(),
                    sibling_label(target, &aside)
                )
            })?;
        }
        Ok(aside)
    }

    /// `publish_over_moved_aside`, leaving a replacement published by a hard
    /// link under its own name too (`Moved::Linked`), for the caller to
    /// check and remove. A file still open is checked this way: on an NFS
    /// client, removing an open file's name only renames it, and it keeps
    /// its second link until it is closed.
    fn publish_over_moved_aside_keeping_link(
        &self,
        profile: &mut crate::fs_caps::Profile,
        target: &RelativePath,
        target_parent: &ResolvedParent<'_>,
        replacement: (RawFd, &CStr, publication::Link),
        expected: impl Fn(RootMetadata) -> bool,
    ) -> Result<(CString, publication::Moved)> {
        let (replacement_directory, replacement, replacement_link) = replacement;
        let directory = target_parent.directory.as_raw_fd();
        let Some(aside) =
            self.move_to_recovery_name(profile, &target_parent.directory, &target_parent.leaf)?
        else {
            bail!(
                "confined destination {} disappeared before publication",
                target.label()
            );
        };
        #[cfg(any(test, feature = "test-hooks"))]
        run_publication_test_hook(self.identity, target, PublicationTestPoint::AfterMovedAside);
        let kept = |race: &str| {
            anyhow::anyhow!(
                "confined destination {} {race}; kept the entry it displaced as {}",
                target.label(),
                sibling_label(target, &aside)
            )
        };
        let put_back = |profile: &mut crate::fs_caps::Profile,
                        link: publication::Link,
                        race: &str|
         -> anyhow::Error {
            match self.move_own_name_without_replacing(
                profile,
                &target_parent.directory,
                &publication::Placement {
                    from_directory: directory,
                    from: &aside,
                    to_directory: directory,
                    to: &target_parent.leaf,
                    link,
                    descriptor: None,
                },
            ) {
                Ok(()) => anyhow::anyhow!("confined destination {} {race}", target.label()),
                Err(_) => kept(race),
            }
        };
        let displaced = match metadata_at(directory, &aside) {
            Ok(displaced) if expected(displaced) => displaced,
            Ok(displaced) => {
                let link = publication::Link::putting_back(displaced);
                return Err(put_back(profile, link, "changed before publication"));
            }
            Err(error) => {
                let link = publication::Link::Never;
                return Err(put_back(profile, link, "could not be checked").context(error));
            }
        };
        match self.move_without_replacing(
            profile,
            &target_parent.directory,
            &publication::Placement {
                from_directory: replacement_directory,
                from: replacement,
                to_directory: directory,
                to: &target_parent.leaf,
                link: replacement_link,
                descriptor: None,
            },
        ) {
            Ok(moved) => Ok((aside, moved)),
            // A later writer took the name: theirs stays, and so does the
            // entry this replacement was to replace.
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                Err(kept("changed during publication"))
            }
            Err(error) => {
                let link = publication::Link::putting_back(displaced);
                Err(put_back(profile, link, "could not be replaced").context(error))
            }
        }
    }

    fn resolve_publish_target<'a>(
        &'a self,
        source: &RelativePath,
        source_parent: &'a ResolvedParent<'_>,
        target: &RelativePath,
    ) -> Result<ResolvedParent<'a>> {
        let (source_parents, _) = source.leaf()?;
        let (target_parents, target_leaf) = target.leaf()?;
        if source_parents == target_parents {
            Ok(ResolvedParent {
                directory: DirectoryHandle::Borrowed(&source_parent.directory),
                leaf: component_cstring(target_leaf),
            })
        } else {
            self.resolve_parent(target)
        }
    }

    /// A resolved removal parent is owned for a descendant directory, or
    /// borrows this root for one of its direct children. `name` must be one
    /// non-dot component, as `RemovalEntry::new` requires.
    pub fn removal_entry<'a>(
        &'a self,
        parent: Option<&'a File>,
        name: &'a CStr,
    ) -> io::Result<RemovalEntry<'a>> {
        RemovalEntry::new(parent.unwrap_or(&self.directory), name)
    }

    /// Remove `path` if it still names the singly linked regular file
    /// `identity`, and say whether it did. Errors count as not removed.
    pub fn unlink_if_same_regular(&self, path: &RelativePath, identity: (u64, u64)) -> bool {
        let Ok(parent) = self.resolve_parent(path) else {
            return false;
        };
        let directory = parent.directory.as_raw_fd();
        metadata_at(directory, &parent.leaf)
            .is_ok_and(|entry| is_safe_staged_identity(entry, identity.0, identity.1))
            && unlink_at(directory, &parent.leaf, 0).is_ok()
    }

    /// Remove a non-directory leaf. Symlinks are removed themselves, never
    /// followed. Directories are refused by the kernel.
    pub fn unlink(&self, path: &RelativePath) -> Result<()> {
        self.unlink_with_flags(path, 0, "unlink")
    }

    /// Remove one empty directory. Recursive deletion is intentionally not part
    /// of this foundation.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn remove_directory(&self, path: &RelativePath) -> Result<()> {
        self.unlink_with_flags(path, libc::AT_REMOVEDIR, "remove directory")
    }

    fn unlink_with_flags(
        &self,
        path: &RelativePath,
        flags: libc::c_int,
        operation: &str,
    ) -> Result<()> {
        let parent = self.resolve_parent(path)?;
        retry_zero(|| unsafe {
            libc::unlinkat(parent.directory.as_raw_fd(), parent.leaf.as_ptr(), flags)
        })
        .with_context(|| format!("{operation} confined path {}", path.label()))
    }

    pub fn resolve_parent(&self, path: &RelativePath) -> Result<ResolvedParent<'_>> {
        #[cfg(all(any(test, feature = "test-hooks"), target_os = "linux"))]
        self.check_test_name_limit(path)?;
        let (parents, leaf) = path.leaf()?;
        let directory = if parents.is_empty() {
            DirectoryHandle::Borrowed(&self.directory)
        } else {
            DirectoryHandle::Owned(self.open_parent(path)?)
        };
        Ok(ResolvedParent {
            directory,
            leaf: component_cstring(leaf),
        })
    }
}

// A leaf directly under the retained root needs no new descriptor. Borrowing
// keeps that root alive for the operation; descendants still resolve afresh.
/// The staged name of a file published by a hard link, to remove once the
/// file is closed (`Root::remove_staged_link`). It holds nothing open.
#[must_use = "the staged name stays until it is removed"]
pub struct StagedLink {
    source: RelativePath,
}

enum DirectoryHandle<'a> {
    Borrowed(&'a File),
    Owned(File),
}

impl std::ops::Deref for DirectoryHandle<'_> {
    type Target = File;

    fn deref(&self) -> &File {
        match self {
            Self::Borrowed(file) => file,
            Self::Owned(file) => file,
        }
    }
}

/// For a name that may stand for anything: neither follow a symlink nor wait for a FIFO.
const UNKNOWN_LEAF: libc::c_int =
    libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;

/// Check that `file`, opened at `path` as an [`UNKNOWN_LEAF`], is a regular one. Returns it
/// for ordinary use, with its metadata.
fn verify_regular(
    file: File,
    path: &RelativePath,
    access: libc::c_int,
) -> Result<(File, std::fs::Metadata)> {
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        bail!("confined path {} is not a regular file", path.label());
    }
    // Keep O_NONBLOCK cleared even after verifying S_ISREG: filesystems
    // such as Lustre (HSM restore) and FUSE can honor O_NONBLOCK on
    // regular files, and rooted paths can cross mounts onto them.
    clear_nonblocking_after_open(&file, access, &path.bytes)
        .with_context(|| format!("normalize confined file flags for {}", path.label()))?;
    Ok((file, metadata))
}

/// A directory that is kept open between names in it, as by
/// `Root::receiver_file_mode`, with what has been read of it: the permissions
/// its default ACL lets new entries have, its metadata, and what they inherit.
pub struct HeldParent {
    root: u64,
    components: Vec<u8>,
    directory: File,
    permitted: Option<u32>,
    metadata: Option<std::fs::Metadata>,
    inherited: Option<crate::inode_metadata::Inherited>,
}

impl HeldParent {
    pub fn directory(&self) -> &File {
        &self.directory
    }

    /// The directory's metadata, as the first name in it found them.
    pub fn metadata(&mut self) -> io::Result<&std::fs::Metadata> {
        if self.metadata.is_none() {
            self.metadata = Some(self.directory.metadata()?);
        }
        Ok(self.metadata.as_ref().expect("read above"))
    }

    /// The same for what a new file in it gets of its ACL.
    pub fn inherited_acl(&mut self) -> Result<crate::inode_metadata::Inherited> {
        if self.inherited.is_none() {
            self.inherited = Some(crate::inode_metadata::inherited_acl(&self.directory)?);
        }
        Ok(self.inherited.clone().expect("read above"))
    }

    fn creation_mode(&mut self, proposed: u32) -> Result<u32> {
        Ok(proposed & self.creation_permissions()? & 0o777)
    }

    /// As [`Root::creation_permissions`] for a file in it.
    pub fn creation_permissions(&mut self) -> Result<u32> {
        if self.permitted.is_none() {
            self.permitted = Some(crate::inode_metadata::default_permissions(&self.directory)?);
        }
        Ok(self.permitted.expect("read above"))
    }

    /// Create a file in it that has no name yet. So nobody sees it before
    /// [`Self::give_name`], and nothing is left of it without that. Few
    /// filesystems cannot do this, but all of those on other machines.
    #[cfg(target_os = "linux")]
    pub fn create_unnamed(&self, mode: u32) -> io::Result<File> {
        let flags = libc::O_WRONLY | libc::O_TMPFILE | libc::O_CLOEXEC;
        open_at(self.directory.as_raw_fd(), c".", flags, mode & 0o777)
    }

    /// Give `file`, which was created here without one, the name `leaf`. It
    /// fails if there is something of that name.
    #[cfg(target_os = "linux")]
    pub fn give_name(&self, file: &File, leaf: &[u8]) -> io::Result<()> {
        let from = CString::new(crate::sys::proc_fd_path(file))?;
        let leaf = component_cstring(leaf);
        // SAFETY: both paths are NUL-terminated strings that outlive the call.
        retry_zero(|| unsafe {
            libc::linkat(
                libc::AT_FDCWD,
                from.as_ptr(),
                self.directory.as_raw_fd(),
                leaf.as_ptr(),
                libc::AT_SYMLINK_FOLLOW,
            )
        })
    }
}

pub struct SiblingDirectory<'a> {
    root: &'a Root,
    path: &'a [u8],
    directory: File,
}

pub struct ResolvedParent<'a> {
    directory: DirectoryHandle<'a>,
    leaf: CString,
}

/// One name directly beneath an opened directory. Removal callers choose
/// their own identity and type checks; neither operation follows the final
/// symlink, and unlink never expands into a recursive removal.
pub struct RemovalEntry<'a> {
    directory: &'a File,
    name: &'a CStr,
}

impl<'a> RemovalEntry<'a> {
    /// Refuses a `name` that is empty, `.`, `..`, or contains `/`, so the
    /// entry cannot reach outside `directory`.
    pub fn new(directory: &'a File, name: &'a CStr) -> io::Result<Self> {
        if !is_entry_name(name.to_bytes()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "removal name must be one non-dot component",
            ));
        }
        Ok(Self { directory, name })
    }

    pub fn metadata(&self) -> io::Result<RootMetadata> {
        metadata_at(self.directory.as_raw_fd(), self.name)
    }

    pub fn unlink(&self, directory: bool) -> io::Result<()> {
        unlink_at(
            self.directory.as_raw_fd(),
            self.name,
            if directory { libc::AT_REMOVEDIR } else { 0 },
        )
    }
}

// An operation-local parent handle. Callers that check the final pathname must
// still resolve it from Root; retaining this handle must not hide replacement
// of an ancestor during a metadata update.
impl ResolvedParent<'_> {
    /// Transfer a descendant's parent into a deletion batch. None means a
    /// direct child of the caller's retained Root, with no additional fd.
    pub fn into_owned_directory(self) -> Option<File> {
        match self.directory {
            DirectoryHandle::Borrowed(_) => None,
            DirectoryHandle::Owned(directory) => Some(directory),
        }
    }

    pub fn metadata(&self) -> io::Result<RootMetadata> {
        metadata_at(self.directory.as_raw_fd(), &self.leaf)
    }

    /// The directory that holds the leaf, for inspecting where a new entry
    /// would live. Mutations still go through `Root`.
    pub fn directory(&self) -> &File {
        &self.directory
    }

    pub fn open_metadata(&self) -> io::Result<File> {
        open_metadata_at(&self.directory, &self.leaf)
    }

    pub fn create_directory(&self, mode: u32) -> io::Result<()> {
        retry_zero(|| unsafe {
            libc::mkdirat(
                self.directory.as_raw_fd(),
                self.leaf.as_ptr(),
                (mode & 0o777) as libc::mode_t,
            )
        })
    }

    /// Remove the leaf, which the caller has just inspected through
    /// `metadata`. Directories are refused by the kernel.
    pub fn unlink(&self) -> io::Result<()> {
        retry_zero(|| unsafe { libc::unlinkat(self.directory.as_raw_fd(), self.leaf.as_ptr(), 0) })
    }
}

#[cfg(target_os = "macos")]
struct CloneStagingDir {
    parent: File,
    parent_dev: u64,
    parent_ino: u64,
    name: CString,
    directory: File,
    dev: u64,
    ino: u64,
    private_mode: u32,
}

#[cfg(target_os = "macos")]
#[derive(Default)]
struct CloneStagingState {
    closed: bool,
    slot: Option<CloneStagingDir>,
}

/// One-slot reusable private `0700` staging directory cache for APFS
/// `fclonefileat` cloning on one receiver connection. Holding at most one
/// directory keeps descriptor and crash-residual footprints identical to
/// per-file staging (one `.syq-swap-*` directory per active worker) while
/// eliminating repeated `mkdirat`/`rmdir` mutations across sibling files.
#[cfg(target_os = "macos")]
pub struct CloneStagingCache {
    state: Mutex<CloneStagingState>,
}

#[cfg(target_os = "macos")]
fn clone_staging_registry() -> &'static Mutex<Vec<Weak<CloneStagingCache>>> {
    static REGISTRY: OnceLock<Mutex<Vec<Weak<CloneStagingCache>>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(Vec::new()))
}

#[cfg(target_os = "macos")]
impl CloneStagingCache {
    fn new() -> Arc<Self> {
        let cache = Arc::new(Self {
            state: Mutex::new(CloneStagingState::default()),
        });
        let mut registry = clone_staging_registry()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        registry.retain(|entry| entry.strong_count() > 0);
        registry.push(Arc::downgrade(&cache));
        cache
    }

    fn take_for_parent(
        &self,
        parent_dev: u64,
        parent_ino: u64,
    ) -> (Option<CloneStagingDir>, Option<CloneStagingDir>) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(existing) = state.slot.take() else {
            return (None, None);
        };
        if existing.parent_dev == parent_dev && existing.parent_ino == parent_ino {
            (Some(existing), None)
        } else {
            (None, Some(existing))
        }
    }

    fn take_if_parent(&self, parent_dev: u64, parent_ino: u64) -> Option<CloneStagingDir> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state
            .slot
            .as_ref()
            .is_some_and(|dir| dir.parent_dev == parent_dev && dir.parent_ino == parent_ino)
        {
            state.slot.take()
        } else {
            None
        }
    }

    fn park(&self, dir: CloneStagingDir) -> Option<CloneStagingDir> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.closed {
            return Some(dir);
        }
        state.slot.replace(dir)
    }

    /// Remove any parked staging directory now, surfacing `rmdir` errors.
    fn flush(&self) -> Result<()> {
        let parked = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .slot
            .take();
        match parked {
            Some(dir) => remove_verified_clone_staging_dir(&dir),
            None => Ok(()),
        }
    }

    fn close_and_take(&self) -> Option<CloneStagingDir> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.closed = true;
        state.slot.take()
    }
}

/// Owning handle stored in `FsOps`; best-effort removes any parked staging
/// directory when a connection ends without an explicit flush.
#[cfg(target_os = "macos")]
pub struct CloneStagingHandle(Arc<CloneStagingCache>);

#[cfg(target_os = "macos")]
impl Default for CloneStagingHandle {
    fn default() -> Self {
        Self(CloneStagingCache::new())
    }
}

#[cfg(target_os = "macos")]
impl CloneStagingHandle {
    pub fn cache(&self) -> &CloneStagingCache {
        &self.0
    }

    pub fn flush(&self) -> Result<()> {
        self.0.flush()
    }
}

#[cfg(target_os = "macos")]
impl Drop for CloneStagingHandle {
    fn drop(&mut self) {
        let _ = self.0.flush();
    }
}

/// Close all live clone-staging caches in this process and remove parked empty
/// directories until `deadline` (invoked from `sidecars::sweep` on interruption
/// or connection loss).
#[cfg(target_os = "macos")]
pub fn sweep_clone_staging(deadline: std::time::Instant) {
    let caches: Vec<Arc<CloneStagingCache>> = {
        let mut registry = clone_staging_registry()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut live = Vec::new();
        registry.retain(|weak| match weak.upgrade() {
            Some(cache) => {
                live.push(cache);
                true
            }
            None => false,
        });
        live
    };
    for cache in caches {
        let Some(dir) = cache.close_and_take() else {
            continue;
        };
        if std::time::Instant::now() >= deadline {
            continue;
        }
        let _ = remove_verified_clone_staging_dir(&dir);
    }
}

#[cfg(target_os = "macos")]
fn remove_verified_clone_dir_at(
    parent_fd: RawFd,
    name: &CStr,
    expected_dev: u64,
    expected_ino: u64,
) -> Result<()> {
    match metadata_at(parent_fd, name) {
        Ok(actual)
            if actual.is_dir() && actual.dev == expected_dev && actual.ino == expected_ino =>
        {
            match unlink_at(parent_fd, name, libc::AT_REMOVEDIR) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error).context("remove private clone directory"),
            }
        }
        // Already gone or replaced by another writer; never unlink a replacement.
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).context("inspect private clone directory before removal"),
    }
}

#[cfg(target_os = "macos")]
fn remove_verified_clone_staging_dir(dir: &CloneStagingDir) -> Result<()> {
    #[cfg(debug_assertions)]
    fail_clone_for_test("SYQ_TEST_FAIL_CLONE_RMDIR").context("test clone staging rmdir failure")?;
    remove_verified_clone_dir_at(dir.parent.as_raw_fd(), &dir.name, dir.dev, dir.ino)?;
    #[cfg(debug_assertions)]
    fail_clone_for_test("SYQ_TEST_FAIL_CLONE_CLEANUP").context("test clone cleanup failure")?;
    Ok(())
}

#[cfg(all(target_os = "macos", debug_assertions))]
fn fail_clone_for_test(variable: &str) -> io::Result<()> {
    let Some(name) = std::env::var_os(variable) else {
        return Ok(());
    };
    let code = match name.to_str() {
        Some("EACCES") => libc::EACCES,
        Some("EIO") => libc::EIO,
        Some("EMFILE") => libc::EMFILE,
        Some("EMLINK") => libc::EMLINK,
        Some("ENOSPC") => libc::ENOSPC,
        Some("ENOSYS") => libc::ENOSYS,
        Some("ENOTSUP") => libc::ENOTSUP,
        Some("EPERM") => libc::EPERM,
        Some("EXDEV") => libc::EXDEV,
        _ => panic!("unknown clone test errno {name:?} in {variable}"),
    };
    Err(io::Error::from_raw_os_error(code))
}

#[cfg(all(target_os = "macos", debug_assertions))]
fn make_clone_directory_public_for_test(directory: &File) -> Result<()> {
    if std::env::var_os("SYQ_TEST_CLONE_PUBLIC_DIRECTORY").is_some() {
        retry_zero(|| unsafe { libc::fchmod(directory.as_raw_fd(), 0o755) })?;
    }
    Ok(())
}

#[cfg(all(target_os = "macos", debug_assertions))]
fn record_clone_attempt_for_test() -> io::Result<()> {
    crate::record_test_event("SYQ_TEST_CLONE_ATTEMPTS", format_args!("clone"))?;
    if std::env::var_os("SYQ_TEST_CLONE_ERROR").is_some() {
        if let Some(once) = std::env::var_os("SYQ_TEST_CLONE_ERROR_ONCE") {
            match OpenOptions::new().write(true).create_new(true).open(once) {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => return Ok(()),
                Err(error) => return Err(error),
            }
        }
        return fail_clone_for_test("SYQ_TEST_CLONE_ERROR");
    }
    Ok(())
}

// Darwin's ACL functions and constants from <sys/acl.h> are not exposed by
// libc. Keep the opaque allocation within this function and release it once.
#[cfg(target_os = "macos")]
fn clone_directory_has_no_inheritable_acl(directory: &File) -> Result<bool> {
    unsafe extern "C" {
        fn acl_get_fd_np(fd: libc::c_int, acl_type: libc::c_int) -> *mut libc::c_void;
        fn acl_get_entry(
            acl: *mut libc::c_void,
            entry_id: libc::c_int,
            entry: *mut *mut libc::c_void,
        ) -> libc::c_int;
        fn acl_get_flagset_np(
            entry: *mut libc::c_void,
            flags: *mut *mut libc::c_void,
        ) -> libc::c_int;
        fn acl_get_flag_np(flags: *mut libc::c_void, flag: libc::c_int) -> libc::c_int;
        fn acl_free(acl: *mut libc::c_void) -> libc::c_int;
    }
    const ACL_TYPE_EXTENDED: libc::c_int = 0x100;
    const ACL_FIRST_ENTRY: libc::c_int = 0;
    let acl = unsafe { acl_get_fd_np(directory.as_raw_fd(), ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        let error = io::Error::last_os_error();
        // acl_get_fd_np uses ENOENT when the held inode has no ACL property.
        // This is distinct from an allocated ACL with zero entries below.
        if error.raw_os_error() == Some(libc::ENOENT) {
            return Ok(true);
        }
        if matches!(error.raw_os_error(), Some(libc::ENOTSUP | libc::EACCES)) {
            return Ok(false);
        }
        return Err(error).context("inspect clone destination ACL");
    }
    let result = (|| -> Result<bool> {
        let mut entry = std::ptr::null_mut();
        let mut entry_id = ACL_FIRST_ENTRY;
        loop {
            if unsafe { acl_get_entry(acl, entry_id, &mut entry) } != 0 {
                let error = io::Error::last_os_error();
                // Darwin ends iteration with -1/EINVAL, including empty ACLs.
                return if error.raw_os_error() == Some(libc::EINVAL) {
                    Ok(true)
                } else {
                    Err(error).context("inspect clone destination ACL entry")
                };
            }
            const ACL_NEXT_ENTRY: libc::c_int = -1;
            entry_id = ACL_NEXT_ENTRY;
            let mut flags = std::ptr::null_mut();
            retry_zero(|| unsafe { acl_get_flagset_np(entry, &mut flags) })?;
            // Non-inheritable entries (such as Downloads' deny-delete ACL)
            // cannot change the ACL of either the staging directory or clone.
            for flag in [1 << 5, 1 << 6] {
                // FILE_INHERIT, DIRECTORY_INHERIT
                match unsafe { acl_get_flag_np(flags, flag) } {
                    0 => {}
                    1 => return Ok(false),
                    _ => return Err(io::Error::last_os_error()).context("inspect ACL inheritance"),
                }
            }
        }
    })();
    unsafe {
        acl_free(acl);
    }
    result
}

#[cfg(target_os = "macos")]
fn clear_clone_flags_at(directory: &File, leaf: &CStr) -> Result<()> {
    #[cfg(debug_assertions)]
    fail_clone_for_test("SYQ_TEST_FAIL_CLONE_CLEAR_FLAGS")
        .context("test clear clone flags failure")?;
    let mut attributes = libc::attrlist {
        bitmapcount: libc::ATTR_BIT_MAP_COUNT,
        reserved: 0,
        commonattr: libc::ATTR_CMN_FLAGS,
        volattr: 0,
        dirattr: 0,
        fileattr: 0,
        forkattr: 0,
    };
    let mut flags = 0u32;
    retry_zero(|| unsafe {
        libc::setattrlistat(
            directory.as_raw_fd(),
            leaf.as_ptr(),
            (&mut attributes as *mut libc::attrlist).cast(),
            (&mut flags as *mut u32).cast(),
            std::mem::size_of_val(&flags),
            libc::FSOPT_NOFOLLOW,
        )
    })
    .context("clear private clone flags")
}

#[cfg(target_os = "macos")]
fn open_clone_for_copy(directory: &File, leaf: &CStr) -> io::Result<File> {
    #[cfg(debug_assertions)]
    fail_clone_for_test("SYQ_TEST_CLONE_OPEN_EMFILE")?;
    open_at(
        directory.as_raw_fd(),
        leaf,
        libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0,
    )
}

#[cfg(target_os = "macos")]
fn clone_flags_can_be_removed(metadata: &std::fs::Metadata) -> bool {
    use std::os::macos::fs::MetadataExt;
    // Compressed-file xattrs can hold the actual data, so stripping them is
    // not equivalent to copying logical bytes. System flags may require root
    // to clear, including flags that prevent deleting an unpublished clone.
    let flags = metadata.st_flags();
    flags & (!libc::UF_SETTABLE | libc::UF_COMPRESSED) == 0
}

#[cfg(target_os = "macos")]
fn strip_clone_xattrs(file: &File) -> Result<bool> {
    let count = unsafe { libc::flistxattr(file.as_raw_fd(), std::ptr::null_mut(), 0, 0) };
    if count < 0 {
        let error = io::Error::last_os_error();
        return Err(error).context("list cloned extended attributes");
    }
    if count == 0 {
        return Ok(true);
    }
    let mut names = vec![0u8; count as usize];
    let count =
        unsafe { libc::flistxattr(file.as_raw_fd(), names.as_mut_ptr().cast(), names.len(), 0) };
    if count < 0 {
        return Err(io::Error::last_os_error()).context("read cloned extended attributes");
    }
    // The source can acquire filesystem compression after its initial stat.
    // Its cloned compression payload must never be stripped and published as
    // ordinary bytes, even though the private clone's flags are already clear.
    if names[..count as usize]
        .split(|&byte| byte == 0)
        .any(|name| name == b"com.apple.decmpfs")
    {
        return Ok(false);
    }
    for name in names[..count as usize]
        .split(|&byte| byte == 0)
        .filter(|name| !name.is_empty())
    {
        let name = component_cstring(name);
        if unsafe { libc::fremovexattr(file.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            let error = io::Error::last_os_error();
            return Err(error).context("remove cloned extended attribute");
        }
    }
    Ok(true)
}

fn component_cstring(component: &[u8]) -> CString {
    CString::new(component).expect("RelativePath already rejected NUL")
}

/// One pathname component naming an entry of its directory: not empty, `.`,
/// or `..`, and without `/`.
fn is_entry_name(name: &[u8]) -> bool {
    !(name.is_empty() || name == b"." || name == b".." || name.contains(&b'/'))
}

/// Temporary C strings for filesystem calls. A typical name and its NUL
/// fit on the stack. Longer names and paths still work as before.
struct PathBuffer([u8; COMMON_NAME_MAX + 1]);

impl PathBuffer {
    fn new() -> Self {
        Self([0; COMMON_NAME_MAX + 1])
    }

    fn cstring(&mut self, path: &[u8]) -> Result<Cow<'_, CStr>, NulError> {
        if path.len() < self.0.len() {
            self.0[..path.len()].copy_from_slice(path);
            self.0[path.len()] = 0;
            if let Ok(name) = CStr::from_bytes_with_nul(&self.0[..=path.len()]) {
                return Ok(Cow::Borrowed(name));
            }
        }
        // Also preserve the original error for an embedded NUL.
        CString::new(path).map(Cow::Owned)
    }

    fn relative(&mut self, path: &[u8]) -> Cow<'_, CStr> {
        self.cstring(path)
            .expect("RelativePath already rejected NUL")
    }

    fn entry(&mut self, name: &[u8]) -> Result<Cow<'_, CStr>> {
        if !is_entry_name(name) {
            bail!("confined directory entry must be one non-dot component");
        }
        self.cstring(name)
            .context("confined directory entry contains NUL")
    }
}

fn open_directory_at(parent: &File, name: &CStr) -> io::Result<File> {
    #[cfg(target_os = "linux")]
    let access = libc::O_PATH;
    #[cfg(target_os = "macos")]
    let access = libc::O_SEARCH;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let access = libc::O_RDONLY;
    open_at(
        parent.as_raw_fd(),
        name,
        access | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NOCTTY | libc::O_CLOEXEC,
        0,
    )
}

/// Pin a directory before search permission is repaired. macOS O_SEARCH
/// requires search permission on the directory being opened; O_EVTONLY can
/// select a readable directory without that permission. Neither changes modes,
/// follows links, or bypasses search checks on subsequent descendant lookups.
#[cfg(target_os = "macos")]
fn open_directory_metadata_fd(parent: RawFd, component: &CStr) -> io::Result<File> {
    match open_at(
        parent,
        component,
        operator_directory_flags() | libc::O_NOCTTY,
        0,
    ) {
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => open_at(
            parent,
            component,
            libc::O_EVTONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0,
        ),
        result => result,
    }
}

#[cfg(target_os = "macos")]
fn open_directory_metadata_at(parent: &File, component: &[u8]) -> io::Result<File> {
    open_directory_metadata_fd(parent.as_raw_fd(), &component_cstring(component))
}

// Missing entries and exclusive-create collisions already answer the lookup.
// Retrying them with a descriptor walk adds allocation and close contention.
// Preserve fallback for other errors, including unavailable syscalls, long paths,
// and resolution races that the component walk can handle independently.
#[cfg(target_os = "linux")]
fn expected_open_failure(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::ENOENT | libc::EEXIST))
}

fn open_directory_components(parent: &File, path: &[u8]) -> io::Result<File> {
    #[cfg(target_os = "linux")]
    {
        match open_directory_components_fast(parent, path) {
            Ok(directory) => Ok(directory),
            Err(error) if expected_open_failure(&error) => Err(error),
            Err(_) => open_directory_components_one_at_a_time(parent, path),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        open_directory_components_one_at_a_time(parent, path)
    }
}

/// The rest of `path` beneath `directory`, empty if they are the same.
fn beneath_or_at<'p>(path: &'p [u8], directory: &[u8]) -> Option<&'p [u8]> {
    match path.strip_prefix(directory)? {
        [] => Some(&[]),
        [b'/', rest @ ..] => Some(rest),
        _ => None,
    }
}

/// Open the directory `rest` beneath `start`, creating what is missing of
/// it. `path`, which ends with `rest`, is how `mode_for` knows it. With
/// `check`, each directory created here must be the one opened. Says whether
/// the last component was created here, and `any_created` whether any was,
/// also when this fails.
fn create_components(
    start: &File,
    path: &[u8],
    rest: &[u8],
    mode_for: &mut dyn FnMut(&[u8]) -> u32,
    check: bool,
    any_created: &mut bool,
) -> Result<(File, bool)> {
    let mut directory = start.try_clone().context("duplicate directory fd")?;
    let mut end = path.len() - rest.len();
    let mut created = false;
    let mut buffer = PathBuffer::new();
    for component in rest.split(|&b| b == b'/').filter(|name| !name.is_empty()) {
        end += component.len() + usize::from(end != 0 && path[end - 1] != b'/');
        created = false;
        let name = buffer.relative(component);
        match open_directory_at(&directory, &name) {
            Ok(child) => {
                directory = child;
                continue;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("open a directory on the way"),
        }
        let mode = mode_for(&path[..end]);
        match retry_zero(|| unsafe {
            libc::mkdirat(
                directory.as_raw_fd(),
                name.as_ptr(),
                (mode & 0o777) as libc::mode_t,
            )
        }) {
            Ok(()) => created = true,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error).context("create a directory on the way"),
        }
        *any_created |= created;
        #[cfg(debug_assertions)]
        if created {
            crate::hold_created_directory_for_test(&path[..end])?;
        }
        let child = open_directory_at(&directory, &name).context("open a new directory")?;
        if created && check {
            check_created_directory(&directory, &child)?;
        }
        directory = child;
    }
    Ok((directory, created))
}

fn open_directory_components_one_at_a_time(parent: &File, path: &[u8]) -> io::Result<File> {
    if path.is_empty() {
        return parent.try_clone();
    }
    let mut remaining = path.split(|&b| b == b'/');
    let mut buffer = PathBuffer::new();
    let mut directory = open_directory_at(parent, &buffer.relative(remaining.next().unwrap()))?;
    for component in remaining {
        directory = open_directory_at(&directory, &buffer.relative(component))?;
    }
    Ok(directory)
}

fn open_directory_components_fast(parent: &File, path: &[u8]) -> io::Result<File> {
    if path.is_empty() {
        return parent.try_clone();
    }
    #[cfg(target_os = "linux")]
    {
        open_directory_components_openat2(parent, path)
    }
    #[cfg(not(target_os = "linux"))]
    {
        open_directory_components_one_at_a_time(parent, path)
    }
}

#[cfg(target_os = "linux")]
fn open_directory_components_openat2(parent: &File, path: &[u8]) -> io::Result<File> {
    open_components_openat2(
        parent,
        path,
        libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0,
    )
}

#[cfg(target_os = "linux")]
fn open_components_openat2(
    parent: &File,
    path: &[u8],
    flags: libc::c_int,
    mode: u32,
) -> io::Result<File> {
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }

    // linux/openat2.h. libc exposes SYS_openat2 but not open_how or these
    // resolve flags on every supported target.
    const RESOLVE_NO_SYMLINKS: u64 = 0x04;
    const RESOLVE_BENEATH: u64 = 0x08;

    let mut buffer = PathBuffer::new();
    let path = buffer.relative(path);
    let how = OpenHow {
        flags: flags as u64,
        mode: mode as u64,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS,
    };
    loop {
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                parent.as_raw_fd(),
                path.as_ptr(),
                &how,
                std::mem::size_of::<OpenHow>(),
            )
        };
        if fd >= 0 {
            return Ok(unsafe { File::from_raw_fd(fd as RawFd) });
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

fn reopen_readable_directory(directory: &File) -> io::Result<File> {
    open_at(
        directory.as_raw_fd(),
        c".",
        libc::O_RDONLY
            | libc::O_DIRECTORY
            | libc::O_NOFOLLOW
            | libc::O_NONBLOCK
            | libc::O_NOCTTY
            | libc::O_CLOEXEC,
        0,
    )
}

fn clear_nonblocking_after_open(file: &File, access: libc::c_int, _path: &[u8]) -> io::Result<()> {
    debug_assert!(matches!(
        access,
        libc::O_RDONLY | libc::O_WRONLY | libc::O_RDWR
    ));
    // Darwin opens a numeric /dev/fd leaf by duplicating its description.
    // The pinned parent can itself be /dev/fd, so only the leaf spelling is
    // known. All callers open it with O_NOFOLLOW.
    #[cfg(target_os = "macos")]
    if split_leaf(_path).1.iter().all(u8::is_ascii_digit) {
        return clear_nonblocking(file);
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        // On freshly opened descriptors carrying no other F_SETFL-mutable
        // status flags (O_APPEND, O_ASYNC, O_DIRECT, O_NOATIME, O_DSYNC),
        // setting `access` directly clears O_NONBLOCK without a preceding
        // F_GETFL syscall.
        retry_zero(|| unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, access) })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = access;
        clear_nonblocking(file)
    }
}

#[cfg(not(target_os = "linux"))]
fn clear_nonblocking(file: &File) -> io::Result<()> {
    let flags = loop {
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        if flags >= 0 {
            break flags;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    };
    if flags & libc::O_NONBLOCK == 0 {
        return Ok(());
    }
    retry_zero(|| unsafe {
        libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags & !libc::O_NONBLOCK)
    })
}

/// Identify the filesystem of a held descriptor without resolving its path.
#[cfg(target_os = "macos")]
pub fn filesystem_is(file: &File, name: &[u8]) -> io::Result<bool> {
    Ok(crate::fs_caps::file_system_of(file)?.kind() == name)
}

/// The account this process runs as, for comparing owners with. Debug
/// builds take another from `SYQ_TEST_OWN_UID`, so that tests can stand in
/// for a filesystem whose files show owners other than that account.
pub fn own_uid() -> u32 {
    #[cfg(debug_assertions)]
    {
        static OVERRIDE: OnceLock<Option<u32>> = OnceLock::new();
        if let Some(uid) = *OVERRIDE.get_or_init(|| {
            std::env::var("SYQ_TEST_OWN_UID")
                .ok()
                .and_then(|uid| uid.parse().ok())
        }) {
            return uid;
        }
    }
    unsafe { libc::geteuid() }
}

/// The owner that the files this process creates show, per device, as its
/// own creations there showed it. Mostly the account it runs as; SSHFS
/// without uid mapping, NFS that squashes root and CIFS mounted with `uid=`
/// show another.
fn created_owners() -> &'static Mutex<HashMap<u64, u32>> {
    static OWNERS: OnceLock<Mutex<HashMap<u64, u32>>> = OnceLock::new();
    OWNERS.get_or_init(Default::default)
}

/// Remember the owner a file this process has just created exclusively on
/// `dev` shows.
pub fn note_created_owner(dev: u64, uid: u32) {
    created_owners().lock().unwrap().insert(dev, uid);
}

/// The owner files this process creates on `dev` show, if it has created
/// one there.
pub fn known_created_owner(dev: u64) -> Option<u32> {
    created_owners().lock().unwrap().get(&dev).copied()
}

/// Learn the owner files this process creates in `directory` show from an
/// unnamed file, where the filesystem can make one (Linux `O_TMPFILE`): it
/// changes nothing a directory listing or a time shows.
fn probe_created_owner_unnamed(directory: &File) -> Option<(u64, u32)> {
    #[cfg(target_os = "linux")]
    if let Ok(file) = open_at(
        directory.as_raw_fd(),
        c".",
        libc::O_TMPFILE | libc::O_WRONLY | libc::O_CLOEXEC,
        0o600,
    ) {
        note_probe_for_test();
        let created = file.metadata().ok()?;
        note_created_owner(created.dev(), created.uid());
        return Some((created.dev(), created.uid()));
    }
    let _ = directory;
    None
}

/// Create a file in `directory` with the permissions `mode` and call `read`
/// with it, to learn what the filesystem gives such files there: a security
/// label, or on NFSv4 an access list. Linux makes the file unnamed where the
/// filesystem can; elsewhere a named file is created, closed and removed,
/// which leaves the directory's modification time changed.
pub fn with_new_file<T>(
    directory: &File,
    mode: u32,
    read: impl FnOnce(&File) -> T,
) -> io::Result<T> {
    #[cfg(target_os = "linux")]
    if let Ok(file) = open_at(
        directory.as_raw_fd(),
        c".",
        libc::O_TMPFILE | libc::O_WRONLY | libc::O_CLOEXEC,
        mode,
    ) {
        note_probe_for_test();
        return Ok(read(&file));
    }
    note_probe_for_test();
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).map_err(io::Error::other)?;
    let name = format!(
        ".syq-probe-{}",
        random
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    let name = CString::new(name).expect("probe name has no NUL");
    let file = open_at(
        directory.as_raw_fd(),
        &name,
        libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        mode,
    )?;
    let created = file.metadata()?;
    let value = read(&file);
    // Only the file created is removed. Some network filesystems number a
    // file anew once nobody has it open, and others keep an open one under
    // another name.
    let same = metadata_at(directory.as_raw_fd(), &name)
        .is_ok_and(|named| (named.dev, named.ino) == (created.dev(), created.ino()));
    drop(file);
    if same {
        let _ = retry_zero(|| unsafe { libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), 0) });
    }
    Ok(value)
}

/// Debug builds count each probe file, unnamed or named, in the file
/// `SYQ_TEST_PROBE_LOG` names, a line each.
fn note_probe_for_test() {
    #[cfg(any(test, feature = "test-hooks"))]
    PROBES.set(PROBES.get() + 1);
    #[cfg(debug_assertions)]
    if let Some(path) = std::env::var_os("SYQ_TEST_PROBE_LOG") {
        use std::io::Write;
        if let Ok(mut log) = OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(log, "probe");
        }
    }
}

#[cfg(any(test, feature = "test-hooks"))]
thread_local! {
    static PROBES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many owner probes this thread has created.
#[cfg(any(test, feature = "test-hooks"))]
pub fn probes_for_test() -> usize {
    PROBES.get()
}

/// `created_owner` for a preview, which creates nothing, not even an
/// unnamed file: what this process has learned, or a local filesystem
/// shows faithfully.
pub fn created_owner_known(directory: &File, dev: u64) -> Option<u32> {
    known_created_owner(dev).or_else(|| faithful_owner(directory, dev))
}

/// The account this process runs as, where `directory` is on `dev` and on a
/// local filesystem that shows what this process creates as owned by it
/// (`fsops::reports_owners_faithfully`): nothing needs to be created there to
/// learn it.
fn faithful_owner(directory: &File, dev: u64) -> Option<u32> {
    let on_dev = directory.metadata().ok()?.dev() == dev;
    (on_dev && crate::fs_caps::reports_owners_faithfully(directory)).then(|| {
        let uid = own_uid();
        note_created_owner(dev, uid);
        uid
    })
}

/// The owner files this process creates on `dev` show: on a local
/// filesystem that shows it faithfully, the account it runs as; elsewhere,
/// what a file it created there showed. If it has created nothing there yet,
/// it creates a file in `directory` to learn it, unnamed where Linux can
/// make one, and else named and removed at once, which leaves the
/// directory's modification time changed. None where that directory is on
/// another device or nothing can be created in it: an owner is never
/// assumed.
pub fn created_owner(directory: &File, dev: u64) -> Option<u32> {
    if let Some(uid) = known_created_owner(dev).or_else(|| faithful_owner(directory, dev)) {
        return Some(uid);
    }
    let (probed, uid) = probe_created_owner(directory).ok()?;
    (probed == dev).then_some(uid)
}

/// Check that `directory`, just opened by its name in `parent`, is the one
/// this process created there. Creating a directory does not open it, so
/// another account that can rename entries in `parent` can put a directory of
/// its own in its place in between. That one shows its owner, wherever the
/// filesystem shows any.
pub fn check_created_directory(parent: &File, directory: &File) -> Result<()> {
    let shown = directory
        .metadata()
        .context("inspect the new directory")?
        .uid();
    if shown == own_uid() {
        return Ok(());
    }
    // Some filesystems show another owner for what this account creates, and
    // Samba's `inherit owner` a different one in each directory. A new file
    // in this one shows which. Creating it opens it too, so that nothing can
    // take its place.
    let expected = if crate::fs_caps::reports_owners_for_set_id(parent) {
        own_uid()
    } else {
        match with_new_file(parent, 0o600, |file| file.metadata()) {
            Ok(Ok(file)) => file.uid(),
            // Nobody can say. An owner is never assumed.
            _ => return Ok(()),
        }
    };
    if shown != expected {
        bail!(
            "another directory took the place of the new one (it belongs to user ID {shown}, not {expected})"
        );
    }
    Ok(())
}

/// Create a file in `directory` to learn the owner files this process
/// creates there show, and note it. Linux makes the file unnamed where the
/// filesystem can, so that the directory does not change; elsewhere a named
/// file is created and removed. Its directory's modification time is left
/// as that leaves it: putting it back could undo another program's change.
fn probe_created_owner(directory: &File) -> io::Result<(u64, u32)> {
    if let Some(probed) = probe_created_owner_unnamed(directory) {
        return Ok(probed);
    }
    note_probe_for_test();
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).map_err(io::Error::other)?;
    let name = format!(
        ".syq-owner-{}",
        random
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    let name = CString::new(name).expect("probe name has no NUL");
    let file = open_at(
        directory.as_raw_fd(),
        &name,
        libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0o600,
    )?;
    let created = file.metadata()?;
    // Remove only the file created, whatever the name holds by now.
    if metadata_at(directory.as_raw_fd(), &name)
        .is_ok_and(|named| (named.dev, named.ino) == (created.dev(), created.ino()))
    {
        let _ = retry_zero(|| unsafe { libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), 0) });
    }
    note_created_owner(created.dev(), created.uid());
    Ok((created.dev(), created.uid()))
}

/// Open `leaf` itself, whatever its type, to read its metadata.
fn open_metadata_at(directory: &File, leaf: &CStr) -> io::Result<File> {
    #[cfg(target_os = "linux")]
    let flags =
        libc::O_PATH | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
    #[cfg(target_os = "macos")]
    // O_NOFOLLOW would override O_SYMLINK and reject a link on macOS.
    let flags =
        libc::O_EVTONLY | libc::O_SYMLINK | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let flags =
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
    open_at(directory.as_raw_fd(), leaf, flags, 0)
}

pub fn metadata_at(parent: RawFd, name: &CStr) -> io::Result<RootMetadata> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    retry_zero(|| unsafe {
        libc::fstatat(parent, name.as_ptr(), &mut stat, libc::AT_SYMLINK_NOFOLLOW)
    })?;
    Ok(RootMetadata {
        dev: stat_dev(&stat),
        ino: stat.st_ino,
        mode: stat_mode(&stat),
        nlink: stat_nlink(&stat),
        len: stat.st_size as u64,
        mtime: stat_mtime(&stat),
        mtime_nsec: stat_mtime_nsec(&stat),
        atime: crate::inode_metadata::Timestamp {
            seconds: stat.st_atime,
            nanoseconds: stat.st_atime_nsec as u32,
        },
        ctime: stat_ctime(&stat),
        ctime_nsec: stat_ctime_nsec(&stat),
        uid: stat.st_uid,
        gid: stat.st_gid,
        rdev: stat_rdev(&stat),
    })
}

pub fn root_metadata_from_std(metadata: &std::fs::Metadata) -> Result<RootMetadata> {
    Ok(RootMetadata {
        dev: metadata.dev(),
        ino: metadata.ino(),
        mode: metadata.mode(),
        nlink: metadata.nlink(),
        len: metadata.len(),
        mtime: metadata.mtime(),
        mtime_nsec: u32::try_from(metadata.mtime_nsec()).context("negative mtime nanoseconds")?,
        atime: crate::inode_metadata::Timestamp {
            seconds: metadata.atime(),
            nanoseconds: metadata.atime_nsec() as u32,
        },
        ctime: metadata.ctime(),
        ctime_nsec: u32::try_from(metadata.ctime_nsec()).context("negative ctime nanoseconds")?,
        uid: metadata.uid(),
        gid: metadata.gid(),
        rdev: metadata.rdev(),
    })
}

fn stat_mtime(stat: &libc::stat) -> i64 {
    stat.st_mtime
}

fn stat_mtime_nsec(stat: &libc::stat) -> u32 {
    stat.st_mtime_nsec as u32
}

fn stat_ctime(stat: &libc::stat) -> i64 {
    stat.st_ctime
}

fn stat_ctime_nsec(stat: &libc::stat) -> u32 {
    stat.st_ctime_nsec as u32
}

/// `st_nlink` is `u64` on x86-64 Linux, `u32` on AArch64 Linux, and `u16`
/// on macOS, so the cast is only redundant on one of the release targets.
#[allow(clippy::unnecessary_cast)]
fn stat_nlink(stat: &libc::stat) -> u64 {
    stat.st_nlink as u64
}

#[cfg(target_os = "linux")]
fn stat_rdev(stat: &libc::stat) -> u64 {
    stat.st_rdev
}

#[cfg(not(target_os = "linux"))]
fn stat_rdev(stat: &libc::stat) -> u64 {
    stat.st_rdev as u64
}

fn unlink_at(parent: RawFd, name: &CStr, flags: libc::c_int) -> io::Result<()> {
    retry_zero(|| unsafe { libc::unlinkat(parent, name.as_ptr(), flags) })
}

fn symlink_creator(target: &[u8]) -> Result<impl Fn(RawFd, &CString) -> io::Result<()>> {
    let target = CString::new(target).context("symlink target contains NUL")?;
    Ok(move |fd, name: &CString| {
        retry_zero(|| unsafe { libc::symlinkat(target.as_ptr(), fd, name.as_ptr()) })
    })
}

fn create_temporary(
    parent: &ResolvedParent<'_>,
    create: impl Fn(RawFd, &CString) -> io::Result<()>,
) -> Result<CString> {
    create_temporary_in(parent.directory.as_raw_fd(), create)
}

fn create_temporary_in(
    directory: RawFd,
    create: impl Fn(RawFd, &CString) -> io::Result<()>,
) -> Result<CString> {
    for _ in 0..32 {
        let counter = NEXT_SWAP_NAME.fetch_add(1, Ordering::Relaxed);
        let name = CString::new(crate::recovery_name(std::process::id(), counter))
            .expect("generated swap name contains no NUL");
        match create(directory, &name) {
            Ok(()) => return Ok(name),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error).context("create replacement sidecar"),
        }
    }
    bail!("could not allocate a replacement sidecar name")
}

/// What publishing a new symlink or node may replace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeafReplacement {
    /// Nothing: the name must be free.
    Nothing,
    /// Whatever is at the name, but a directory.
    Any,
    /// Only the entry with this identity, of the same type.
    Same { dev: u64, ino: u64 },
}

/// The label of `name` in the directory that holds `path`.
fn sibling_label(path: &RelativePath, name: &CStr) -> String {
    path.to_path_buf()
        .with_file_name(OsStr::from_bytes(name.to_bytes()))
        .display()
        .to_string()
}

#[cfg(target_os = "linux")]
pub fn rename_noreplace(
    old_parent: RawFd,
    old_name: &CStr,
    new_parent: RawFd,
    new_name: &CStr,
) -> io::Result<()> {
    retry_zero(|| unsafe {
        libc::renameat2(
            old_parent,
            old_name.as_ptr(),
            new_parent,
            new_name.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    })
}

#[cfg(target_os = "macos")]
pub fn rename_noreplace(
    old_parent: RawFd,
    old_name: &CStr,
    new_parent: RawFd,
    new_name: &CStr,
) -> io::Result<()> {
    retry_zero(|| unsafe {
        libc::renameatx_np(
            old_parent,
            old_name.as_ptr(),
            new_parent,
            new_name.as_ptr(),
            libc::RENAME_EXCL,
        )
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn rename_noreplace(
    _old_parent: RawFd,
    _old_name: &CStr,
    _new_parent: RawFd,
    _new_name: &CStr,
) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "rename without replacement is unavailable",
    ))
}

#[cfg(target_os = "linux")]
fn rename_exchange(
    old_parent: RawFd,
    old_name: &CStr,
    new_parent: RawFd,
    new_name: &CStr,
) -> io::Result<()> {
    // SAFETY: both names are NUL-terminated and outlive the call; the
    // descriptors are only read. The typed wrapper avoids passing `c_int`
    // arguments through `syscall(2)`'s `long` varargs.
    retry_zero(|| unsafe {
        libc::renameat2(
            old_parent,
            old_name.as_ptr(),
            new_parent,
            new_name.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    })
}

/// Only volumes whose profile allows it (APFS volumes that advertise
/// `RENAME_SWAP`) are asked to swap: a FAT32 volume completes the call as a
/// plain rename over the target, losing it, and reports success. Others are
/// refused here with `ENOTSUP`, as HFS+ refuses the call itself.
#[cfg(target_os = "macos")]
fn rename_exchange(
    old_parent: RawFd,
    old_name: &CStr,
    new_parent: RawFd,
    new_name: &CStr,
) -> io::Result<()> {
    let swaps = |directory| crate::fs_caps::macos_profile(directory).exchange;
    if !swaps(old_parent) || (new_parent != old_parent && !swaps(new_parent)) {
        return Err(io::Error::from_raw_os_error(libc::ENOTSUP));
    }
    retry_zero(|| unsafe {
        libc::renameatx_np(
            old_parent,
            old_name.as_ptr(),
            new_parent,
            new_name.as_ptr(),
            libc::RENAME_SWAP,
        )
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn rename_exchange(
    _old_parent: RawFd,
    _old_name: &CStr,
    _new_parent: RawFd,
    _new_name: &CStr,
) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "atomic exchange rename is unavailable",
    ))
}

fn is_safe_staged_identity(metadata: RootMetadata, expected_dev: u64, expected_ino: u64) -> bool {
    metadata.is_file()
        && metadata.nlink == 1
        && metadata.dev == expected_dev
        && metadata.ino == expected_ino
}

fn is_safe_staged_identity_after_link(
    metadata: RootMetadata,
    expected_dev: u64,
    expected_ino: u64,
) -> bool {
    metadata.is_file()
        && metadata.nlink == 2
        && metadata.dev == expected_dev
        && metadata.ino == expected_ino
}

fn require_safe_staged_identity(
    metadata: RootMetadata,
    expected_dev: u64,
    expected_ino: u64,
    path: &RelativePath,
) -> Result<()> {
    if !is_safe_staged_identity(metadata, expected_dev, expected_ino) {
        bail!(
            "confined staged path {} is not the expected singly-linked regular file",
            path.label()
        );
    }
    Ok(())
}

#[cfg(any(test, feature = "test-hooks"))]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum PublicationTestPoint {
    AfterAnyRename,
    AfterAbsentLink,
    BeforeMatchedExchange,
    AfterMatchedExchange,
    AfterMovedAside,
    AfterMovedAsidePublication,
    AfterHardlinkTemporary,
}

#[cfg(any(test, feature = "test-hooks"))]
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct PublicationTestHookKey {
    root: RootIdentity,
    target: RelativePath,
    point: PublicationTestPoint,
}

#[cfg(any(test, feature = "test-hooks"))]
type PublicationTestAction = Box<dyn FnOnce() + Send + 'static>;

#[cfg(any(test, feature = "test-hooks"))]
fn publication_test_hooks() -> &'static std::sync::Mutex<
    std::collections::HashMap<PublicationTestHookKey, PublicationTestAction>,
> {
    static HOOKS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<PublicationTestHookKey, PublicationTestAction>>,
    > = std::sync::OnceLock::new();
    HOOKS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

#[cfg(any(test, feature = "test-hooks"))]
pub struct PublicationTestHookGuard(PublicationTestHookKey);

#[cfg(any(test, feature = "test-hooks"))]
impl Drop for PublicationTestHookGuard {
    fn drop(&mut self) {
        publication_test_hooks()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&self.0);
    }
}

#[cfg(any(test, feature = "test-hooks"))]
pub fn install_publication_test_hook(
    root: RootIdentity,
    target: &RelativePath,
    point: PublicationTestPoint,
    action: impl FnOnce() + Send + 'static,
) -> PublicationTestHookGuard {
    let key = PublicationTestHookKey {
        root,
        target: target.clone(),
        point,
    };
    let previous = publication_test_hooks()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(key.clone(), Box::new(action));
    assert!(previous.is_none(), "duplicate publication test hook");
    PublicationTestHookGuard(key)
}

#[cfg(any(test, feature = "test-hooks"))]
fn run_publication_test_hook(
    root: RootIdentity,
    target: &RelativePath,
    point: PublicationTestPoint,
) {
    let key = PublicationTestHookKey {
        root,
        target: target.clone(),
        point,
    };
    let action = publication_test_hooks()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .remove(&key);
    if let Some(action) = action {
        action();
    }
}

#[cfg(test)]
mod tests;
