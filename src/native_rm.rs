//! Descriptor-rooted implementation of native `syq rm`.
//!
//! All operator selectors are resolved before the first mutation. Resolution
//! is a component walk rooted at an already-open directory; it never produces
//! a canonical pathname that is reopened later. The selected object and its
//! parent directory remain pinned while an endpoint-local worker pool removes
//! descendants relative to directory descriptors. Regardless of source following,
//! a selected symlink and symlinks encountered below a selected directory are
//! unlinked as entries; neither is followed. FIFOs on platforms without O_PATH
//! retain only their parent and observed identity, avoiding a stream reader.

#[cfg(test)]
use crate::deletion::workers::worker_loop;
use crate::proto::{
    Kind, NativeRemoveDisposition, NativeRemoveErrorClass, NativeRemoveFailure, NativeRemoveKind,
    NativeRemoveOutcome, NativeRemoveSelection, OperatorSymlinkPolicy, PathBytes,
};
use crate::rooted::{
    OperatorFinalComponent, OperatorResolver, OperatorSymlinkHop, PinnedLeaf as RootedPinnedLeaf,
    PinnedPath, RootMetadata,
};
use crate::sys::{
    open_at, visit_directory_entries, MODE_DIRECTORY, MODE_REGULAR, MODE_SYMLINK, MODE_TYPE_MASK,
};
use anyhow::{bail, Context, Result};
use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::OnceLock;
#[cfg(test)]
use std::sync::{mpsc, Condvar};
use std::time::{Duration, Instant};

const RMDIR_RETRIES: usize = 3;

/// After this long at a directory's entries, a worker sees whether others
/// should join in, and whether it should pause.
const TURN: Duration = Duration::from_micros(250);

/// Entries leave a directory one at a time, under its lock. A few workers
/// keep that lock busy while others among them check names and free what was
/// removed; any more only wait for it.
const DIRECTORY_WORKERS: usize = 4;
/// So do three that remove the emptied directories in it, as two lookups that
/// need no lock go with each. Workers that emptied others meanwhile leave those
/// to them.
const DIRECTORY_REMOVERS: usize = 3;
/// Each directory left to others stays open meanwhile, so no more than this
/// many are at a time, and fewer where few descriptors are allowed.
const WAITING_DIRECTORIES: usize = 64;
/// Freeing what a file held needs no lock on its directory. So the larger the
/// files are, the more workers have something to do: one for each time this
/// goes into their average size.
const SIZE_PER_WORKER: usize = 16 << 10;
/// Freeing this much takes so long that another worker can take the place of
/// the one that does it.
const HUGE_FILE: usize = 1 << 20;

/// Outcomes go to the coordinator together: waking it for each one costs
/// more than removing a small file does. The next outcome after this long
/// takes along those before it.
const REPORT_ENTRIES: usize = 64;
const REPORT_DELAY: Duration = Duration::from_millis(10);

/// The entries a removal may take, listed before something else ran (for
/// `syq mv`, before its copy, which also has to have copied them): any other
/// entry was created or replaced since, or not copied, and is kept. So is
/// every directory that then still holds something. Each entry has the keys
/// that a dry run reported for it, of which one is enough.
///
/// The value tells whether the copy of a move has copied the entry so far, and what
/// else there is to know of it, if its key does not tell everything.
#[derive(Debug, Default)]
pub(crate) struct Listed<T = ()>(HashMap<EntryKey, (bool, T)>);

pub(crate) type EntryKey = [u8; 16];

/// The `listed_key` of what a copy found at `relative` beneath the source it
/// was given as `source`, to tell which of the listed entries it copied.
pub(crate) fn source_key(
    source: &[u8],
    relative: &[u8],
    (dev, ino, mode): (u64, u64, u32),
    looks: Looks,
) -> EntryKey {
    let identity = Identity {
        dev,
        ino,
        file_type: mode & MODE_TYPE_MASK,
    };
    listed_key(identity, looks, &source_label(source, relative))
}

/// The `lookalike_key` of the same.
pub(crate) fn source_lookalike_key(
    source: &[u8],
    relative: &[u8],
    (dev, ino, mode): (u64, u64, u32),
    looks: Looks,
) -> Option<EntryKey> {
    let identity = Identity {
        dev,
        ino,
        file_type: mode & MODE_TYPE_MASK,
    };
    lookalike_key(identity, looks, &source_label(source, relative))
}

fn source_label<'a>(source: &'a [u8], relative: &[u8]) -> Cow<'a, [u8]> {
    if relative.is_empty() {
        return source.into();
    }
    join_label(source, relative).into()
}

/// The key of an object in a bucket. What else tells it from another one is beside it
/// in a `Listed`, as the copy of a move does not know that of every object.
pub(crate) fn object_key(key: &str) -> EntryKey {
    let mut hashed = [0; 16];
    hashed.copy_from_slice(&blake3::hash(key.as_bytes()).as_bytes()[..16]);
    hashed
}

/// An entry's key in a `Listed`: a hash of its path, as removal outcomes
/// spell it, of the device, inode and file type it had, and of a file's looks.
/// So a file that has changed counts as new, as does an entry replaced by
/// another, such as a symlink by a file or a directory by a new directory.
fn listed_key(identity: Identity, looks: Looks, path: &[u8]) -> EntryKey {
    hashed_key(&identity.ino.to_le_bytes(), identity, looks, path)
}

/// What else tells a file from another one: its size, and its modification time in
/// seconds and nanoseconds.
pub(crate) type Looks = (u64, (i64, u32));

/// The key of a file or directory that can get another inode number while nobody
/// has it open, as on a memory card (`fs_caps::renumbers_files`). It goes without
/// that. Nothing else has such a key: a memory card holds nothing else, and another
/// symlink of the same age can lead anywhere.
fn lookalike_key(identity: Identity, looks: Looks, path: &[u8]) -> Option<EntryKey> {
    let has_one = matches!(identity.file_type, MODE_REGULAR | MODE_DIRECTORY);
    has_one.then(|| hashed_key(b"looks\0", identity, looks, path))
}

/// Only the `looks` of a file count: a directory's time changes with what it holds.
fn hashed_key(number: &[u8], identity: Identity, looks: Looks, path: &[u8]) -> EntryKey {
    let (size, (seconds, nanoseconds)) = match identity.file_type {
        MODE_REGULAR => looks,
        _ => Looks::default(),
    };
    let mut hasher = blake3::Hasher::new();
    hasher.update(number);
    hasher.update(&identity.dev.to_le_bytes());
    hasher.update(&size.to_le_bytes());
    hasher.update(&seconds.to_le_bytes());
    hasher.update(&nanoseconds.to_le_bytes());
    hasher.update(&identity.file_type.to_le_bytes());
    hasher.update(path);
    let mut key = [0; 16];
    key.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
    key
}

impl<T> Listed<T> {
    pub(crate) fn insert_with(&mut self, key: EntryKey, rest: T) {
        self.0.insert(key, (false, rest));
    }

    pub(crate) fn get(&self, key: &EntryKey) -> Option<&T> {
        self.0.get(key).map(|(_, rest)| rest)
    }

    /// Take note that an entry was copied, if it was listed.
    pub(crate) fn mark_copied(&mut self, key: &EntryKey) {
        if let Some((copied, _)) = self.0.get_mut(key) {
            *copied = true;
        }
    }

    /// Leave out what was not copied.
    pub(crate) fn keep_copied(&mut self) {
        self.0.retain(|_, (copied, _)| *copied);
    }

    pub(crate) fn keys(&self) -> impl Iterator<Item = &EntryKey> {
        self.0.keys()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Listed {
    pub(crate) fn insert(&mut self, key: EntryKey) {
        self.insert_with(key, ());
    }

    pub(crate) fn contains(&self, key: &EntryKey) -> bool {
        self.0.contains_key(key)
    }

    fn holds(&self, identity: Identity, looks: Looks, path: &[u8]) -> bool {
        self.contains(&listed_key(identity, looks, path))
            || lookalike_key(identity, looks, path).is_some_and(|key| self.contains(&key))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Identity {
    dev: u64,
    ino: u64,
    file_type: u32,
}

impl Identity {
    fn is_dir(self) -> bool {
        self.file_type == MODE_DIRECTORY
    }

    fn is_symlink(self) -> bool {
        self.file_type == MODE_SYMLINK
    }

    fn kind(self) -> Kind {
        match self.file_type {
            MODE_DIRECTORY => Kind::Dir,
            MODE_REGULAR => Kind::File,
            MODE_SYMLINK => Kind::Symlink,
            _ => Kind::Other,
        }
    }
}

struct PinnedName {
    parent: PinnedParent,
    name: CString,
    identity: Identity,
    looks: Looks,
}

enum PinnedParent {
    /// Shared by the selectors that name an entry in it.
    File(Arc<File>),
    Directory(Arc<DirectoryJob>),
}

impl PinnedParent {
    fn file(&self) -> &File {
        match self {
            Self::File(file) => file,
            Self::Directory(job) => &job.directory,
        }
    }
}

struct PinnedLeaf {
    selector: u64,
    name: PinnedName,
    _object: Option<File>,
    label: PathBytes,
}

struct PinnedDirectory {
    selector: u64,
    directory: File,
    name: Option<PinnedName>,
    label: PathBytes,
    remove_selected_directory: bool,
    partials_only: bool,
}

enum ResolvedSelection {
    Missing,
    Leaf(PinnedLeaf),
    Directory(PinnedDirectory),
}

impl ResolvedSelection {
    /// The directory that entries are removed from.
    fn directory(&self) -> Option<&File> {
        match self {
            Self::Missing => None,
            Self::Leaf(leaf) => Some(leaf.name.parent.file()),
            Self::Directory(directory) => Some(&directory.directory),
        }
    }

    /// The directory it was found in, by its name there.
    fn parent(&self) -> Option<&Arc<File>> {
        let name = match self {
            Self::Leaf(leaf) => &leaf.name,
            Self::Directory(directory) => directory.name.as_ref()?,
            Self::Missing => return None,
        };
        match &name.parent {
            PinnedParent::File(parent) => Some(parent),
            PinnedParent::Directory(_) => None,
        }
    }
}

struct Resolver {
    resolver: OperatorResolver,
    confined: bool,
    symlink_policy: OperatorSymlinkPolicy,
}

/// A directory that several selectors name an entry in, as the first of them
/// found it.
struct SharedParent {
    directory: Arc<File>,
    /// Begins at `directory`.
    resolver: OperatorResolver,
    /// The symlinks followed on the way there.
    hops: Vec<OperatorSymlinkHop>,
}

/// What a selector came to, and what there is to trace of it.
type Resolution = (Result<ResolvedSelection>, Vec<String>);

fn is_shortage(resolved: &Result<ResolvedSelection>) -> bool {
    let error = resolved.as_ref().err();
    error.is_some_and(crate::resources::exhausted)
}

/// The directory `path` names an entry in, and the entry's name, unless the
/// last component leads elsewhere.
fn split_entry(path: &[u8]) -> Option<(&[u8], &[u8])> {
    let end = path.iter().rposition(|&byte| byte != b'/')? + 1;
    let path = &path[..end];
    let start = path.iter().rposition(|&byte| byte == b'/');
    let (parent, name) = path.split_at(start.map_or(0, |slash| slash + 1));
    (name != b"." && name != b"..").then_some((parent, name))
}

impl Resolver {
    fn new(base: &File, confined: bool, follow: bool) -> Result<Self> {
        let symlink_policy = if follow {
            OperatorSymlinkPolicy::FollowAll
        } else {
            OperatorSymlinkPolicy::Refuse
        };
        Ok(Self {
            resolver: OperatorResolver::beneath(base, confined, symlink_policy)?,
            confined,
            symlink_policy,
        })
    }

    /// Resolve every selection, in order, each with what it has to trace,
    /// several at a time where that takes a while. Of the names in one
    /// directory, the first is resolved from the top, and the others in the
    /// directory it was found in, or from the top as well if it is missing.
    fn resolve_all<'a>(
        &'a self,
        selections: &'a [NativeRemoveSelection],
    ) -> impl Iterator<Item = Resolution> + 'a {
        let resolve = |index: usize, parents: &HashMap<Vec<u8>, SharedParent>| {
            let (mut hops, mut traces) = (Vec::new(), Vec::new());
            let selection = &selections[index];
            let resolved = self.resolve(index as u64, selection, parents, &mut hops, &mut traces);
            ((resolved, traces), hops)
        };
        // The threads end before anything is removed, so that they take none of
        // those that removal needs.
        let first = self.first_in_shared(selections);
        let first_found = crate::fsops::look_up_scoped(&first, |&(_, index)| {
            // If this fails, it is what stops the removal. The others need no
            // directory then.
            let (resolution, hops) = resolve(index, &HashMap::new());
            let directory = resolution.0.as_ref().ok().and_then(|found| found.parent());
            let parent = directory.and_then(|directory| {
                let policy = self.symlink_policy;
                Some(SharedParent {
                    directory: directory.clone(),
                    resolver: OperatorResolver::beneath(directory, self.confined, policy).ok()?,
                    hops,
                })
            });
            (resolution, parent)
        });
        let mut found: Vec<Option<Resolution>> = selections.iter().map(|_| None).collect();
        let mut parents = HashMap::new();
        for ((path, index), (resolution, parent)) in first.into_iter().zip(first_found) {
            parents.extend(parent.map(|parent| (path, parent)));
            found[index] = Some(resolution);
        }
        let others = (0..selections.len()).filter(|&index| found[index].is_none());
        let others: Vec<_> = others.collect();
        let others_found =
            crate::fsops::look_up_scoped(&others, |&index| resolve(index, &parents).0);
        drop(parents);
        for (index, resolution) in others.into_iter().zip(others_found) {
            found[index] = Some(resolution);
        }
        let mut found = found.into_iter();
        let mut together = true;
        (0..selections.len()).map(move |index| match found.next().flatten() {
            Some((resolved, traces)) if !is_shortage(&resolved) => (resolved, traces),
            _ => {
                // Those looked up together hold more descriptors than there
                // are. Let go of those held ahead, and go on one by one. What
                // has failed otherwise holds none, and stays failed.
                if std::mem::take(&mut together) {
                    let failed = |found: &Resolution| found.0.is_err() && !is_shortage(&found.0);
                    let failed: Vec<_> = found.by_ref().map(|found| found.filter(failed)).collect();
                    found = failed.into_iter();
                }
                resolve(index, &HashMap::new()).0
            }
        })
    }

    /// The first of `selections` in each directory that more than one of them
    /// names an entry in, with the path of that directory.
    fn first_in_shared(&self, selections: &[NativeRemoveSelection]) -> Vec<(Vec<u8>, usize)> {
        let mut directories = HashMap::<Vec<u8>, (usize, bool)>::new();
        if selections.len() > 1 {
            for (index, selection) in selections.iter().enumerate() {
                if validate_selector(&selection.path, self.confined).is_err() {
                    continue;
                }
                let path = crate::fsops::resolve(&selection.path);
                if let Some((parent, _)) = split_entry(path.as_os_str().as_bytes()) {
                    match directories.get_mut(parent) {
                        Some((_, shared)) => *shared = true,
                        None => drop(directories.insert(parent.to_vec(), (index, false))),
                    }
                }
            }
        }
        let shared = directories.into_iter().filter(|(_, (_, shared))| *shared);
        shared.map(|(path, (index, _))| (path, index)).collect()
    }

    fn resolve(
        &self,
        selector: u64,
        selection: &NativeRemoveSelection,
        parents: &HashMap<Vec<u8>, SharedParent>,
        hops: &mut Vec<OperatorSymlinkHop>,
        traces: &mut Vec<String>,
    ) -> Result<ResolvedSelection> {
        validate_selector(&selection.path, self.confined)?;
        let label = selection.path.clone();
        let path = crate::fsops::resolve(&selection.path);
        let path = path.as_os_str().as_bytes();
        let final_component = OperatorFinalComponent::Entry {
            follow_symlink: false,
        };
        let shared =
            split_entry(path).and_then(|(parent, name)| Some((parents.get(parent)?, name)));
        let resolved = if let Some((parent, name)) = shared {
            hops.clone_from(&parent.hops);
            parent.resolver.resolve(name, final_component, true, hops)
        } else if path.starts_with(b"/") {
            let policy = self.symlink_policy;
            OperatorResolver::resolve_process(path, policy, final_component, true, hops)
        } else {
            self.resolver.resolve(path, final_component, true, hops)
        };
        let pinned_name = |leaf| {
            let (mut name, object) = pinned_name_from_root(leaf);
            if let Some((parent, _)) = shared {
                name.parent = PinnedParent::File(parent.directory.clone());
            }
            (name, object)
        };
        append_selector_hops(&selection.path, hops, traces);
        let resolved = resolved.with_context(|| {
            format!(
                "resolve selector {:?}",
                String::from_utf8_lossy(&selection.path)
            )
        })?;

        match resolved {
            PinnedPath::Missing(_) => {
                traces.push(format!(
                    "selector {:?} is absent",
                    String::from_utf8_lossy(&label)
                ));
                Ok(ResolvedSelection::Missing)
            }
            PinnedPath::Leaf(leaf) => {
                let identity = identity_from_root(leaf.metadata());
                require_kind(selection.kind, identity, &label)?;
                traces.push(format!(
                    "selector {:?} resolved to {} {}:{}",
                    String::from_utf8_lossy(&label),
                    if identity.is_symlink() {
                        "symlink"
                    } else {
                        "non-directory"
                    },
                    identity.dev,
                    identity.ino
                ));
                let (name, object) = pinned_name(leaf);
                Ok(ResolvedSelection::Leaf(PinnedLeaf {
                    selector,
                    name,
                    _object: object,
                    label,
                }))
            }
            PinnedPath::Directory(directory) => {
                let identity = identity_from_root(directory.metadata());
                require_kind(selection.kind, identity, &label)?;
                let partials_only = selection.kind == NativeRemoveKind::Partials;
                let remove_selected_directory =
                    !partials_only && selection.kind != NativeRemoveKind::Contents;
                let (directory, name) = directory.into_parts();
                let name = name.map(|name| pinned_name(name).0);
                if remove_selected_directory && name.is_none() {
                    bail!(
                        "selector {:?} resolves to a directory without a removable name; select its contents explicitly instead",
                        String::from_utf8_lossy(&label)
                    );
                }
                traces.push(format!(
                    "selector {:?} resolved to directory {}:{}",
                    String::from_utf8_lossy(&label),
                    identity.dev,
                    identity.ino
                ));
                Ok(ResolvedSelection::Directory(PinnedDirectory {
                    selector,
                    directory,
                    name,
                    label,
                    remove_selected_directory,
                    partials_only,
                }))
            }
            PinnedPath::OpenFile(_) => {
                unreachable!("removal selection never opens a procfs input")
            }
        }
    }
}

fn append_selector_hops(path: &[u8], hops: &[OperatorSymlinkHop], traces: &mut Vec<String>) {
    for hop in hops {
        traces.push(format!(
            "selector {:?}: symlink {:?} -> {:?}",
            String::from_utf8_lossy(path),
            String::from_utf8_lossy(&hop.component),
            String::from_utf8_lossy(&hop.target)
        ));
    }
}

fn pinned_name_from_root(leaf: RootedPinnedLeaf) -> (PinnedName, Option<File>) {
    let (parent, name, metadata, object) = leaf.into_parts();
    (
        PinnedName {
            parent: PinnedParent::File(parent.into()),
            name,
            identity: identity_from_root(metadata),
            looks: looks_from_root(metadata),
        },
        object,
    )
}

fn identity_from_root(metadata: RootMetadata) -> Identity {
    Identity {
        dev: metadata.dev,
        ino: metadata.ino,
        file_type: metadata.file_type(),
    }
}

fn looks_from_root(metadata: RootMetadata) -> Looks {
    (metadata.len, (metadata.mtime, metadata.mtime_nsec))
}

use crate::cli::validate_native_source_selector as validate_selector;

fn require_kind(kind: NativeRemoveKind, identity: Identity, label: &[u8]) -> Result<()> {
    match kind {
        NativeRemoveKind::Contents | NativeRemoveKind::Directory | NativeRemoveKind::Partials if identity.is_symlink() => bail!(
            "{:?} is a symlink, not a directory; --src-dir and --srcs-in never follow it, even with --follow-src or --follow; name the directory it points to",
            String::from_utf8_lossy(label)
        ),
        NativeRemoveKind::Contents | NativeRemoveKind::Directory | NativeRemoveKind::Partials if !identity.is_dir() => bail!(
            "{:?} is not a directory",
            String::from_utf8_lossy(label)
        ),
        NativeRemoveKind::File if identity.is_dir() => bail!(
            "{:?} is a directory; use --src-dir to remove it and its contents, or --srcs-in to empty it",
            String::from_utf8_lossy(label)
        ),
        _ => Ok(()),
    }
}

fn open_base(
    cwd: Option<&[u8]>,
    root: Option<&[u8]>,
    selections: &[NativeRemoveSelection],
    follow: bool,
    traces: &mut Vec<String>,
) -> Result<(File, bool)> {
    if cwd.is_some() && root.is_some() {
        bail!("--cwd and --root are mutually exclusive");
    }
    for (option, path) in [("--cwd", cwd), ("--root", root)] {
        if let Some(path) = path {
            if path.is_empty() {
                bail!("{option} may not be empty");
            }
            if path.contains(&0) {
                bail!("{option} contains NUL");
            }
        }
    }
    // Absolute selections ignore --cwd; --root always applies.
    let base = match (root, cwd) {
        (Some(path), _) => Some(("--root", path, true)),
        (None, Some(path))
            if !selections
                .iter()
                .all(|selection| crate::fsops::resolve(&selection.path).is_absolute()) =>
        {
            Some(("--cwd", path, false))
        }
        _ => None,
    };
    let (directory, rooted, pinned) = match base {
        Some((option, path, rooted)) => (
            resolve_base_path(path, follow, option, traces)?,
            rooted,
            format!("{option} {:?}", String::from_utf8_lossy(path)),
        ),
        None => (
            resolve_base_path(b".", false, "endpoint working directory", traces)?,
            false,
            "endpoint working directory".to_owned(),
        ),
    };
    let identity = identity_from_file(&directory)?;
    traces.push(format!(
        "{pinned} pinned as {}:{}",
        identity.dev, identity.ino
    ));
    Ok((directory, rooted))
}

fn resolve_base_path(
    path: &[u8],
    follow: bool,
    option: &str,
    traces: &mut Vec<String>,
) -> Result<File> {
    let path = crate::fsops::resolve(path);
    let mut hops = Vec::new();
    let selected = OperatorResolver::resolve_process(
        path.as_os_str().as_bytes(),
        if follow {
            OperatorSymlinkPolicy::FollowAll
        } else {
            OperatorSymlinkPolicy::Refuse
        },
        OperatorFinalComponent::Directory,
        false,
        &mut hops,
    );
    for hop in &hops {
        traces.push(format!(
            "{option} {:?}: symlink {:?} -> {:?}",
            path.display(),
            String::from_utf8_lossy(&hop.component),
            String::from_utf8_lossy(&hop.target)
        ));
    }
    let selected = selected.with_context(|| format!("resolve {option} {}", path.display()))?;
    let PinnedPath::Directory(directory) = selected else {
        bail!("{option} {} is not a directory", path.display());
    };
    Ok(directory.into_parts().0)
}

struct DirectoryJob {
    selector: u64,
    directory: File,
    removal: Option<PinnedName>,
    label: PathBytes,
    parent: Option<Arc<DirectoryJob>>,
    remaining: AtomicUsize,
    retries: AtomicUsize,
    descendant_failed: AtomicBool,
    partials_only: bool,
    shared: Arc<Shared>,
    /// Something in it is kept, so it stays too.
    descendant_kept: AtomicBool,
    emptied: Mutex<Emptied>,
    /// `fs_caps::renumbers_files`. A directory takes it over from the one that it
    /// is in, if both are on one device.
    renumbers: OnceLock<bool>,
}

impl Drop for DirectoryJob {
    /// Let go of the directories above it one by one. Each holds the next, so
    /// they would otherwise go nested, as deep as the tree is.
    fn drop(&mut self) {
        let mut above = self.take_parent();
        while let Some(mut job) = above.and_then(Arc::into_inner) {
            above = job.take_parent();
        }
    }
}

impl DirectoryJob {
    fn take_parent(&mut self) -> Option<Arc<DirectoryJob>> {
        // This holds it too.
        self.removal = None;
        self.parent.take()
    }

    /// Whether an entry in it that is not a directory is to go.
    fn selects(&self, name: &[u8], file_type: u32) -> bool {
        !self.partials_only || file_type == MODE_REGULAR && is_cleanable_partial(name)
    }

    /// Whether `syq mv` has copied what has this label now. Other removals take
    /// everything.
    fn copied(&self, identity: Identity, looks: Looks, label: &[u8]) -> bool {
        let listed = self.shared.listed.as_ref();
        listed.is_none_or(|listed| listed.holds(identity, looks, label))
    }

    /// `would_remove` for something in this directory, or for the directory itself.
    fn would_remove(
        &self,
        label: PathBytes,
        identity: Identity,
        looks: Looks,
    ) -> NativeRemoveOutcome {
        would_remove(self.selector, label, identity, looks, self.renumbers())
    }

    fn renumbers(&self) -> bool {
        let renumbers = || syq_rooted::fs_caps::renumbers_files(&self.directory);
        *self.renumbers.get_or_init(renumbers)
    }
}

/// What all directories of one removal share.
#[derive(Default)]
struct Shared {
    /// The listing this removal is limited to, if any.
    listed: Option<Arc<Listed>>,
    /// How many emptied directories are left to other workers.
    waiting: AtomicUsize,
    /// How many may be.
    waiting_limit: usize,
}

/// Directories found in one, that are empty now and can be removed.
#[derive(Default)]
struct Emptied {
    /// Left to the workers that are removing others.
    waiting: Vec<Arc<DirectoryJob>>,
    workers: usize,
}

/// Entries of a directory that its listing does not call directories. The
/// workers on them each take the next one, and begin in different parts:
/// neighbours often share a block of the disk, for which workers that removed
/// them together would wait.
struct Contents {
    job: Arc<DirectoryJob>,
    names: Arc<Vec<u8>>,
    /// Where their names, which end in a NUL, start among those.
    entries: Vec<usize>,
    /// How many were taken of each part.
    taken: [AtomicUsize; DIRECTORY_WORKERS],
    /// The size of the larger files among those, each up to `HUGE_FILE`.
    size: AtomicUsize,
    /// How many workers have begun.
    begun: AtomicUsize,
    /// How many workers are on them or were asked to join, without those that
    /// are freeing a huge file.
    workers: AtomicUsize,
}

impl Contents {
    fn new(job: Arc<DirectoryJob>, names: Arc<Vec<u8>>, entries: Vec<usize>) -> Arc<Self> {
        Arc::new(Self {
            job,
            names,
            entries,
            taken: Default::default(),
            size: AtomicUsize::new(0),
            begun: AtomicUsize::new(0),
            workers: AtomicUsize::new(1),
        })
    }

    fn parts(&self) -> impl Iterator<Item = (&[usize], &AtomicUsize)> + Clone {
        let each = self.entries.len().div_ceil(DIRECTORY_WORKERS);
        self.entries.chunks(each).zip(&self.taken)
    }

    /// The name of the next entry that no worker has taken yet, beginning with
    /// this part.
    fn take(&self, first: usize) -> Option<&CStr> {
        let parts = self.parts().cycle().skip(first % DIRECTORY_WORKERS);
        parts
            .take(DIRECTORY_WORKERS)
            .find_map(|(part, taken)| part.get(taken.fetch_add(1, Ordering::Relaxed)))
            .map(|&start| found_name(&self.names, start))
    }

    /// How many no worker has taken yet.
    fn left(&self) -> usize {
        let left = |(part, taken): (&[usize], &AtomicUsize)| {
            part.len().saturating_sub(taken.load(Ordering::Relaxed))
        };
        self.parts().map(left).sum()
    }

    /// How many workers are enough. Entries leave a directory one at a time, but
    /// any number of workers can look at them, which is all that a dry run does.
    fn enough(&self, pool: &Pool) -> usize {
        if pool.dry_run {
            return usize::MAX;
        }
        // As if some empty ones had come first: a large one alone says little.
        let taken = 16 + self.entries.len() - self.left();
        let average = self.size.load(Ordering::Relaxed) / taken;
        DIRECTORY_WORKERS.max(average / SIZE_PER_WORKER)
    }

    /// Count one more worker in, unless there are enough.
    fn step_in(&self, pool: &Pool) -> bool {
        let enough = self.enough(pool);
        let one_more = |workers| (workers < enough).then_some(workers + 1);
        self.workers
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, one_more)
            .is_ok()
    }

    /// Count this worker out if there are too many.
    fn step_aside(&self, pool: &Pool) -> bool {
        let enough = self.enough(pool);
        let one_less = |workers| (workers > enough).then(|| workers - 1);
        self.workers
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, one_less)
            .is_ok()
    }

    fn step_out(&self) {
        self.workers.fetch_sub(1, Ordering::Relaxed);
    }

    /// Have idle workers join in, as many as the entries left are worth if
    /// each takes this long.
    fn share(self: &Arc<Self>, pool: &Pool, each: Duration) {
        let left = self.left();
        let turns = each.as_nanos() * left as u128 / TURN.as_nanos();
        for _ in 0..usize::try_from(turns).unwrap_or(usize::MAX).min(left) {
            if !self.step_in(pool) {
                break;
            }
            self.job.remaining.fetch_add(1, Ordering::SeqCst);
            if pool.offer(Task::Contents(self.clone())).is_err() {
                self.step_out();
                self.job.remaining.fetch_sub(1, Ordering::SeqCst);
                break;
            }
        }
    }
}

/// The name that starts here among those found in a directory.
fn found_name(names: &[u8], start: usize) -> &CStr {
    CStr::from_bytes_until_nul(&names[start..]).expect("a found name ends in a NUL")
}

/// Directories found in one, which are to be emptied. There is at least one.
struct Directories {
    parent: Arc<DirectoryJob>,
    names: Arc<Vec<u8>>,
    /// Where their names start.
    found: std::vec::IntoIter<usize>,
}

impl Directories {
    /// The next one, and those after it. The last one takes the parent along:
    /// whoever gets it can finish the parent and those above, which would stay
    /// open for as long as they are held here.
    fn split_first(mut self) -> (Task, Option<Self>) {
        let start = self.found.next().expect("a directory is left");
        let name = found_name(&self.names, start).to_owned();
        if self.found.as_slice().is_empty() {
            let parent = self.parent;
            return (Task::Directory { parent, name }, None);
        }
        let parent = self.parent.clone();
        (Task::Directory { parent, name }, Some(self))
    }
}

enum Task {
    /// Remove a selected entry that is not a directory. For `syq mv`, a file that
    /// has changed since it was found stays.
    Leaf(PinnedLeaf, bool),
    /// Empty an open directory, and then remove it if it is to go.
    Scan(Arc<DirectoryJob>),
    /// Do that with a directory found in another one.
    Directory {
        parent: Arc<DirectoryJob>,
        name: CString,
    },
    /// Do that with all of these.
    Directories(Directories),
    /// Remove a directory's other entries, along with others.
    Contents(Arc<Contents>),
}

type Pool = crate::deletion::workers::Pool<Task>;

impl crate::deletion::workers::Work for Task {
    type Outcome = Vec<NativeRemoveOutcome>;
    fn run(self, pool: &Arc<Pool>) {
        process_task(pool, self);
    }
    fn count(outcomes: &Self::Outcome) -> usize {
        outcomes.len()
    }
    fn completed(outcomes: &Self::Outcome) -> u64 {
        let removed = |outcome: &&NativeRemoveOutcome| {
            outcome.disposition == NativeRemoveDisposition::Removed
        };
        outcomes.iter().filter(removed).count() as u64
    }
}

/// What a worker keeps to itself while it is at a task.
struct Worker<'a> {
    pool: &'a Arc<Pool>,
    /// Outcomes that were not sent to the coordinator yet.
    outcomes: Vec<NativeRemoveOutcome>,
    since: Instant,
    /// What it goes on to do, the next one last. Doing that where it turns up
    /// would nest as deep as the tree is.
    later: VecDeque<Task>,
}

impl<'a> Worker<'a> {
    fn new(pool: &'a Arc<Pool>) -> Self {
        Self {
            pool,
            outcomes: Vec::new(),
            since: Instant::now(),
            later: VecDeque::new(),
        }
    }

    fn report(&mut self, outcome: NativeRemoveOutcome) {
        if self.outcomes.is_empty() {
            self.since = Instant::now();
        }
        self.outcomes.push(outcome);
        if self.outcomes.len() >= REPORT_ENTRIES || self.since.elapsed() >= REPORT_DELAY {
            self.send();
        }
    }

    /// Report an entry that is not removed because of an error.
    fn report_failed(
        &mut self,
        job: &DirectoryJob,
        label: PathBytes,
        kind: Option<Kind>,
        error: anyhow::Error,
    ) {
        job.descendant_failed.store(true, Ordering::SeqCst);
        self.report(failed_outcome(job.selector, label, kind, 1, error));
    }

    /// Report an entry that `syq mv` has not copied.
    fn report_kept(&mut self, job: &DirectoryJob, label: PathBytes, kind: Kind) {
        job.descendant_kept.store(true, Ordering::SeqCst);
        self.report(kept_outcome(job.selector, label, kind));
    }

    /// Leave what this worker would do later to others, the oldest first, if
    /// they have too little to do.
    fn hand_out(&mut self) {
        while !self.later.is_empty() && self.pool.runs_dry() {
            // They can finish a directory with that. What this worker did in it
            // is reported before.
            self.send();
            let task = self.later.pop_front().expect("something is left");
            if let Err(task) = self.pool.offer(task) {
                return self.later.push_front(task);
            }
        }
    }

    fn send(&mut self) {
        if !self.outcomes.is_empty() {
            self.pool.outcome(std::mem::take(&mut self.outcomes));
        }
    }

    /// Pause this worker if fewer are wanted now, which can be for long.
    /// Returns false if the removal is cancelled by then.
    fn goes_on(&mut self) -> bool {
        if self.pool.has_excess() {
            self.send();
            self.pool.retire_excess();
        }
        !self.pool.is_cancelled()
    }
}

impl Drop for Worker<'_> {
    fn drop(&mut self) {
        self.send();
    }
}

fn removal_failure(error: anyhow::Error) -> NativeRemoveFailure {
    let wire = crate::fsops::wire_error(&error);
    let class = if wire.io_kind.is_some() {
        NativeRemoveErrorClass::Io
    } else {
        // The only settled removal failures without an underlying OS error
        // are pinned-identity and type conflicts caused by namespace races.
        NativeRemoveErrorClass::Conflict
    };
    NativeRemoveFailure { error: wire, class }
}

fn failed_outcome(
    selector: u64,
    path: PathBytes,
    kind: Option<Kind>,
    attempts: u64,
    error: anyhow::Error,
) -> NativeRemoveOutcome {
    NativeRemoveOutcome {
        selector,
        path,
        kind,
        disposition: NativeRemoveDisposition::Failed,
        attempts: Some(attempts),
        failure: Some(removal_failure(error)),
        listed_keys: None,
    }
}

fn endpoint_failure(error: anyhow::Error) -> anyhow::Error {
    anyhow::Error::new(crate::fsops::wire_error(&error))
}

fn kept_outcome(selector: u64, path: PathBytes, kind: Kind) -> NativeRemoveOutcome {
    NativeRemoveOutcome {
        selector,
        path,
        kind: Some(kind),
        disposition: NativeRemoveDisposition::Kept,
        attempts: None,
        failure: None,
        listed_keys: None,
    }
}

fn removal_outcome(
    selector: u64,
    path: PathBytes,
    kind: Kind,
    disposition: NativeRemoveDisposition,
    attempts: Option<u64>,
) -> NativeRemoveOutcome {
    NativeRemoveOutcome {
        selector,
        path,
        kind: Some(kind),
        disposition,
        attempts,
        failure: None,
        listed_keys: None,
    }
}

/// A dry run's outcome for `identity` at `path`, with the keys that limit a
/// later removal to that same entry: also by its `looks` alone, if it can get
/// another inode number.
fn would_remove(
    selector: u64,
    path: PathBytes,
    identity: Identity,
    looks: Looks,
    renumbers: bool,
) -> NativeRemoveOutcome {
    let other = renumbers.then(|| lookalike_key(identity, looks, &path));
    let listed_keys = Some((listed_key(identity, looks, &path), other.flatten()));
    NativeRemoveOutcome {
        listed_keys,
        ..removal_outcome(
            selector,
            path,
            identity.kind(),
            NativeRemoveDisposition::WouldRemove,
            None,
        )
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn remove(
    cwd: Option<&[u8]>,
    root: Option<&[u8]>,
    selections: &[NativeRemoveSelection],
    follow_symlinks: bool,
    dry_run: bool,
    workers: usize,
    trace: &mut dyn FnMut(Vec<String>) -> Result<()>,
    sink: &mut dyn FnMut(Vec<NativeRemoveOutcome>) -> Result<()>,
) -> Result<()> {
    remove_listed(
        cwd,
        root,
        selections,
        follow_symlinks,
        dry_run,
        workers,
        None,
        trace,
        sink,
    )
}

/// The workers for these. Only removals wait for each other `in_one_tree`. To
/// say what would go, or to look for partial files, takes as many as elsewhere.
fn concurrency<'a>(
    workers: usize,
    dry_run: bool,
    resolved: &'a [ResolvedSelection],
    in_one_tree: impl FnOnce(Vec<&'a File>) -> bool,
) -> crate::deletion::Concurrency {
    let only_looks = dry_run
        || resolved.iter().any(|selected| match selected {
            ResolvedSelection::Directory(directory) => directory.partials_only,
            _ => false,
        });
    crate::deletion::Concurrency::filesystem(workers).in_one_tree(|| {
        let directories = resolved.iter().filter_map(ResolvedSelection::directory);
        // Those that name entries in the same directory share its handle.
        let mut directories: Vec<_> = directories.collect();
        directories.dedup_by(|a, b| std::ptr::eq(*a, *b));
        !only_looks && in_one_tree(directories)
    })
}

/// `remove`, limited to the entries in `listed` when it is given: others are
/// reported as kept, and a directory is removed only when nothing in it is
/// kept.
#[allow(clippy::too_many_arguments)]
pub(crate) fn remove_listed(
    cwd: Option<&[u8]>,
    root: Option<&[u8]>,
    selections: &[NativeRemoveSelection],
    follow_symlinks: bool,
    dry_run: bool,
    workers: usize,
    listed: Option<Arc<Listed>>,
    trace: &mut dyn FnMut(Vec<String>) -> Result<()>,
    sink: &mut dyn FnMut(Vec<NativeRemoveOutcome>) -> Result<()>,
) -> Result<()> {
    let mut traces = Vec::new();
    let (base, confined) =
        open_base(cwd, root, selections, follow_symlinks, &mut traces).map_err(endpoint_failure)?;
    let resolver = Resolver::new(&base, confined, follow_symlinks).map_err(endpoint_failure)?;

    // This phase is deliberately complete before the worker pool starts: a
    // later selector can never acquire a new meaning because an earlier one
    // has already changed the namespace.
    let mut resolved = Vec::with_capacity(selections.len());
    let mut selection_outcomes = Vec::with_capacity(selections.len());
    let resolutions = resolver.resolve_all(selections);
    for ((index, selection), (resolution, traced)) in selections.iter().enumerate().zip(resolutions)
    {
        let selector = index as u64;
        traces.extend(traced);
        let resolution = match resolution {
            Ok(resolution) => resolution,
            Err(error) => {
                if !traces.is_empty() {
                    trace(std::mem::take(&mut traces))?;
                }
                if !selection_outcomes.is_empty() {
                    sink(std::mem::take(&mut selection_outcomes))?;
                }
                return Err(endpoint_failure(error));
            }
        };
        match resolution {
            ResolvedSelection::Missing => selection_outcomes.push(NativeRemoveOutcome {
                selector,
                path: selection.path.clone(),
                kind: None,
                disposition: NativeRemoveDisposition::Missing,
                attempts: None,
                failure: None,
                listed_keys: None,
            }),
            selected => {
                let kind = match &selected {
                    ResolvedSelection::Leaf(leaf) => leaf.name.identity.kind(),
                    ResolvedSelection::Directory(_) => Kind::Dir,
                    ResolvedSelection::Missing => unreachable!(),
                };
                selection_outcomes.push(NativeRemoveOutcome {
                    selector,
                    path: selection.path.clone(),
                    kind: Some(kind),
                    disposition: NativeRemoveDisposition::Resolved,
                    attempts: None,
                    failure: None,
                    listed_keys: None,
                });
                resolved.push(selected);
            }
        }
    }
    if !traces.is_empty() {
        trace(traces)?;
    }
    sink(selection_outcomes)?;

    // A named entry or directory that the listing does not hold was created
    // or replaced since: keep it whole. A `--srcs-in` directory stays
    // anyway; what it holds is checked as it is scanned.
    if let Some(listed) = &listed {
        let mut kept = Vec::new();
        resolved.retain(|selected| {
            let (selector, label, name) = match selected {
                ResolvedSelection::Leaf(leaf) => (leaf.selector, &leaf.label, &leaf.name),
                ResolvedSelection::Directory(PinnedDirectory {
                    selector,
                    label,
                    name: Some(name),
                    remove_selected_directory: true,
                    ..
                }) => (*selector, label, name),
                _ => return true,
            };
            if listed.holds(name.identity, name.looks, label) {
                return true;
            }
            kept.push(kept_outcome(selector, label.clone(), name.identity.kind()));
            false
        });
        if !kept.is_empty() {
            sink(kept)?;
        }
    }

    let concurrency = concurrency(workers, dry_run, &resolved, |directories| {
        syq_rooted::fs_caps::in_one_tree(directories.into_iter())
    });
    let shared = Arc::new(Shared {
        listed,
        waiting: AtomicUsize::new(0),
        waiting_limit: WAITING_DIRECTORIES.min(concurrency.maximum / 4),
    });
    let tasks = resolved.into_iter().map(|selected| match selected {
        ResolvedSelection::Missing => unreachable!(),
        ResolvedSelection::Leaf(leaf) => Task::Leaf(leaf, shared.listed.is_some()),
        ResolvedSelection::Directory(directory) => Task::Scan(Arc::new(DirectoryJob {
            selector: directory.selector,
            partials_only: directory.partials_only,
            directory: directory.directory,
            removal: directory
                .remove_selected_directory
                .then_some(directory.name)
                .flatten(),
            label: directory.label,
            parent: None,
            shared: shared.clone(),
            descendant_kept: AtomicBool::new(false),
            remaining: AtomicUsize::new(1),
            retries: AtomicUsize::new(0),
            descendant_failed: AtomicBool::new(false),
            emptied: Mutex::default(),
            renumbers: OnceLock::new(),
        })),
    });

    crate::deletion::workers::Executor::new(concurrency, dry_run)
        .run(tasks, false, &mut |batches| {
            sink(batches.into_iter().flatten().collect())
        })
        .map_err(endpoint_failure)
}

fn process_task(pool: &Arc<Pool>, task: Task) {
    let mut worker = Worker::new(pool);
    let mut next = Some(task);
    while let Some(task) = next {
        do_task(&mut worker, task);
        next = worker.later.pop_back();
    }
}

fn do_task(worker: &mut Worker, task: Task) {
    let pool = worker.pool;
    if pool.is_cancelled() {
        // Only count it as done.
        return match task {
            Task::Leaf(..) => {}
            Task::Scan(job) => parts_done(worker, job, 1),
            Task::Directory { parent, .. } => parts_done(worker, parent, 1),
            Task::Directories(rest) => parts_done(worker, rest.parent, rest.found.len()),
            Task::Contents(contents) => contents_done(worker, contents),
        };
    }
    match task {
        Task::Leaf(leaf, moves) => {
            let (selector, name, label) = (leaf.selector, leaf.name, leaf.label);
            let kind = name.identity.kind();
            worker.report(if pool.dry_run {
                let renumbers = syq_rooted::fs_caps::renumbers_files(name.parent.file());
                would_remove(selector, label, name.identity, name.looks, renumbers)
            } else {
                let looks = (moves && kind == Kind::File).then_some(name.looks);
                match unlink_pinned(&name, false, looks) {
                    Ok(removed) => removal_outcome(selector, label, kind, removed.into(), Some(1)),
                    Err(error) => failed_outcome(selector, label, Some(kind), 1, error),
                }
            });
        }
        Task::Scan(job) => empty_directory(worker, job),
        Task::Directory { parent, name } => enter_directory(worker, parent, name),
        Task::Directories(directories) => {
            // Once others have these, they can finish the directory. What this
            // worker found in it is reported before that.
            worker.send();
            let mut left = Some(directories);
            while let Some(directories) = left {
                let (task, rest) = directories.split_first();
                left = rest;
                let task = pool.submit(task).err();
                if task.is_none() && !pool.is_cancelled() {
                    continue;
                }
                // This worker does that one itself. What is in it comes before
                // the rest, so that few directories are open.
                worker.later.extend(left.map(Task::Directories));
                worker.later.extend(task);
                break;
            }
        }
        Task::Contents(contents) => work_through(worker, contents),
    }
}

/// What has this name in a directory now.
fn look_at(directory: &File, name: &CStr) -> io::Result<RootMetadata> {
    crate::rooted::RemovalEntry::new(directory, name)?.metadata()
}

/// Look at an entry when it is its turn. Nothing happens between that and what
/// is done about it, so it does not matter what had its name when the directory
/// was listed. `prepare` can do something before a file goes, and tells whether
/// that took a moment. Returns `None` if there is nothing to do: it is gone or
/// not to go, or it was reported that it cannot be looked up or that `syq mv`
/// has not copied it.
fn look_up(
    worker: &mut Worker,
    job: &DirectoryJob,
    name: &CStr,
    label: &[u8],
    mut prepare: impl FnMut(&mut Worker, &RootMetadata) -> bool,
) -> Option<RootMetadata> {
    let mut prepared = None;
    loop {
        let metadata = match look_at(&job.directory, name) {
            Ok(metadata) => metadata,
            Err(error) => {
                if error.kind() != io::ErrorKind::NotFound {
                    worker.report_failed(job, label.to_vec(), None, error.into());
                }
                return None;
            }
        };
        let current = identity_from_root(metadata);
        // Other removals also take a file that is being written to.
        let moves = job.shared.listed.is_some();
        let looked = (current, moves.then(|| looks_from_root(metadata)));
        if prepared == Some(looked) {
            return Some(metadata);
        }
        if !current.is_dir() && !job.selects(name.to_bytes(), current.file_type) {
            job.descendant_kept.store(true, Ordering::SeqCst);
            return None;
        }
        if !job.copied(current, looks_from_root(metadata), label) {
            worker.report_kept(job, label.to_vec(), current.kind());
            return None;
        }
        if current.is_dir() {
            // It is checked again once it is open.
            return Some(metadata);
        }
        // To find out whether `syq mv` has copied it takes a moment as well.
        if !prepare(worker, &metadata) && !moves {
            return Some(metadata);
        }
        prepared = Some(looked);
        #[cfg(test)]
        if job.shared.listed.is_some() {
            tests::before_unlink(job.directory.as_raw_fd(), name);
        }
    }
}

/// Remove an entry that was just looked at and is no directory, or in a dry run
/// only say so.
fn remove_entry(
    worker: &mut Worker,
    job: &DirectoryJob,
    name: &CStr,
    label: PathBytes,
    metadata: RootMetadata,
) {
    let current = identity_from_root(metadata);
    if worker.pool.dry_run {
        return worker.report(job.would_remove(label, current, looks_from_root(metadata)));
    }
    let kind = current.kind();
    match unlink(&job.directory, name, false) {
        Ok(removed) => {
            let removed = removed.into();
            worker.report(removal_outcome(job.selector, label, kind, removed, Some(1)));
        }
        Err(error) => worker.report_failed(job, label, Some(kind), error),
    }
}

/// Empty a directory that was found in `parent`, as one part of the removal of
/// that. It is looked up right before it is opened: it can have been replaced
/// since it was listed, and opening a mount point can give another one.
fn enter_directory(worker: &mut Worker, parent: Arc<DirectoryJob>, name: CString) {
    let label = join_label(&parent.label, name.as_bytes());
    let Some(metadata) = look_up(worker, &parent, &name, &label, |_, _| false) else {
        return parts_done(worker, parent, 1);
    };
    let found = identity_from_root(metadata);
    if !found.is_dir() {
        // Something else has its name by now.
        remove_entry(worker, &parent, &name, label, metadata);
        return parts_done(worker, parent, 1);
    }
    match open_found(&parent, name, &label, found) {
        Ok(Some(job)) => {
            // The job holds it as long as it is needed.
            drop(parent);
            empty_directory(worker, job);
        }
        Ok(None) => parts_done(worker, parent, 1),
        Err(error) => {
            worker.report_failed(&parent, label, Some(Kind::Dir), error);
            parts_done(worker, parent, 1);
        }
    }
}

/// Open a directory in `parent` that was `found` there, or say `None` if it is
/// gone.
fn open_found(
    parent: &Arc<DirectoryJob>,
    name: CString,
    label: &[u8],
    found: Identity,
) -> Result<Option<Arc<DirectoryJob>>> {
    let goes = !parent.partials_only || is_cleanable_directory(name.to_bytes());
    if !goes {
        parent.descendant_kept.store(true, Ordering::SeqCst);
    }
    let directory = match open_directory_at(&parent.directory, &name) {
        Ok(directory) => directory,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    require_same_identity(found, identity_from_file(&directory)?, "directory")?;
    let above = parent.removal.as_ref().map(|above| above.identity.dev);
    let renumbers = if above == Some(found.dev) {
        parent.renumbers().into()
    } else {
        OnceLock::new()
    };
    Ok(Some(Arc::new(DirectoryJob {
        selector: parent.selector,
        partials_only: parent.partials_only,
        directory,
        removal: goes.then(|| PinnedName {
            parent: PinnedParent::Directory(parent.clone()),
            name,
            identity: found,
            looks: Looks::default(),
        }),
        label: label.to_vec(),
        parent: Some(parent.clone()),
        shared: parent.shared.clone(),
        descendant_kept: AtomicBool::new(false),
        remaining: AtomicUsize::new(1),
        retries: AtomicUsize::new(0),
        descendant_failed: AtomicBool::new(false),
        emptied: Mutex::default(),
        renumbers,
    })))
}

/// Empty a directory that is open. This is one part of its removal.
fn empty_directory(worker: &mut Worker, job: Arc<DirectoryJob>) {
    if !worker.goes_on() {
        return parts_done(worker, job, 1);
    }
    let Listing {
        names,
        directories,
        others,
    } = match read_directory(&job) {
        Ok(listing) => listing,
        Err(error) => {
            let attempts = job.retries.load(Ordering::SeqCst) as u64 + 1;
            let (label, kind) = (job.label.clone(), Some(Kind::Dir));
            worker.report(failed_outcome(job.selector, label, kind, attempts, error));
            let parent = job.parent.clone();
            drop(job);
            if let Some(parent) = parent {
                parent.descendant_failed.store(true, Ordering::SeqCst);
                parts_done(worker, parent, 1);
            }
            return;
        }
    };
    let parts = directories.len() + usize::from(!others.is_empty());
    if parts == 0 {
        return parts_done(worker, job, 1);
    }
    job.remaining.fetch_add(parts - 1, Ordering::SeqCst);
    let names = Arc::new(names);
    if !others.is_empty() {
        let contents = Contents::new(job.clone(), names.clone(), others);
        worker.later.push_back(Task::Contents(contents));
    }
    // These come first, so that others get something to do.
    if !directories.is_empty() {
        worker.later.push_back(Task::Directories(Directories {
            parent: job,
            names,
            found: directories.into_iter(),
        }));
    }
}

/// Deal with what is left of a directory's entries, and have idle workers join
/// in when enough is left to be worth it. This is one part of the directory's
/// removal.
fn work_through(worker: &mut Worker, contents: Arc<Contents>) {
    let pool = worker.pool;
    let part = contents.begun.fetch_add(1, Ordering::Relaxed);
    while contents.left() > 0 && worker.goes_on() {
        let began = Instant::now();
        let (mut done, mut stepped_out) = (0, false);
        while let Some(entry) = contents.take(part) {
            stepped_out = deal_with(worker, &contents, entry);
            done += 1;
            if stepped_out || pool.is_cancelled() || began.elapsed() >= TURN {
                break;
            }
        }
        let leaves = if stepped_out {
            !contents.step_in(pool)
        } else {
            contents.step_aside(pool)
        };
        if leaves {
            // Enough others are on what is left.
            return contents_done(worker, contents);
        }
        if done != 0 {
            contents.share(pool, began.elapsed() / done);
        }
        worker.hand_out();
    }
    contents.step_out();
    contents_done(worker, contents);
}

/// The part of a directory's removal that was on these entries is done.
fn contents_done(worker: &mut Worker, contents: Arc<Contents>) {
    let job = contents.job.clone();
    // Directories are closed as they go, which this would hold up.
    drop(contents);
    parts_done(worker, job, 1);
}

/// Deal with an entry. Returns whether this worker has stepped out, as it does
/// for a huge file.
fn deal_with(worker: &mut Worker, contents: &Arc<Contents>, name: &CStr) -> bool {
    let pool = worker.pool;
    let job = &contents.job;
    let label = join_label(&job.label, name.to_bytes());
    let mut stepped_out = false;
    let found = look_up(worker, job, name, &label, |worker, metadata| {
        let size = metadata.len.min(HUGE_FILE as u64) as usize;
        if size < SIZE_PER_WORKER || stepped_out || pool.dry_run {
            return false;
        }
        contents.size.fetch_add(size, Ordering::Relaxed);
        if size < HUGE_FILE {
            return false;
        }
        // Neither what is there to report nor the other entries need wait until
        // it is freed.
        let reports = !worker.outcomes.is_empty();
        worker.send();
        if contents.left() > 0 {
            contents.step_out();
            contents.share(pool, TURN);
            stepped_out = true;
        }
        reports || stepped_out
    });
    if let Some(metadata) = found {
        if identity_from_root(metadata).is_dir() {
            job.remaining.fetch_add(1, Ordering::SeqCst);
            let directory = Task::Directory {
                parent: job.clone(),
                name: name.to_owned(),
            };
            worker.later.extend(pool.submit(directory).err());
        } else {
            remove_entry(worker, job, name, label, metadata);
        }
    }
    stepped_out
}

/// Parts of a directory's removal are done: finding what is in it, what a
/// worker did about its entries, or a directory in it. After the last, remove
/// the directory itself, which is a part of its parent's removal in turn.
fn parts_done(worker: &mut Worker, job: Arc<DirectoryJob>, parts: usize) {
    let mut done = Some((job, parts));
    while let Some((job, parts)) = done {
        if job.remaining.load(Ordering::SeqCst) != parts {
            // Another worker may finish it: what was in a directory is
            // reported before the directory.
            worker.send();
        }
        if job.remaining.fetch_sub(parts, Ordering::SeqCst) != parts {
            return;
        }
        done = match job.parent.clone() {
            Some(parent) => {
                let parts = remove_emptied(worker, &parent, job);
                (parts != 0).then_some((parent, parts))
            }
            None => {
                finish_directory(worker, job);
                None
            }
        };
    }
}

/// Remove `job`, which is empty, from its parent, and any others left there
/// meanwhile. Directories leave their parent one at a time, under its lock.
/// Workers that empty its directories together would all wait for that, so
/// once a few remove what is empty, the others leave it to them, unless too
/// many are waiting. Returns how many are gone.
fn remove_emptied(
    worker: &mut Worker,
    parent: &Arc<DirectoryJob>,
    mut job: Arc<DirectoryJob>,
) -> usize {
    {
        let mut emptied = parent.emptied.lock().unwrap();
        let waiting = &parent.shared.waiting;
        let limit = parent.shared.waiting_limit;
        let one_more = |waiting| (waiting < limit).then_some(waiting + 1);
        if emptied.workers >= DIRECTORY_REMOVERS
            && waiting
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, one_more)
                .is_ok()
        {
            worker.send();
            emptied.waiting.push(job);
            return 0;
        }
        emptied.workers += 1;
    }
    let mut gone = 0;
    loop {
        gone += usize::from(finish_directory(worker, job));
        worker.hand_out();
        let mut emptied = parent.emptied.lock().unwrap();
        let Some(next) = emptied.waiting.pop() else {
            emptied.workers -= 1;
            return gone;
        };
        parent.shared.waiting.fetch_sub(1, Ordering::Relaxed);
        job = next;
    }
}

/// Remove a directory once all its parts are done, unless it stays. Returns
/// false if something was added to it since: then it is emptied again.
fn finish_directory(worker: &mut Worker, job: Arc<DirectoryJob>) -> bool {
    let pool = worker.pool;
    if pool.is_cancelled() {
        return true;
    }
    let mut failed = job.descendant_failed.load(Ordering::SeqCst);
    let kept = job.descendant_kept.load(Ordering::SeqCst);
    if let Some(removal) = job.removal.as_ref().filter(|_| !kept) {
        let label = job.label.clone();
        let attempts = job.retries.load(Ordering::SeqCst) as u64 + 1;
        let removed = if pool.dry_run {
            None
        } else {
            Some(remove_directory(removal, &job.directory))
        };
        worker.report(match removed {
            None => job.would_remove(label, removal.identity, removal.looks),
            Some(Ok(removed)) => removal_outcome(
                job.selector,
                label,
                Kind::Dir,
                removed.into(),
                Some(attempts),
            ),
            Some(Err(error)) => {
                if is_directory_not_empty(&error) && !failed && attempts <= RMDIR_RETRIES as u64 {
                    job.retries.fetch_add(1, Ordering::SeqCst);
                    job.remaining.store(1, Ordering::SeqCst);
                    worker.later.push_back(Task::Scan(job));
                    return false;
                }
                failed = true;
                failed_outcome(job.selector, label, Some(Kind::Dir), attempts, error)
            }
        });
    }
    if let Some(parent) = &job.parent {
        if kept {
            parent.descendant_kept.store(true, Ordering::SeqCst);
        }
        if failed {
            parent.descendant_failed.store(true, Ordering::SeqCst);
        }
    }
    true
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RemovePinnedOutcome {
    Removed,
    AlreadyAbsent,
    /// It stays, since it no longer looks as it has to.
    Changed,
}

impl From<RemovePinnedOutcome> for NativeRemoveDisposition {
    fn from(outcome: RemovePinnedOutcome) -> Self {
        match outcome {
            RemovePinnedOutcome::Removed => Self::Removed,
            RemovePinnedOutcome::AlreadyAbsent => Self::AlreadyAbsent,
            RemovePinnedOutcome::Changed => Self::Kept,
        }
    }
}

/// Remove a directory that has been emptied. Where the filesystem reports
/// reliable link counts, one still linked afterwards is reported as a
/// failure: it was renamed, and an entry that took its name was removed.
/// FUSE can synthesize link counts and network filesystems can invalidate
/// removed handles; those cannot prove that a concurrent rename did not
/// leave the directory elsewhere.
fn remove_directory(removal: &PinnedName, directory: &File) -> Result<RemovePinnedOutcome> {
    let outcome = unlink_pinned(removal, true, None)?;
    require_unlinked_directory(directory)?;
    Ok(outcome)
}

/// Remove a name from its parent if it still is what was found there, and still has
/// these `looks`, if any are given.
fn unlink_pinned(
    name: &PinnedName,
    directory: bool,
    looks: Option<Looks>,
) -> Result<RemovePinnedOutcome> {
    let parent = name.parent.file();
    match look_at(parent, &name.name) {
        Ok(current) => {
            let identity = identity_from_root(current);
            require_same_identity(name.identity, identity, "removal target")?;
            if looks.is_some_and(|looks| looks != looks_from_root(current)) {
                return Ok(RemovePinnedOutcome::Changed);
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(RemovePinnedOutcome::AlreadyAbsent)
        }
        Err(error) => return Err(error).context("inspect pinned removal name"),
    }
    unlink(parent, &name.name, directory)
}

/// Remove a name that was just looked at from its directory.
///
/// Looking and `unlinkat` are separate system calls; POSIX has no
/// identity-conditioned unlink, so an entry renamed over the name between
/// them is removed as a single entry (never followed or descended) while the
/// one looked at survives under its new name. No descriptor is held on an
/// entry other than a directory, so such a swap cannot be detected.
///
/// Two selectors that resolve to one entry race here. Linux orders their
/// unlinks so exactly one succeeds and the other is already absent; macOS can
/// report success to both, so the removed and already-absent counts may split
/// differently there. Either way the entry is removed once, and the same
/// outcomes already arise from an unrelated process removing the entry, so
/// the race is not serialized.
fn unlink(parent: &File, name: &CStr, directory: bool) -> Result<RemovePinnedOutcome> {
    #[cfg(test)]
    tests::before_unlink(parent.as_raw_fd(), name);
    let entry = crate::rooted::RemovalEntry::new(parent, name);
    match entry.and_then(|entry| entry.unlink(directory)) {
        Ok(()) => Ok(RemovePinnedOutcome::Removed),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            Ok(RemovePinnedOutcome::AlreadyAbsent)
        }
        Err(error) => Err(error).context("remove pinned object"),
    }
}

/// Local Linux filesystems clear an unlinked directory's link count. NFS and
/// SSHFS can instead invalidate its handle; FUSE can keep a synthetic positive
/// count after removal. Those outcomes must not turn a successful rmdir into
/// a false failure. macOS also keeps the old count and skips this extra check.
#[cfg(target_os = "linux")]
fn require_unlinked_directory(directory: &File) -> Result<()> {
    check_removed_directory(directory.metadata(), || {
        // Probe only the ambiguous positive-link case, not normal local
        // removals. Failure to identify FUSE preserves the original check.
        crate::fsops::file_system_of(directory)
            .is_ok_and(|file_system| file_system.magic() == crate::fsops::FUSE_SUPER_MAGIC)
    })
}

#[cfg(target_os = "linux")]
fn check_removed_directory(
    metadata: io::Result<std::fs::Metadata>,
    is_fuse: impl FnOnce() -> bool,
) -> Result<()> {
    let metadata = match metadata {
        Err(error) if error.raw_os_error() == Some(libc::ESTALE) => return Ok(()),
        result => result.context("inspect removed directory")?,
    };
    if metadata.nlink() != 0 && !is_fuse() {
        bail!(
            "removal target {}:{} is still linked after its name was removed; the selected directory remains under another name",
            metadata.dev(),
            metadata.ino()
        );
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn require_unlinked_directory(_directory: &File) -> Result<()> {
    Ok(())
}

/// Names `clean-partials` removes when they are regular files: copies'
/// partial files and S3 downloads' partial files.
fn is_cleanable_partial(name: &[u8]) -> bool {
    crate::fsops::is_resumable_partial_name(OsStr::from_bytes(name))
}

/// The directories it removes if nothing else is left in them: those that
/// copies staged files in.
fn is_cleanable_directory(name: &[u8]) -> bool {
    crate::fsops::is_stage_directory_name(OsStr::from_bytes(name))
}

fn join_label(parent: &[u8], child: &[u8]) -> PathBytes {
    let mut path = parent.to_vec();
    if !path.is_empty() && !path.ends_with(b"/") {
        path.push(b'/');
    }
    path.extend_from_slice(child);
    path
}

#[cfg(test)]
fn component_cstring(component: &[u8]) -> Result<CString> {
    CString::new(component).context("path component contains NUL")
}

fn open_directory_at(parent: &File, name: &CStr) -> io::Result<File> {
    open_at(
        parent.as_raw_fd(),
        name,
        libc::O_RDONLY
            | libc::O_DIRECTORY
            | libc::O_NOFOLLOW
            | libc::O_NONBLOCK
            | libc::O_NOCTTY
            | libc::O_CLOEXEC,
        0,
    )
}

fn identity_from_file(file: &File) -> Result<Identity> {
    let metadata = file.metadata()?;
    Ok(Identity {
        dev: metadata.dev(),
        ino: metadata.ino(),
        file_type: metadata.mode() & MODE_TYPE_MASK,
    })
}

fn require_same_identity(expected: Identity, actual: Identity, what: &str) -> Result<()> {
    if expected != actual {
        bail!(
            "{what} changed identity (expected {}:{}, found {}:{})",
            expected.dev,
            expected.ino,
            actual.dev,
            actual.ino
        );
    }
    Ok(())
}

/// What a directory holds, by the listing of it. At a mount point that tells
/// what is under it, not what is there. So it is only gone by to tell which
/// entries other workers should get first.
#[derive(Default)]
struct Listing {
    names: Vec<u8>,
    /// Where the names of directories start.
    directories: Vec<usize>,
    /// Where the other names start.
    others: Vec<usize>,
}

impl Listing {
    /// Note an entry of this type (`MODE_*` bits), if the listing tells it.
    fn add(&mut self, job: &DirectoryJob, name: &[u8], file_type: Option<u32>) {
        let directory = file_type == Some(MODE_DIRECTORY);
        // A mount can cover a file with one of another type, but not with a
        // directory. So this one needs no look.
        let file = file_type.is_some() && !directory;
        if job.partials_only && file && !is_cleanable_partial(name) {
            job.descendant_kept.store(true, Ordering::SeqCst);
            return;
        }
        let start = self.names.len();
        self.names.extend_from_slice(name);
        self.names.push(0);
        if directory {
            self.directories.push(start);
        } else {
            self.others.push(start);
        }
    }
}

fn read_directory(job: &DirectoryJob) -> Result<Listing> {
    // Reopen `.` relative to the descriptor held. A selected directory's can
    // share its offset with another one, and after a scan it is at the end.
    // On NFS this also has the server delegate the directory to the client,
    // which then need not ask about it again to look at a name or remove it.
    let directory = open_directory_at(&job.directory, c".")
        .context("open independent removal directory stream")?;
    let mut listing = Listing::default();
    visit_directory_entries(directory, |name, file_type| {
        listing.add(job, name, file_type)
    })
    .context("read removal directory")?;
    Ok(listing)
}

fn is_directory_not_empty(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<io::Error>()
            .and_then(io::Error::raw_os_error)
            .is_some_and(|errno| errno == libc::ENOTEMPTY || errno == libc::EEXIST)
    })
}

#[cfg(test)]
mod tests;
