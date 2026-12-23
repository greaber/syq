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
    open_at, retry_zero, stat_dev, stat_mode, visit_directory_entries, MODE_DIRECTORY,
    MODE_REGULAR, MODE_SYMLINK, MODE_TYPE_MASK,
};
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io;
use std::ops::Range;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::sync::Mutex;
#[cfg(test)]
use std::sync::{mpsc, Condvar};
use std::time::{Duration, Instant};

const RMDIR_RETRIES: usize = 3;

/// A worker takes up to this many of a directory's entries at a time. Those it
/// has not come to after this long it leaves to others.
const TURN_ENTRIES: usize = 64;
const TURN: Duration = Duration::from_micros(250);

/// Entries leave a directory one at a time, under its lock. A few workers
/// keep that lock busy while others among them check names and free what was
/// removed; any more only wait for it. A worker that is freeing a large file
/// is not counted, and another can take its place.
const DIRECTORY_WORKERS: usize = 4;
/// So do two that remove the emptied directories in it. Workers that emptied
/// others meanwhile leave those to them.
const DIRECTORY_REMOVERS: usize = 2;
/// Each directory left to others stays open meanwhile, so no more than this
/// many are at a time, and fewer where few descriptors are allowed.
const WAITING_DIRECTORIES: usize = 64;

/// Outcomes go to the coordinator together: waking it for each one costs
/// more than removing a small file does. The next outcome after this long
/// takes along those before it.
const REPORT_ENTRIES: usize = 64;
const REPORT_DELAY: Duration = Duration::from_millis(10);

/// The entries a removal may take, listed before something else ran (for
/// `syq mv`, before its copy): any other entry was created or replaced
/// since and is kept, and so is every directory that then still holds
/// something. Each entry is the `listed_key` a dry run reported for it.
#[derive(Debug, Default)]
pub(crate) struct Listed(std::collections::HashSet<[u8; 16]>);

/// An entry's key in a `Listed`: a hash of its path, as removal outcomes
/// spell it, and of the device, inode and file type it had. A file edited
/// in place keeps its key; an entry replaced by another, such as a symlink
/// by a file or a directory by a new directory, counts as new.
fn listed_key(identity: Identity, path: &[u8]) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&identity.dev.to_le_bytes());
    hasher.update(&identity.ino.to_le_bytes());
    hasher.update(&identity.file_type.to_le_bytes());
    hasher.update(path);
    let mut key = [0; 16];
    key.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
    key
}

impl Listed {
    pub(crate) fn insert(&mut self, key: [u8; 16]) {
        self.0.insert(key);
    }

    pub(crate) fn keys(&self) -> impl Iterator<Item = &[u8; 16]> {
        self.0.iter()
    }

    fn holds(&self, identity: Identity, path: &[u8]) -> bool {
        self.0.contains(&listed_key(identity, path))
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
    dev: u64,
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
                    dev: identity.dev,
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
    /// Something beneath it is kept, so it stays too.
    descendant_kept: AtomicBool,
    dev: u64,
    file_system: FileSystem,
    emptied: Mutex<Emptied>,
}

/// What matters here about the filesystem that a directory is on.
#[derive(Clone, Copy)]
struct FileSystem {
    /// Listing a directory gives the inode numbers that `stat` reports for its
    /// files.
    lists_inodes: bool,
    /// Files from this size on are large: freeing what they held takes long.
    large_file: u64,
}

impl DirectoryJob {
    /// Whether an entry in it is to go or, if it is a directory, to be looked
    /// into.
    fn selects(&self, name: &[u8], file_type: u32) -> bool {
        !self.partials_only
            || file_type == MODE_DIRECTORY
            || file_type == MODE_REGULAR && is_cleanable_partial(name)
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

/// An entry found in a directory.
#[derive(Clone, Copy)]
struct Found {
    /// Where its name, which ends in a NUL, starts among the names found.
    name: usize,
    identity: Identity,
}

/// Entries of a directory to look up or to remove. The workers on them each
/// take the next few.
struct Contents {
    job: Arc<DirectoryJob>,
    names: Arc<Vec<u8>>,
    entries: Vec<Found>,
    /// The entries that no worker has taken yet.
    left: Mutex<Vec<Range<usize>>>,
    /// How many workers are on them or were asked to join, without those that
    /// are freeing a large file.
    workers: AtomicUsize,
    look_up: Option<LookUp>,
}

/// Entries that the listing cannot vouch for are looked up before any entry
/// of the directory is removed.
struct LookUp {
    /// The others, and those looked up so far.
    found: Mutex<Vec<Found>>,
    left: AtomicUsize,
}

impl Contents {
    fn new(
        job: Arc<DirectoryJob>,
        names: Arc<Vec<u8>>,
        entries: Vec<Found>,
        look_up: Option<LookUp>,
    ) -> Arc<Self> {
        Arc::new(Self {
            job,
            names,
            left: Mutex::new(std::iter::once(0..entries.len()).collect()),
            entries,
            workers: AtomicUsize::new(1),
            look_up,
        })
    }

    fn name(&self, entry: &Found) -> &CStr {
        found_name(&self.names, entry)
    }

    /// The next entries for one worker, if any are left: only its share of the
    /// last ones, so that those who join in find some too.
    fn take(&self) -> Option<Range<usize>> {
        let mut left = self.left.lock().unwrap();
        let mut taken = left.pop()?;
        let workers = self.workers.load(Ordering::Relaxed);
        let share = taken.len().div_ceil(workers).min(TURN_ENTRIES);
        if taken.len() > share {
            left.push(taken.start + share..taken.end);
            taken.end = taken.start + share;
        }
        Some(taken).filter(|taken| !taken.is_empty())
    }

    /// Leave entries that were taken to whoever comes next.
    fn give_back(&self, entries: Range<usize>) {
        if !entries.is_empty() {
            self.left.lock().unwrap().push(entries);
        }
    }

    /// Count one more worker in, unless there are enough. Entries leave a
    /// directory one at a time, but any number of workers can look them up.
    fn step_in(&self) -> bool {
        let enough = match self.look_up {
            Some(_) => usize::MAX,
            None => DIRECTORY_WORKERS,
        };
        let one_more = |workers| (workers < enough).then_some(workers + 1);
        self.workers
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, one_more)
            .is_ok()
    }

    fn step_out(&self) {
        self.workers.fetch_sub(1, Ordering::Relaxed);
    }

    /// Have idle workers join in, as many as the entries left are worth if
    /// each takes this long.
    fn share(self: &Arc<Self>, pool: &Pool, each: Duration) {
        let left: usize = self.left.lock().unwrap().iter().map(Range::len).sum();
        let turns = each.as_nanos() * left as u128 / TURN.as_nanos();
        for _ in 0..usize::try_from(turns).unwrap_or(usize::MAX).min(left) {
            if !self.step_in() {
                break;
            }
            self.job.remaining.fetch_add(1, Ordering::SeqCst);
            if !pool.offer(Task::Contents(self.clone())) {
                self.step_out();
                self.job.remaining.fetch_sub(1, Ordering::SeqCst);
                break;
            }
        }
    }
}

fn found_name<'a>(names: &'a [u8], entry: &Found) -> &'a CStr {
    CStr::from_bytes_until_nul(&names[entry.name..]).expect("a found name ends in a NUL")
}

/// Directories found in one, which are to be emptied.
struct Directories {
    parent: Arc<DirectoryJob>,
    names: Arc<Vec<u8>>,
    found: std::vec::IntoIter<Found>,
}

impl Iterator for Directories {
    type Item = Task;

    fn next(&mut self) -> Option<Task> {
        let found = self.found.next()?;
        Some(Task::Directory {
            parent: self.parent.clone(),
            name: found_name(&self.names, &found).to_owned(),
            identity: found.identity,
        })
    }
}

enum Task {
    /// Remove a selected entry that is not a directory.
    Leaf(PinnedLeaf),
    /// Empty an open directory, and then remove it if it is to go.
    Scan(Arc<DirectoryJob>),
    /// Do that with a directory found in another one.
    Directory {
        parent: Arc<DirectoryJob>,
        name: CString,
        identity: Identity,
    },
    /// Do that with all of these, some of which others may do. This one is
    /// never queued.
    Directories(Directories),
    /// Look up or remove a directory's entries, along with others.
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
    /// What it goes on to do itself, the next one last. Doing that where it
    /// turns up would nest as deep as the tree is.
    later: Vec<Task>,
}

impl<'a> Worker<'a> {
    fn new(pool: &'a Arc<Pool>) -> Self {
        Self {
            pool,
            outcomes: Vec::new(),
            since: Instant::now(),
            later: Vec::new(),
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
        listed_key: None,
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
        listed_key: None,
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
        listed_key: None,
    }
}

/// A dry run's outcome for `identity` at `path`, with the key that limits a
/// later removal to that same entry.
fn would_remove(selector: u64, path: PathBytes, identity: Identity) -> NativeRemoveOutcome {
    let listed_key = Some(listed_key(identity, &path));
    NativeRemoveOutcome {
        listed_key,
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

/// `remove`, limited to the entries in `listed` when it is given: others,
/// created since the listing, are reported as kept, and a directory is
/// removed only when nothing in it is kept.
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
                listed_key: None,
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
                    listed_key: None,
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
            let (selector, label, identity) = match selected {
                ResolvedSelection::Leaf(leaf) => (leaf.selector, &leaf.label, leaf.name.identity),
                ResolvedSelection::Directory(PinnedDirectory {
                    selector,
                    label,
                    name: Some(name),
                    remove_selected_directory: true,
                    ..
                }) => (*selector, label, name.identity),
                _ => return true,
            };
            if listed.holds(identity, label) {
                return true;
            }
            kept.push(kept_outcome(selector, label.clone(), identity.kind()));
            false
        });
        if !kept.is_empty() {
            sink(kept)?;
        }
    }

    let concurrency = crate::deletion::Concurrency::filesystem(workers);
    let shared = Arc::new(Shared {
        listed,
        waiting: AtomicUsize::new(0),
        waiting_limit: WAITING_DIRECTORIES.min(concurrency.maximum / 4),
    });
    let tasks = resolved.into_iter().map(|selected| match selected {
        ResolvedSelection::Missing => unreachable!(),
        ResolvedSelection::Leaf(leaf) => Task::Leaf(leaf),
        ResolvedSelection::Directory(directory) => Task::Scan(Arc::new(DirectoryJob {
            selector: directory.selector,
            partials_only: directory.partials_only,
            dev: directory.dev,
            file_system: FileSystem::of(&directory.directory),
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
        next = worker.later.pop();
    }
}

fn do_task(worker: &mut Worker, task: Task) {
    let pool = worker.pool;
    if pool.is_cancelled() {
        // Only count it as done.
        return match task {
            Task::Leaf(_) => {}
            Task::Scan(job) => parts_done(worker, job, 1),
            Task::Directory { parent, .. } => parts_done(worker, parent, 1),
            Task::Directories(rest) => parts_done(worker, rest.parent, rest.found.len()),
            Task::Contents(contents) => parts_done(worker, contents.job.clone(), 1),
        };
    }
    match task {
        Task::Leaf(PinnedLeaf {
            selector,
            name,
            label,
            ..
        }) => {
            let remove = || unlink_pinned(&name, false);
            let removed = (!pool.dry_run).then(remove).transpose();
            worker.report(leaf_outcome(selector, label, name.identity, removed));
        }
        Task::Scan(job) => empty_directory(worker, job),
        Task::Directory {
            parent,
            name,
            identity,
        } => match enter_directory(&parent, name, identity) {
            Ok(Some(job)) => empty_directory(worker, job),
            Ok(None) => parts_done(worker, parent, 1),
            Err(outcome) => {
                parent.descendant_failed.store(true, Ordering::SeqCst);
                worker.report(*outcome);
                parts_done(worker, parent, 1);
            }
        },
        Task::Directories(mut rest) => {
            while let Some(task) = rest.next() {
                if let Err(task) = pool.submit(task) {
                    // This worker does that one itself. What is in it comes
                    // before the rest, so that few directories are open.
                    if !rest.found.as_slice().is_empty() {
                        worker.later.push(Task::Directories(rest));
                    }
                    worker.later.push(task);
                    break;
                }
            }
        }
        Task::Contents(contents) => work_through(worker, contents),
    }
}

/// Open a directory found in `parent` to empty it, or `None` if it is gone.
fn enter_directory(
    parent: &Arc<DirectoryJob>,
    name: CString,
    identity: Identity,
) -> Result<Option<Arc<DirectoryJob>>, Box<NativeRemoveOutcome>> {
    let label = join_label(&parent.label, name.as_bytes());
    let failed = |label, error| {
        let kind = Some(Kind::Dir);
        Box::new(failed_outcome(parent.selector, label, kind, 1, error))
    };
    let directory = match open_directory_at(&parent.directory, &name) {
        Ok(directory) => directory,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(failed(label, error.into())),
    };
    let opened = identity_from_file(&directory)
        .and_then(|opened| require_same_identity(identity, opened, "directory").map(|()| opened));
    let opened = match opened {
        Ok(opened) => opened,
        Err(error) => return Err(failed(label, error)),
    };
    Ok(Some(Arc::new(DirectoryJob {
        selector: parent.selector,
        partials_only: parent.partials_only,
        dev: opened.dev,
        file_system: if opened.dev == parent.dev {
            parent.file_system
        } else {
            FileSystem::of(&directory)
        },
        directory,
        removal: (!parent.partials_only).then(|| PinnedName {
            parent: PinnedParent::Directory(parent.clone()),
            name,
            identity: opened,
        }),
        label,
        parent: Some(parent.clone()),
        shared: parent.shared.clone(),
        descendant_kept: AtomicBool::new(false),
        remaining: AtomicUsize::new(1),
        retries: AtomicUsize::new(0),
        descendant_failed: AtomicBool::new(false),
        emptied: Mutex::default(),
    })))
}

/// Whether something is mounted over this name. A listing names what lies
/// under the mount.
#[cfg(target_os = "linux")]
fn is_mount_point(parent: &File, name: &CStr) -> bool {
    let mut stat = std::mem::MaybeUninit::<libc::statx>::zeroed();
    // SAFETY: statx reads the NUL-terminated name and writes only into the
    // local structure, which is plain data.
    let asked = retry_zero(|| unsafe {
        libc::statx(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT,
            0,
            stat.as_mut_ptr(),
        )
    });
    let root = libc::STATX_ATTR_MOUNT_ROOT as u64;
    asked.is_ok() && unsafe { stat.assume_init() }.stx_attributes & root != 0
}

#[cfg(not(target_os = "linux"))]
fn is_mount_point(_parent: &File, _name: &CStr) -> bool {
    false
}

impl FileSystem {
    const UNKNOWN: Self = Self {
        lists_inodes: false,
        large_file: 128 << 10,
    };

    #[cfg(target_os = "linux")]
    fn of(directory: &File) -> Self {
        crate::fsops::file_system_of(directory).map_or(Self::UNKNOWN, |file_system| {
            let facts = file_system.facts();
            Self {
                lists_inodes: facts.listed_inodes,
                large_file: facts.large_to_remove,
            }
        })
    }

    #[cfg(not(target_os = "linux"))]
    fn of(_directory: &File) -> Self {
        Self::UNKNOWN
    }
}

fn leaf_outcome(
    selector: u64,
    label: PathBytes,
    identity: Identity,
    removed: Result<Option<RemovePinnedOutcome>>,
) -> NativeRemoveOutcome {
    let disposition = match removed {
        Ok(None) => return would_remove(selector, label, identity),
        Ok(Some(RemovePinnedOutcome::Removed)) => NativeRemoveDisposition::Removed,
        Ok(Some(RemovePinnedOutcome::AlreadyAbsent)) => NativeRemoveDisposition::AlreadyAbsent,
        Ok(Some(RemovePinnedOutcome::Kept)) => {
            return kept_outcome(selector, label, identity.kind());
        }
        Err(error) => return failed_outcome(selector, label, Some(identity.kind()), 1, error),
    };
    removal_outcome(selector, label, identity.kind(), disposition, Some(1))
}

/// Remove an entry that is not a directory, or in a dry run (`None`) do
/// nothing.
fn remove_entry(
    pool: &Pool,
    parent: &File,
    name: &CStr,
    check: impl FnOnce(Identity, u64) -> Result<bool>,
) -> Result<Option<RemovePinnedOutcome>> {
    if pool.dry_run {
        return Ok(None);
    }
    unlink_checked(parent, name, false, check).map(Some)
}

/// Empty a directory that is open. This is one part of its removal.
fn empty_directory(worker: &mut Worker, job: Arc<DirectoryJob>) {
    if !worker.goes_on() {
        return parts_done(worker, job, 1);
    }
    match read_directory(&job, worker.pool.dry_run) {
        Ok(Listing {
            names,
            found,
            unknown,
        }) => {
            let names = Arc::new(names);
            if unknown.is_empty() {
                return remove_found(worker, job, names, found);
            }
            let look_up = LookUp {
                left: AtomicUsize::new(unknown.len()),
                found: Mutex::new(found),
            };
            work_through(worker, Contents::new(job, names, unknown, Some(look_up)));
        }
        Err(error) => {
            let attempts = job.retries.load(Ordering::SeqCst) as u64 + 1;
            let (label, kind) = (job.label.clone(), Some(Kind::Dir));
            worker.report(failed_outcome(job.selector, label, kind, attempts, error));
            finish_parent(worker, &job, true);
        }
    }
}

/// Go on with a directory now that it is known what is in it: hand out the
/// directories, and remove the others. The part of its removal that found
/// them goes on in these.
fn remove_found(
    worker: &mut Worker,
    job: Arc<DirectoryJob>,
    names: Arc<Vec<u8>>,
    mut entries: Vec<Found>,
) {
    let mut directories = Vec::new();
    entries.retain(|entry| {
        let identity = entry.identity;
        if let Some(listed) = &job.shared.listed {
            let label = join_label(&job.label, found_name(&names, entry).to_bytes());
            if !listed.holds(identity, &label) {
                job.descendant_kept.store(true, Ordering::SeqCst);
                worker.report(kept_outcome(job.selector, label, identity.kind()));
                return false;
            }
        }
        if identity.is_dir() {
            directories.push(*entry);
        }
        !identity.is_dir()
    });
    let parts = directories.len() + usize::from(!entries.is_empty());
    if parts == 0 {
        return parts_done(worker, job, 1);
    }
    job.remaining.fetch_add(parts - 1, Ordering::SeqCst);
    if !entries.is_empty() {
        let contents = Contents::new(job.clone(), names.clone(), entries, None);
        worker.later.push(Task::Contents(contents));
    }
    if !directories.is_empty() {
        worker.later.push(Task::Directories(Directories {
            parent: job,
            names,
            found: directories.into_iter(),
        }));
    }
}

/// Look up or remove what is left of a directory's entries, a few at a time,
/// and have idle workers join in when enough is left to be worth it. Whoever
/// looks up the last one goes on with what was found. This is one part of the
/// directory's removal.
fn work_through(worker: &mut Worker, contents: Arc<Contents>) {
    while worker.goes_on() {
        let Some(taken) = contents.take() else {
            break;
        };
        let began = Instant::now();
        let done = match &contents.look_up {
            Some(look_up) => {
                let done = look_up_entries(worker, &contents, look_up, taken, began);
                if look_up.left.fetch_sub(done, Ordering::SeqCst) == done {
                    // That was the last of them.
                    let found = std::mem::take(&mut *look_up.found.lock().unwrap());
                    let (job, names) = (contents.job.clone(), contents.names.clone());
                    return remove_found(worker, job, names, found);
                }
                done
            }
            None => {
                let (done, stepped_out) = remove_entries(worker, &contents, taken, began);
                if stepped_out && !contents.step_in() {
                    // Enough others are on what is left.
                    return parts_done(worker, contents.job.clone(), 1);
                }
                done
            }
        };
        contents.share(worker.pool, began.elapsed() / done as u32);
    }
    contents.step_out();
    parts_done(worker, contents.job.clone(), 1);
}

/// Look up entries until the turn that `began` is over, and leave out those
/// that are gone. Returns how many were looked up.
fn look_up_entries(
    worker: &mut Worker,
    contents: &Contents,
    look_up: &LookUp,
    mut taken: Range<usize>,
    began: Instant,
) -> usize {
    let job = &contents.job;
    let mut found = Vec::with_capacity(taken.len());
    let mut done = 0;
    while let Some(index) = taken.next() {
        let entry = &contents.entries[index];
        let name = contents.name(entry);
        match stat_at_cstring(job.directory.as_raw_fd(), name) {
            Ok(stat) => {
                let identity = identity_from_stat(&stat);
                if job.selects(name.to_bytes(), identity.file_type) {
                    found.push(Found {
                        name: entry.name,
                        identity,
                    });
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                job.descendant_failed.store(true, Ordering::SeqCst);
                let label = join_label(&job.label, name.to_bytes());
                worker.report(failed_outcome(job.selector, label, None, 1, error.into()));
            }
        }
        done += 1;
        if began.elapsed() >= TURN {
            contents.give_back(std::mem::take(&mut taken));
        }
    }
    look_up.found.lock().unwrap().append(&mut found);
    done
}

/// Whether what has this name now is to go, when it is about to be removed.
/// `found` is what had it when the directory was listed.
fn still_to_go(
    job: &DirectoryJob,
    name: &CStr,
    found: Identity,
    current: Identity,
) -> Result<bool> {
    if current == found {
        return Ok(true);
    }
    if job.shared.listed.is_some() {
        // `syq mv` has not copied what replaced it. Over a mount point the
        // listing named what is under it, and the kernel refuses to remove it.
        return Ok(is_mount_point(&job.directory, name));
    }
    // Any other removal takes what is there by now, as long as that is
    // something of the kind selected and has no contents of its own.
    if current.is_dir() || job.partials_only && current.kind() != Kind::File {
        require_same_identity(found, current, "removal target")?;
    }
    Ok(true)
}

/// Remove entries that are not directories, until the turn that `began` is
/// over. Returns how many were done, and whether the last was a large file, for
/// which this worker stepped out.
fn remove_entries(
    worker: &mut Worker,
    contents: &Arc<Contents>,
    mut taken: Range<usize>,
    began: Instant,
) -> (usize, bool) {
    let pool = worker.pool;
    let job = &contents.job;
    let mut done = 0;
    let mut large = false;
    while let Some(index) = taken.next() {
        let entry = &contents.entries[index];
        let (name, mut identity) = (contents.name(entry), entry.identity);
        let mut check = |current| {
            let found = std::mem::replace(&mut identity, current);
            still_to_go(job, name, found, current)
        };
        let mut removed = remove_entry(pool, &job.directory, name, |current, size| {
            let goes = check(current)?;
            large = goes && size >= job.file_system.large_file;
            Ok(goes && !large)
        });
        if large {
            // Neither the other entries nor what is there to report need wait
            // until it is freed. Asking others to join takes a moment, so what
            // has the name is checked again.
            worker.send();
            contents.give_back(std::mem::take(&mut taken));
            contents.step_out();
            contents.share(pool, TURN);
            removed = remove_entry(pool, &job.directory, name, |current, _| check(current));
        }
        match removed {
            Err(_) => job.descendant_failed.store(true, Ordering::SeqCst),
            Ok(Some(RemovePinnedOutcome::Kept)) => {
                job.descendant_kept.store(true, Ordering::SeqCst);
            }
            Ok(_) => {}
        }
        let label = join_label(&job.label, name.to_bytes());
        worker.report(leaf_outcome(job.selector, label, identity, removed));
        done += 1;
        if pool.is_cancelled() || began.elapsed() >= TURN {
            contents.give_back(std::mem::take(&mut taken));
        }
    }
    (done, large)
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
        let mut emptied = parent.emptied.lock().unwrap();
        let Some(next) = emptied.waiting.pop() else {
            emptied.workers -= 1;
            return gone;
        };
        parent.shared.waiting.fetch_sub(1, Ordering::Relaxed);
        job = next;
    }
}

fn finish_parent(worker: &mut Worker, job: &DirectoryJob, failed: bool) {
    if let Some(parent) = &job.parent {
        if failed {
            parent.descendant_failed.store(true, Ordering::SeqCst);
        }
        parts_done(worker, parent.clone(), 1);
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
        let disposition = |outcome| match outcome {
            RemovePinnedOutcome::Removed => NativeRemoveDisposition::Removed,
            RemovePinnedOutcome::AlreadyAbsent => NativeRemoveDisposition::AlreadyAbsent,
            RemovePinnedOutcome::Kept => unreachable!("a directory is kept before this"),
        };
        worker.report(match removed {
            None => would_remove(job.selector, label, removal.identity),
            Some(Ok(outcome)) => removal_outcome(
                job.selector,
                label,
                Kind::Dir,
                disposition(outcome),
                Some(attempts),
            ),
            Some(Err(error)) => {
                if is_directory_not_empty(&error) && !failed && attempts <= RMDIR_RETRIES as u64 {
                    job.retries.fetch_add(1, Ordering::SeqCst);
                    job.remaining.store(1, Ordering::SeqCst);
                    worker.later.push(Task::Scan(job));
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
    /// It is not to go.
    Kept,
}

/// Remove a directory that has been emptied. Where the filesystem reports
/// reliable link counts, one still linked afterwards is reported as a
/// failure: it was renamed, and an entry that took its name was removed.
/// FUSE can synthesize link counts and network filesystems can invalidate
/// removed handles; those cannot prove that a concurrent rename did not
/// leave the directory elsewhere.
fn remove_directory(removal: &PinnedName, directory: &File) -> Result<RemovePinnedOutcome> {
    let outcome = unlink_pinned(removal, true)?;
    require_unlinked_directory(directory)?;
    Ok(outcome)
}

/// Remove a name from its parent if it still is what was found there.
fn unlink_pinned(name: &PinnedName, directory: bool) -> Result<RemovePinnedOutcome> {
    unlink_checked(name.parent.file(), &name.name, directory, |current, _| {
        require_same_identity(name.identity, current, "removal target").map(|()| true)
    })
}

/// Remove a name from its parent if `check` accepts the identity and size
/// that it has now. It says false if what is there is to stay.
///
/// The check and `unlinkat` are separate system calls; POSIX has no
/// identity-conditioned unlink, so an entry renamed over the name between
/// them is removed as a single entry (never followed or descended) while the
/// checked object survives under its new name. No descriptor is held on an
/// entry other than a directory, so such a swap cannot be detected.
///
/// Two selectors that resolve to one entry race here. Linux orders their
/// unlinks so exactly one succeeds and the other is already absent; macOS can
/// report success to both, so the removed and already-absent counts may split
/// differently there. Either way the entry is removed once, and the same
/// outcomes already arise from an unrelated process removing the entry, so
/// the race is not serialized.
fn unlink_checked(
    parent: &File,
    name: &CStr,
    directory: bool,
    check: impl FnOnce(Identity, u64) -> Result<bool>,
) -> Result<RemovePinnedOutcome> {
    let entry =
        crate::rooted::RemovalEntry::new(parent, name).context("check pinned removal name")?;
    match entry.metadata() {
        Ok(metadata) => {
            if !check(identity_from_root(metadata), metadata.len)? {
                return Ok(RemovePinnedOutcome::Kept);
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(RemovePinnedOutcome::AlreadyAbsent)
        }
        Err(error) => return Err(error).context("inspect pinned removal name"),
    }
    #[cfg(test)]
    tests::before_unlink(parent.as_raw_fd(), name);
    entry
        .unlink(directory)
        .map(|()| RemovePinnedOutcome::Removed)
        .or_else(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                Ok(RemovePinnedOutcome::AlreadyAbsent)
            } else {
                Err(error)
            }
        })
        .context("remove pinned object")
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

#[cfg(test)]
fn metadata_at(parent: RawFd, component: &[u8]) -> io::Result<Identity> {
    let component = CString::new(component)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path component contains NUL"))?;
    metadata_at_cstring(parent, &component)
}

#[cfg(test)]
fn metadata_at_cstring(parent: RawFd, component: &CString) -> io::Result<Identity> {
    stat_at_cstring(parent, component).map(|stat| identity_from_stat(&stat))
}

fn stat_at_cstring(parent: RawFd, component: &CStr) -> io::Result<libc::stat> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    retry_zero(|| unsafe {
        libc::fstatat(
            parent,
            component.as_ptr(),
            &mut stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    })?;
    Ok(stat)
}

fn identity_from_file(file: &File) -> Result<Identity> {
    let metadata = file.metadata()?;
    Ok(Identity {
        dev: metadata.dev(),
        ino: metadata.ino(),
        file_type: metadata.mode() & MODE_TYPE_MASK,
    })
}

fn identity_from_stat(stat: &libc::stat) -> Identity {
    Identity {
        dev: stat_dev(stat),
        ino: stat.st_ino,
        file_type: stat_mode(stat) & MODE_TYPE_MASK,
    }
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

/// What a directory holds, by the listing of it.
#[derive(Default)]
struct Listing {
    names: Vec<u8>,
    found: Vec<Found>,
    /// Entries to look up. The listing cannot vouch for directories, since at
    /// a mount point or a Btrfs subvolume it names what is under that. For
    /// other entries their type is enough, except where a listing for `syq mv`
    /// is made or gone by and the filesystem can list other inode numbers than
    /// `stat` reports.
    unknown: Vec<Found>,
}

fn read_directory(job: &DirectoryJob, dry_run: bool) -> Result<Listing> {
    // Reopen `.` relative to the descriptor held. A selected directory's can
    // share its offset with another one, and after a scan it is at the end.
    // On NFS this also has the server delegate the directory to the client,
    // which then need not ask about it again to look at a name or remove it.
    let directory = open_directory_at(&job.directory, c".")
        .context("open independent removal directory stream")?;
    let by_inode = dry_run || job.shared.listed.is_some();
    let vouches = job.file_system.lists_inodes;
    let mut listing = Listing::default();
    visit_directory_entries(directory, |name, file_type, ino| {
        if file_type.is_some_and(|file_type| !job.selects(name, file_type)) {
            return;
        }
        let known = file_type.filter(|&kind| kind != MODE_DIRECTORY && (vouches || !by_inode));
        let entry = Found {
            name: listing.names.len(),
            identity: Identity {
                dev: job.dev,
                ino,
                file_type: known.unwrap_or(0),
            },
        };
        listing.names.extend_from_slice(name);
        listing.names.push(0);
        match known {
            Some(_) => listing.found.push(entry),
            None => listing.unknown.push(entry),
        }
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
