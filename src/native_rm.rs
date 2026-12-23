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
    directory_names, open_at, retry_zero, stat_dev, stat_mode, MODE_DIRECTORY, MODE_REGULAR,
    MODE_SYMLINK, MODE_TYPE_MASK,
};
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::ffi::{CString, OsStr};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
#[cfg(test)]
use std::sync::{mpsc, Condvar, Mutex};
#[cfg(test)]
use std::time::{Duration, Instant};

const RMDIR_RETRIES: usize = 3;

// Share short sibling batches as copying does. Large files remain separate
// jobs: their block reclamation can run outside the directory's inode lock.
const LEAF_BATCH_FILES: usize = 64;
const LEAF_BATCH_BYTES: u64 = 128 << 10;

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
    #[cfg(test)]
    fn as_raw_fd(&self) -> RawFd {
        self.file().as_raw_fd()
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
    /// The listing this removal is limited to, if any.
    listed: Option<Arc<Listed>>,
    /// Something beneath it is kept, so it stays too.
    descendant_kept: AtomicBool,
    #[cfg(target_os = "linux")]
    leaves: Arc<crate::rooted::directory_gate::Gate>,
}

enum Task {
    Scan(Arc<DirectoryJob>),
    Leaf {
        leaf: PinnedLeaf,
        parent: Option<Arc<DirectoryJob>>,
    },
    Leaves {
        parent: Arc<DirectoryJob>,
        leaves: Vec<PinnedLeaf>,
    },
    Finish(Arc<DirectoryJob>),
}

type Pool = crate::deletion::workers::Pool<Task>;

impl crate::deletion::workers::Work for Task {
    type Outcome = NativeRemoveOutcome;
    fn run(self, pool: &Arc<Pool>) {
        process_task(pool, self);
    }
    fn completed(outcome: &Self::Outcome) -> u64 {
        u64::from(outcome.disposition == NativeRemoveDisposition::Removed)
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

    let tasks = resolved.into_iter().map(|selected| match selected {
        ResolvedSelection::Missing => unreachable!(),
        ResolvedSelection::Leaf(leaf) => Task::Leaf { leaf, parent: None },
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
            listed: listed.clone(),
            descendant_kept: AtomicBool::new(false),
            #[cfg(target_os = "linux")]
            leaves: Arc::new(crate::rooted::directory_gate::Gate::new(4)),
            remaining: AtomicUsize::new(1),
            retries: AtomicUsize::new(0),
            descendant_failed: AtomicBool::new(false),
        })),
    });

    crate::deletion::workers::Executor::new(
        crate::deletion::Concurrency::filesystem(workers),
        dry_run,
    )
    .run(tasks, false, sink)
    .map_err(endpoint_failure)
}

fn process_task(pool: &Arc<Pool>, task: Task) {
    if pool.is_cancelled() {
        match task {
            Task::Scan(job) | Task::Finish(job) => abandon_directory(pool, &job),
            Task::Leaves { parent, leaves } => {
                for _ in leaves {
                    directory_part_done(pool, parent.clone());
                }
            }
            Task::Leaf { parent, .. } => {
                if let Some(parent) = parent {
                    directory_part_done(pool, parent);
                }
            }
        }
        return;
    }
    match task {
        Task::Scan(job) => scan_directory(pool, job),
        Task::Leaf { leaf, parent } => {
            let failed = process_leaf(pool, leaf);
            if let Some(parent) = parent {
                if failed {
                    directory_part_failed(pool, parent);
                } else {
                    directory_part_done(pool, parent);
                }
            }
        }
        Task::Leaves { parent, leaves } => {
            let count = leaves.len();
            let mut failed = false;
            {
                // A turn covers a short batch, avoiding a wakeup for every
                // unlink. Single-file jobs bypass this directory gate.
                #[cfg(target_os = "linux")]
                let _permit = (count > 1).then(|| parent.leaves.acquire());
                for leaf in leaves {
                    failed |= process_leaf(pool, leaf);
                }
            }
            if failed {
                parent.descendant_failed.store(true, Ordering::SeqCst);
            }
            // Finishing may retry a directory scan inline. Release the
            // directory permit before that scan can park for worker capacity.
            for _ in 0..count {
                directory_part_done(pool, parent.clone());
            }
        }
        Task::Finish(job) => finish_directory(pool, job),
    }
}

fn process_leaf(pool: &Pool, leaf: PinnedLeaf) -> bool {
    if pool.is_cancelled() {
        return false;
    }
    let PinnedLeaf {
        selector,
        name,
        _object,
        label,
    } = leaf;
    let kind = name.identity.kind();
    let outcome = if pool.dry_run {
        would_remove(selector, label, name.identity)
    } else {
        match remove_pinned(&name, None) {
            Ok(RemovePinnedOutcome::Removed) => removal_outcome(
                selector,
                label,
                kind,
                NativeRemoveDisposition::Removed,
                Some(1),
            ),
            Ok(RemovePinnedOutcome::AlreadyAbsent) => removal_outcome(
                selector,
                label,
                kind,
                NativeRemoveDisposition::AlreadyAbsent,
                Some(1),
            ),
            Err(error) => failed_outcome(selector, label, Some(kind), 1, error),
        }
    };
    let failed = outcome.disposition == NativeRemoveDisposition::Failed;
    pool.outcome(outcome);
    failed
}

fn scan_directory(pool: &Arc<Pool>, job: Arc<DirectoryJob>) {
    pool.retire_excess();
    let names = match read_directory(&job.directory) {
        Ok(names) => names,
        Err(error) => {
            pool.outcome(failed_outcome(
                job.selector,
                job.label.clone(),
                Some(Kind::Dir),
                job.retries.load(Ordering::SeqCst) as u64 + 1,
                error,
            ));
            finish_parent(pool, &job, true);
            return;
        }
    };
    let batch_files = names
        .len()
        .div_ceil(pool.limit.load(Ordering::Relaxed))
        .clamp(1, LEAF_BATCH_FILES);
    // Tiny batches add coordination without amortizing it, especially on
    // mounted filesystems. Keep small directories independently schedulable.
    let batch_files = if cfg!(target_os = "linux") && batch_files >= 8 {
        batch_files
    } else {
        1
    };
    let mut leaves = Vec::with_capacity(batch_files);
    let mut bytes = 0u64;
    let flush = |leaves: &mut Vec<PinnedLeaf>| {
        if leaves.len() == 1 {
            pool.submit(Task::Leaf {
                leaf: leaves.pop().unwrap(),
                parent: Some(job.clone()),
            });
        } else if !leaves.is_empty() {
            pool.submit(Task::Leaves {
                parent: job.clone(),
                leaves: std::mem::replace(leaves, Vec::with_capacity(batch_files)),
            });
        }
    };
    for (index, component) in names.into_iter().enumerate() {
        // Check at bounded intervals even when entries are skipped. Reading
        // shared admission state for every name adds cache traffic to scanning.
        if index % LEAF_BATCH_FILES == 0 {
            pool.retire_excess();
        }
        if pool.is_cancelled() {
            break;
        }
        let (identity, size) = match scan_metadata_at(job.directory.as_raw_fd(), &component) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => {
                job.descendant_failed.store(true, Ordering::SeqCst);
                pool.outcome(failed_outcome(
                    job.selector,
                    join_label(&job.label, &component),
                    None,
                    1,
                    error.into(),
                ));
                continue;
            }
        };
        if job.partials_only
            && !identity.is_dir()
            && (identity.kind() != Kind::File || !is_cleanable_partial(&component))
        {
            continue;
        }
        if let Some(listed) = &job.listed {
            let label = join_label(&job.label, &component);
            if !listed.holds(identity, &label) {
                job.descendant_kept.store(true, Ordering::SeqCst);
                pool.outcome(kept_outcome(job.selector, label, identity.kind()));
                continue;
            }
        }
        let name = match component_cstring(&component) {
            Ok(name) => name,
            Err(error) => {
                job.descendant_failed.store(true, Ordering::SeqCst);
                pool.outcome(failed_outcome(
                    job.selector,
                    join_label(&job.label, &component),
                    Some(identity.kind()),
                    1,
                    error,
                ));
                continue;
            }
        };
        let pinned = PinnedName {
            parent: PinnedParent::Directory(job.clone()),
            name,
            identity,
        };
        let label = join_label(&job.label, &component);
        job.remaining.fetch_add(1, Ordering::SeqCst);
        if identity.is_dir() {
            let directory = match open_directory_at(&job.directory, &component) {
                Ok(directory) => directory,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    directory_part_done(pool, job.clone());
                    continue;
                }
                Err(error) => {
                    pool.outcome(failed_outcome(
                        job.selector,
                        label,
                        Some(Kind::Dir),
                        1,
                        error.into(),
                    ));
                    directory_part_failed(pool, job.clone());
                    continue;
                }
            };
            match identity_from_file(&directory)
                .and_then(|opened| require_same_identity(identity, opened, "directory"))
            {
                Ok(()) => pool.submit(Task::Scan(Arc::new(DirectoryJob {
                    selector: job.selector,
                    partials_only: job.partials_only,
                    directory,
                    removal: (!job.partials_only).then_some(pinned),
                    label,
                    parent: Some(job.clone()),
                    listed: job.listed.clone(),
                    descendant_kept: AtomicBool::new(false),
                    #[cfg(target_os = "linux")]
                    leaves: Arc::new(crate::rooted::directory_gate::Gate::new(4)),
                    remaining: AtomicUsize::new(1),
                    retries: AtomicUsize::new(0),
                    descendant_failed: AtomicBool::new(false),
                }))),
                Err(error) => {
                    pool.outcome(failed_outcome(
                        job.selector,
                        label,
                        Some(Kind::Dir),
                        1,
                        error,
                    ));
                    directory_part_failed(pool, job.clone());
                }
            }
        } else {
            if bytes.saturating_add(size) > LEAF_BATCH_BYTES {
                flush(&mut leaves);
                bytes = 0;
            }
            leaves.push(PinnedLeaf {
                selector: job.selector,
                name: pinned,
                _object: None,
                label,
            });
            bytes = bytes.saturating_add(size);
            if leaves.len() >= batch_files || bytes >= LEAF_BATCH_BYTES {
                flush(&mut leaves);
                bytes = 0;
            }
        }
    }
    flush(&mut leaves);
    directory_part_done(pool, job);
}

fn finish_directory(pool: &Arc<Pool>, job: Arc<DirectoryJob>) {
    if pool.is_cancelled() {
        abandon_directory(pool, &job);
        return;
    }
    let kept = job.descendant_kept.load(Ordering::SeqCst);
    if kept {
        if let Some(parent) = &job.parent {
            parent.descendant_kept.store(true, Ordering::SeqCst);
        }
    }
    let Some(removal) = job.removal.as_ref().filter(|_| !kept) else {
        finish_parent(pool, &job, job.descendant_failed.load(Ordering::SeqCst));
        return;
    };
    let result = if pool.dry_run {
        Ok(RemovePinnedOutcome::Removed)
    } else {
        remove_pinned(removal, Some(&job.directory))
    };
    match result {
        Ok(_) if pool.dry_run => {
            pool.outcome(would_remove(
                job.selector,
                job.label.clone(),
                removal.identity,
            ));
            finish_parent(pool, &job, job.descendant_failed.load(Ordering::SeqCst));
        }
        Ok(outcome) => {
            let disposition = match outcome {
                RemovePinnedOutcome::Removed => NativeRemoveDisposition::Removed,
                RemovePinnedOutcome::AlreadyAbsent => NativeRemoveDisposition::AlreadyAbsent,
            };
            pool.outcome(removal_outcome(
                job.selector,
                job.label.clone(),
                Kind::Dir,
                disposition,
                Some(job.retries.load(Ordering::SeqCst) as u64 + 1),
            ));
            finish_parent(pool, &job, job.descendant_failed.load(Ordering::SeqCst));
        }
        Err(error)
            if is_directory_not_empty(&error) && !job.descendant_failed.load(Ordering::SeqCst) =>
        {
            let previous_failures = job.retries.fetch_add(1, Ordering::SeqCst);
            if previous_failures < RMDIR_RETRIES {
                job.remaining.store(1, Ordering::SeqCst);
                pool.submit(Task::Scan(job));
            } else {
                pool.outcome(failed_outcome(
                    job.selector,
                    job.label.clone(),
                    Some(Kind::Dir),
                    previous_failures as u64 + 1,
                    error,
                ));
                finish_parent(pool, &job, true);
            }
        }
        Err(error) => {
            pool.outcome(failed_outcome(
                job.selector,
                job.label.clone(),
                Some(Kind::Dir),
                job.retries.load(Ordering::SeqCst) as u64 + 1,
                error,
            ));
            finish_parent(pool, &job, true);
        }
    }
}

fn abandon_directory(pool: &Arc<Pool>, job: &Arc<DirectoryJob>) {
    finish_parent(pool, job, false);
}

fn finish_parent(pool: &Arc<Pool>, job: &DirectoryJob, failed: bool) {
    if let Some(parent) = &job.parent {
        if failed {
            directory_part_failed(pool, parent.clone());
        } else {
            directory_part_done(pool, parent.clone());
        }
    }
}

fn directory_part_failed(pool: &Arc<Pool>, job: Arc<DirectoryJob>) {
    job.descendant_failed.store(true, Ordering::SeqCst);
    directory_part_done(pool, job);
}

fn directory_part_done(pool: &Arc<Pool>, job: Arc<DirectoryJob>) {
    if job.remaining.fetch_sub(1, Ordering::SeqCst) == 1 {
        pool.submit(Task::Finish(job));
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RemovePinnedOutcome {
    Removed,
    AlreadyAbsent,
}

/// Remove one pinned name from its retained parent.
///
/// The identity re-check and `unlinkat` are separate system calls; POSIX has
/// no identity-conditioned unlink, so an entry renamed over the name between
/// them is removed as a single entry (never followed or descended) while the
/// pinned object survives under its new name. For a directory the caller
/// passes the descriptor it holds on the pinned directory. Where the filesystem
/// reports reliable link counts, a pinned directory still linked afterwards
/// is reported as a failure. FUSE can synthesize link counts and network
/// filesystems can invalidate removed handles; those cannot prove that a
/// concurrent rename did not leave the directory elsewhere. Leaves hold
/// no descriptor, so a swapped leaf cannot be detected afterwards.
fn remove_pinned(name: &PinnedName, held_directory: Option<&File>) -> Result<RemovePinnedOutcome> {
    let outcome = unlink_pinned(name, held_directory.is_some())?;
    if let Some(directory) = held_directory {
        require_unlinked_directory(directory)?;
    }
    Ok(outcome)
}

/// Two selectors that resolve to one entry race here. Linux orders their
/// unlinks so exactly one succeeds and the other is already absent; macOS can
/// report success to both, so the removed and already-absent counts may split
/// differently there. Either way the entry is removed once, and the same
/// outcomes already arise from an unrelated process removing the entry, so
/// the race is not serialized.
fn unlink_pinned(name: &PinnedName, directory: bool) -> Result<RemovePinnedOutcome> {
    let entry = crate::rooted::RemovalEntry::new(name.parent.file(), &name.name)
        .context("check pinned removal name")?;
    let current = match entry.metadata() {
        Ok(metadata) => identity_from_root(metadata),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(RemovePinnedOutcome::AlreadyAbsent)
        }
        Err(error) => return Err(error).context("inspect pinned removal name"),
    };
    require_same_identity(name.identity, current, "removal target")?;
    #[cfg(test)]
    tests::before_unlink(name.parent.as_raw_fd(), &name.name);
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

fn component_cstring(component: &[u8]) -> Result<CString> {
    CString::new(component).context("path component contains NUL")
}

fn open_directory_at(parent: &File, component: &[u8]) -> io::Result<File> {
    let component = CString::new(component)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path component contains NUL"))?;
    open_at(
        parent.as_raw_fd(),
        &component,
        libc::O_RDONLY
            | libc::O_DIRECTORY
            | libc::O_NOFOLLOW
            | libc::O_NONBLOCK
            | libc::O_NOCTTY
            | libc::O_CLOEXEC,
        0,
    )
}

fn scan_metadata_at(parent: RawFd, component: &[u8]) -> io::Result<(Identity, u64)> {
    let component = CString::new(component)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path component contains NUL"))?;
    let stat = stat_at_cstring(parent, &component)?;
    Ok((identity_from_stat(&stat), stat.st_size.max(0) as u64))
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

fn stat_at_cstring(parent: RawFd, component: &CString) -> io::Result<libc::stat> {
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

fn read_directory(directory: &File) -> Result<Vec<Vec<u8>>> {
    // A duplicated directory descriptor shares its open-file-description
    // offset. Reopen `.` relative to the pinned descriptor so concurrent
    // scans and retries each have an independent offset.
    let reopened =
        open_directory_at(directory, b".").context("open independent removal directory stream")?;
    directory_names(reopened).context("read removal directory")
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
