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
use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io;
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

/// A worker emptying a directory takes this many entries at a time at most,
/// and fewer where that many keep it busy for longer than this.
const TURN_ENTRIES: usize = 64;
const TURN: Duration = Duration::from_micros(250);

/// Entries leave a directory one at a time, under its lock. A few workers
/// keep that lock busy while others among them check names and free what was
/// removed; any more only wait for it.
const DIRECTORY_WORKERS: usize = 4;
/// So do two that remove the emptied directories in it. Workers that emptied
/// others meanwhile leave those to them.
const DIRECTORY_REMOVERS: usize = 2;
/// Freeing the blocks of files from this size on takes longer than removing
/// their names, and needs no lock.
const LARGE_FILE: u64 = 128 << 10;

/// Outcomes go to the coordinator together: waking it for each one costs
/// more than removing a small file does. None waits for longer than this.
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
    File(File),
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

struct Resolver {
    resolver: OperatorResolver,
    confined: bool,
    symlink_policy: OperatorSymlinkPolicy,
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

    fn resolve(
        &self,
        selector: u64,
        selection: &NativeRemoveSelection,
        traces: &mut Vec<String>,
    ) -> Result<ResolvedSelection> {
        validate_selector(&selection.path, self.confined)?;
        let label = selection.path.clone();
        let path = crate::fsops::resolve(&selection.path);
        let mut hops = Vec::new();
        let final_component = OperatorFinalComponent::Entry {
            follow_symlink: false,
        };
        let resolved = if path.is_absolute() {
            OperatorResolver::resolve_process(
                path.as_os_str().as_bytes(),
                self.symlink_policy,
                final_component,
                true,
                &mut hops,
            )
        } else {
            self.resolver.resolve(
                path.as_os_str().as_bytes(),
                final_component,
                true,
                &mut hops,
            )
        };
        append_selector_hops(&selection.path, &hops, traces);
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
                let (name, object) = pinned_name_from_root(leaf);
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
                let name = name.map(|name| pinned_name_from_root(name).0);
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
            parent: PinnedParent::File(parent),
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
    dev: u64,
    /// Listing it gives the inode numbers that `stat` reports.
    lists_inodes: bool,
    emptied: Mutex<Emptied>,
}

/// Directories found in one, that are empty now and can be removed.
#[derive(Default)]
struct Emptied {
    /// Left to the workers that are removing others.
    waiting: Vec<Arc<DirectoryJob>>,
    workers: usize,
}

/// An entry found in a directory.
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
    next: AtomicUsize,
    workers: AtomicUsize,
    /// Where the listing cannot vouch for its entries, each is looked up
    /// before any is removed.
    look_up: Option<LookUp>,
}

struct LookUp {
    found: Mutex<Vec<Found>>,
    left: AtomicUsize,
}

impl Contents {
    fn new(
        job: &Arc<DirectoryJob>,
        names: &Arc<Vec<u8>>,
        entries: Vec<Found>,
        look_up: bool,
    ) -> Arc<Self> {
        let left = AtomicUsize::new(entries.len());
        Arc::new(Self {
            job: job.clone(),
            names: names.clone(),
            entries,
            next: AtomicUsize::new(0),
            workers: AtomicUsize::new(1),
            look_up: look_up.then(|| LookUp {
                found: Mutex::default(),
                left,
            }),
        })
    }

    fn name(&self, entry: &Found) -> &CStr {
        found_name(&self.names, entry)
    }
}

fn found_name<'a>(names: &'a [u8], entry: &Found) -> &'a CStr {
    CStr::from_bytes_until_nul(&names[entry.name..]).expect("a found name ends in a NUL")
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
    /// Help with a directory's entries.
    Contents(Arc<Contents>),
}

type Pool = crate::deletion::workers::Pool<Task>;

impl crate::deletion::workers::Work for Task {
    type Outcome = Vec<NativeRemoveOutcome>;
    fn run(self, pool: &Arc<Pool>) {
        process_task(pool, self);
    }
    fn completed(outcomes: &Self::Outcome) -> u64 {
        let removed = |outcome: &&NativeRemoveOutcome| {
            outcome.disposition == NativeRemoveDisposition::Removed
        };
        outcomes.iter().filter(removed).count() as u64
    }
}

/// The outcomes one task has not sent to the coordinator yet.
struct Report<'a> {
    pool: &'a Arc<Pool>,
    outcomes: Vec<NativeRemoveOutcome>,
    since: Instant,
}

impl<'a> Report<'a> {
    fn new(pool: &'a Arc<Pool>) -> Self {
        Self {
            pool,
            outcomes: Vec::new(),
            since: Instant::now(),
        }
    }

    fn push(&mut self, outcome: NativeRemoveOutcome) {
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
    fn retire_excess(&mut self) {
        if self.pool.has_excess() {
            self.send();
            self.pool.retire_excess();
        }
    }
}

impl Drop for Report<'_> {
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
    for (index, selection) in selections.iter().enumerate() {
        let selector = index as u64;
        let resolution = match resolver.resolve(selector, selection, &mut traces) {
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
        ResolvedSelection::Leaf(leaf) => Task::Leaf(leaf),
        ResolvedSelection::Directory(directory) => Task::Scan(Arc::new(DirectoryJob {
            selector: directory.selector,
            partials_only: directory.partials_only,
            dev: directory.dev,
            lists_inodes: lists_inodes(&directory.directory),
            directory: directory.directory,
            removal: directory
                .remove_selected_directory
                .then_some(directory.name)
                .flatten(),
            label: directory.label,
            parent: None,
            listed: listed.clone(),
            descendant_kept: AtomicBool::new(false),
            remaining: AtomicUsize::new(1),
            retries: AtomicUsize::new(0),
            descendant_failed: AtomicBool::new(false),
            emptied: Mutex::default(),
        })),
    });

    crate::deletion::workers::Executor::new(
        crate::deletion::Concurrency::filesystem(workers),
        dry_run,
    )
    .run(tasks, false, &mut |batches| {
        sink(batches.into_iter().flatten().collect())
    })
    .map_err(endpoint_failure)
}

fn process_task(pool: &Arc<Pool>, task: Task) {
    let mut report = Report::new(pool);
    let report = &mut report;
    match task {
        Task::Leaf(leaf) => {
            if !pool.is_cancelled() {
                let PinnedName {
                    parent,
                    name,
                    identity,
                } = leaf.name;
                let removed = remove_entry(pool, parent.file(), &name, |current, _| {
                    require_same_identity(identity, current, "removal target")
                });
                report.push(leaf_outcome(leaf.selector, leaf.label, identity, removed));
            }
        }
        Task::Scan(job) => empty_directory(report, job),
        Task::Directory {
            parent,
            name,
            identity,
        } => match enter_directory(&parent, name, identity) {
            _ if pool.is_cancelled() => part_done(report, parent),
            Ok(Some(job)) => empty_directory(report, job),
            Ok(None) => part_done(report, parent),
            Err(outcome) => {
                parent.descendant_failed.store(true, Ordering::SeqCst);
                report.push(*outcome);
                part_done(report, parent);
            }
        },
        Task::Contents(contents) => {
            work_through(report, &contents);
            part_done(report, contents.job.clone());
        }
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
    let opened = identity_from_file(&directory).and_then(|opened| {
        require_same_identity(parent.now(identity, opened), opened, "directory").map(|()| opened)
    });
    let opened = match opened {
        Ok(opened) => opened,
        Err(error) => return Err(failed(label, error)),
    };
    Ok(Some(Arc::new(DirectoryJob {
        selector: parent.selector,
        partials_only: parent.partials_only,
        dev: opened.dev,
        lists_inodes: if opened.dev == parent.dev {
            parent.lists_inodes
        } else {
            lists_inodes(&directory)
        },
        directory,
        removal: (!parent.partials_only).then(|| PinnedName {
            parent: PinnedParent::Directory(parent.clone()),
            name,
            identity: opened,
        }),
        label,
        parent: Some(parent.clone()),
        listed: parent.listed.clone(),
        descendant_kept: AtomicBool::new(false),
        remaining: AtomicUsize::new(1),
        retries: AtomicUsize::new(0),
        descendant_failed: AtomicBool::new(false),
        emptied: Mutex::default(),
    })))
}

impl DirectoryJob {
    /// The identity that an entry found with `identity` has now, if it is
    /// still the same one. A listing names what lies under a mount point,
    /// and what is mounted there cannot be a replacement: it is on another
    /// device, and cannot be removed.
    fn now(&self, identity: Identity, current: Identity) -> Identity {
        if self.lists_inodes && current.dev != self.dev {
            current
        } else {
            identity
        }
    }
}

/// Whether listing a directory here gives the inode numbers `stat` reports.
#[cfg(target_os = "linux")]
fn lists_inodes(directory: &File) -> bool {
    crate::fsops::file_system_of(directory)
        .is_ok_and(|file_system| file_system.facts().listed_inodes)
}

#[cfg(not(target_os = "linux"))]
fn lists_inodes(_directory: &File) -> bool {
    false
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
    check: impl FnOnce(Identity, u64) -> Result<()>,
) -> Result<Option<RemovePinnedOutcome>> {
    if pool.dry_run {
        return Ok(None);
    }
    unlink_checked(parent, name, false, check).map(Some)
}

/// Empty a directory that is open, as one part of its removal.
fn empty_directory(report: &mut Report, job: Arc<DirectoryJob>) {
    let pool = report.pool;
    if !pool.is_cancelled() {
        report.retire_excess();
        match read_directory(&job) {
            Ok((names, entries)) => {
                let names = Arc::new(names);
                let unknown = |entry: &Found| entry.identity.file_type == 0;
                if entries.iter().any(unknown) {
                    work_through(report, &Contents::new(&job, &names, entries, true));
                } else {
                    remove_found(report, &job, &names, entries);
                }
            }
            Err(error) => {
                let attempts = job.retries.load(Ordering::SeqCst) as u64 + 1;
                let (label, kind) = (job.label.clone(), Some(Kind::Dir));
                report.push(failed_outcome(job.selector, label, kind, attempts, error));
                finish_parent(report, &job, true);
                return;
            }
        }
    }
    part_done(report, job);
}

/// Hand out the directories among the entries found, and remove the others
/// that are to go.
fn remove_found(
    report: &mut Report,
    job: &Arc<DirectoryJob>,
    names: &Arc<Vec<u8>>,
    mut entries: Vec<Found>,
) {
    let pool = report.pool;
    let mut seen = 0;
    entries.retain(|entry| {
        // Check at bounded intervals. Reading shared admission state for
        // every name adds cache traffic to scanning.
        if seen % TURN_ENTRIES == 0 {
            report.retire_excess();
        }
        seen += 1;
        if pool.is_cancelled() {
            return false;
        }
        let (name, identity) = (found_name(names, entry), entry.identity);
        if job.partials_only
            && !identity.is_dir()
            && (identity.kind() != Kind::File || !is_cleanable_partial(name.to_bytes()))
        {
            return false;
        }
        if let Some(listed) = &job.listed {
            let label = join_label(&job.label, name.to_bytes());
            if !listed.holds(identity, &label) {
                job.descendant_kept.store(true, Ordering::SeqCst);
                report.push(kept_outcome(job.selector, label, identity.kind()));
                return false;
            }
        }
        if identity.is_dir() {
            job.remaining.fetch_add(1, Ordering::SeqCst);
            pool.submit(Task::Directory {
                parent: job.clone(),
                name: name.to_owned(),
                identity,
            });
        }
        !identity.is_dir()
    });
    work_through(report, &Contents::new(job, names, entries, false));
}

/// Look up or remove what is left of a directory's entries, a few at a time,
/// and have an idle worker join in when enough is left to be worth it.
fn work_through(report: &mut Report, contents: &Arc<Contents>) {
    let pool = report.pool;
    let job = &contents.job;
    let mut turn = 1;
    loop {
        report.retire_excess();
        let start = contents.next.fetch_add(turn, Ordering::Relaxed);
        let end = contents.entries.len().min(start.saturating_add(turn));
        let Some(entries) = contents.entries.get(start..end).filter(|e| !e.is_empty()) else {
            return;
        };
        let began = Instant::now();
        let mut bytes = 0;
        if let Some(look_up) = &contents.look_up {
            let found = look_up_entries(report, contents, entries);
            look_up.found.lock().unwrap().extend(found);
            if look_up.left.fetch_sub(entries.len(), Ordering::SeqCst) == entries.len() {
                // That was the last of them.
                let found = std::mem::take(&mut *look_up.found.lock().unwrap());
                return remove_found(report, job, &contents.names, found);
            }
        } else {
            remove_entries(report, contents, entries, &mut bytes);
        }
        let took = began.elapsed();
        let left = contents.entries.len() - end;
        // Entries leave a directory one at a time. Looking them up, or
        // freeing large files, any number of workers can do at once.
        let parallel = contents.look_up.is_some() || bytes / entries.len() as u64 >= LARGE_FILE;
        // A worker is worth waking if what is left takes one long enough.
        let worthwhile = took.as_nanos() * left as u128 / entries.len() as u128 >= TURN.as_nanos();
        if worthwhile
            && (parallel || contents.workers.load(Ordering::Relaxed) < DIRECTORY_WORKERS)
            && pool.has_idle_worker()
        {
            contents.workers.fetch_add(1, Ordering::Relaxed);
            job.remaining.fetch_add(1, Ordering::SeqCst);
            pool.submit(Task::Contents(contents.clone()));
        }
        turn = if took < TURN {
            (turn * 2).min(TURN_ENTRIES)
        } else {
            (turn / 2).max(1)
        };
    }
}

/// Look up the identity of each entry, leaving out what is gone.
fn look_up_entries(report: &mut Report, contents: &Contents, entries: &[Found]) -> Vec<Found> {
    let job = &contents.job;
    let mut found = Vec::with_capacity(entries.len());
    for entry in entries {
        if report.pool.is_cancelled() {
            break;
        }
        let name = contents.name(entry);
        match stat_at_cstring(job.directory.as_raw_fd(), name) {
            Ok(stat) => found.push(Found {
                name: entry.name,
                identity: identity_from_stat(&stat),
            }),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                job.descendant_failed.store(true, Ordering::SeqCst);
                let label = join_label(&job.label, name.to_bytes());
                report.push(failed_outcome(job.selector, label, None, 1, error.into()));
            }
        }
    }
    found
}

/// Remove entries that are not directories, and add up their sizes.
fn remove_entries(report: &mut Report, contents: &Contents, entries: &[Found], bytes: &mut u64) {
    let job = &contents.job;
    for entry in entries {
        if report.pool.is_cancelled() {
            return;
        }
        let (name, identity) = (contents.name(entry), entry.identity);
        let removed = remove_entry(report.pool, &job.directory, name, |current, size| {
            *bytes += size;
            require_same_identity(job.now(identity, current), current, "removal target")
        });
        if removed.is_err() {
            job.descendant_failed.store(true, Ordering::SeqCst);
        }
        let label = join_label(&job.label, name.to_bytes());
        report.push(leaf_outcome(job.selector, label, identity, removed));
    }
}

/// One part of a directory's removal is done: its scan, a helper, or a
/// directory in it. After the last, remove the directory itself, which is
/// a part of its parent's removal in turn.
fn part_done(report: &mut Report, job: Arc<DirectoryJob>) {
    let mut done = Some((job, 1));
    while let Some((job, parts)) = done {
        if job.remaining.load(Ordering::SeqCst) != parts {
            // Another worker may finish it: what was in a directory is
            // reported before the directory.
            report.send();
        }
        if job.remaining.fetch_sub(parts, Ordering::SeqCst) != parts {
            return;
        }
        done = match job.parent.clone() {
            Some(parent) => {
                let parts = remove_emptied(report, &parent, job);
                (parts != 0).then_some((parent, parts))
            }
            None => {
                finish_directory(report, job);
                None
            }
        };
    }
}

/// Remove `job`, which is empty, from its parent, and any others left there
/// meanwhile. Directories leave their parent one at a time, under its lock.
/// Workers that empty its directories together would all wait for that, so
/// once a few remove what is empty, the others leave it to them. Returns how
/// many are gone.
fn remove_emptied(
    report: &mut Report,
    parent: &Arc<DirectoryJob>,
    mut job: Arc<DirectoryJob>,
) -> usize {
    {
        let mut emptied = parent.emptied.lock().unwrap();
        if emptied.workers == DIRECTORY_REMOVERS {
            report.send();
            emptied.waiting.push(job);
            return 0;
        }
        emptied.workers += 1;
    }
    let mut gone = 0;
    loop {
        gone += usize::from(finish_directory(report, job));
        let mut emptied = parent.emptied.lock().unwrap();
        let Some(next) = emptied.waiting.pop() else {
            emptied.workers -= 1;
            return gone;
        };
        job = next;
    }
}

fn finish_parent(report: &mut Report, job: &DirectoryJob, failed: bool) {
    if let Some(parent) = &job.parent {
        if failed {
            parent.descendant_failed.store(true, Ordering::SeqCst);
        }
        part_done(report, parent.clone());
    }
}

/// Remove a directory once all its parts are done, unless it stays. Returns
/// false if something was added to it since: then it is emptied again.
fn finish_directory(report: &mut Report, job: Arc<DirectoryJob>) -> bool {
    let pool = report.pool;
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
        };
        report.push(match removed {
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
                    pool.submit(Task::Scan(job));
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
}

/// Remove a directory that has been emptied. Where the filesystem reports
/// reliable link counts, one still linked afterwards is reported as a
/// failure: it was renamed, and an entry that took its name was removed.
/// FUSE can synthesize link counts and network filesystems can invalidate
/// removed handles; those cannot prove that a concurrent rename did not
/// leave the directory elsewhere.
fn remove_directory(removal: &PinnedName, directory: &File) -> Result<RemovePinnedOutcome> {
    let parent = removal.parent.file();
    let outcome = unlink_checked(parent, &removal.name, true, |current, _| {
        require_same_identity(removal.identity, current, "removal target")
    })?;
    require_unlinked_directory(directory)?;
    Ok(outcome)
}

/// Remove a name from its parent if `check` accepts the identity and size
/// that it has now.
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
    check: impl FnOnce(Identity, u64) -> Result<()>,
) -> Result<RemovePinnedOutcome> {
    let entry =
        crate::rooted::RemovalEntry::new(parent, name).context("check pinned removal name")?;
    match entry.metadata() {
        Ok(metadata) => check(identity_from_root(metadata), metadata.len)?,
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

/// The entries of a directory, and their names. One whose identity the
/// listing cannot vouch for has file type 0.
fn read_directory(job: &DirectoryJob) -> Result<(Vec<u8>, Vec<Found>)> {
    // Reopen `.` relative to the descriptor held. A selected directory's can
    // share its offset with another one, and after a scan it is at the end.
    // On NFS this also has the server delegate the directory to the client,
    // which then need not ask about it again to look at a name or remove it.
    let directory = open_directory_at(&job.directory, c".")
        .context("open independent removal directory stream")?;
    let mut names = Vec::new();
    let mut entries = Vec::new();
    visit_directory_entries(&directory, |name, file_type, ino| {
        let file_type = file_type.filter(|_| job.lists_inodes).unwrap_or(0);
        let (dev, start) = (job.dev, names.len());
        names.extend_from_slice(name);
        names.push(0);
        entries.push(Found {
            name: start,
            identity: Identity {
                dev,
                ino,
                file_type,
            },
        });
    })
    .context("read removal directory")?;
    Ok((names, entries))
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
