//! Reads the directories of a depth-first walk before the walk comes to them.
//!
//! A walk that reads one directory at a time waits for storage once or more
//! for each. Here several threads read the directories that come next, and
//! those found in them, while the walk takes them in its own order. The walk
//! reads too: it alone is enough for a small tree on fast storage, and the
//! other threads start once it has spent `PATIENCE` reading.

use super::{sorted_directory_entries, Batching};
use crate::fsops::{join, rooted_entry_in_directory};
use crate::proto::{Entry, Kind, PathBytes};
use crate::rooted::{Listing, RelativePath, Root, RootDirectoryEntry, RootMetadata};
use crate::sys::MODE_DIRECTORY;
use anyhow::Result;
use ignore::gitignore::Gitignore;
use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::ffi::OsStr;
use std::fs::File;
use std::ops::Range;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};
use syq_rooted::fs_caps::renumbers_files;

/// How long the walk reads by itself before other threads join it.
const PATIENCE: Duration = Duration::from_micros(500);
/// Threads on local storage, where they mostly keep processors busy, and on
/// network storage, where they mostly wait. Each holds at most two
/// descriptors, each wide directory read ahead holds one, and `PARENTS` tells
/// what else is open.
const LOCAL_THREADS: usize = 8;
const NETWORK_THREADS: usize = 32;
const STAT_THREADS: usize = 8;
const STAT_PAR_MIN: usize = 32;
/// With a limit of so many descriptors, it does not matter how many are open.
/// A copy of many named directories has two for each and scans each by itself,
/// so counting them for every scan would take longer than small ones do.
const PLENTY: u64 = 1 << 14;

/// How much to read ahead.
#[derive(Clone, Copy)]
struct Extent {
    /// Entries read ahead of the walk, about, those being read included.
    /// There can be twice as many while threads go back to what comes sooner,
    /// a directory for each thread until its size is known, and those that
    /// the walk takes next.
    held: usize,
    /// Threads stop at about this many names in a directory, and the walk
    /// reads the rest once it is there.
    wide: usize,
    /// The walk takes the entries of a directory with more names than this in
    /// parts. Threads read ahead only the directories in a part.
    whole: usize,
    part: usize,
    /// Give memory back while the names of a very wide directory are used up.
    trims: bool,
}

pub(super) const PART: usize = super::FIRST_BATCH;
const EXTENT: Extent = Extent {
    held: 4 << 10,
    wide: 4 << 10,
    whole: 8 << 10,
    part: PART,
    trims: false,
};
/// `Extent::held` for the threads that network storage keeps busy. Those on
/// local storage are never far ahead, and what they read is sooner used while
/// it is in a processor's cache.
const NETWORK_HELD: usize = 16 << 10;
/// Directories to keep open for each thread that there may be, and for a walk
/// that never has any, so that those in them open without a walk through all
/// their parents.
const PARENTS: usize = 2;
const WALK_PARENTS: usize = 8;
/// A thread starts only for work that takes about this long. The names of a
/// directory are divided between threads so that each is busy for as long, but
/// they are never inspected more than `PIECE` at a time.
const SHARE: Duration = Duration::from_micros(200);
const PIECE: usize = 128;
/// Lookups to time before it is known how long one takes.
const SAMPLE: usize = 4;

/// What a walk wants to know of each directory.
#[derive(Clone)]
pub(crate) struct Reading {
    /// Where each start is found: beneath a directory in a root, which is on
    /// this device if that is known. There is one for every start, or one for
    /// all.
    pub bases: Vec<(Arc<Root>, PathBytes, Option<u64>)>,
    pub ignore: Option<Arc<Gitignore>>,
    /// Give the paths of ignored entries, not only their number.
    pub report_ignored: bool,
    pub link_targets: bool,
    /// The deepest level to read; direct children of a start are level 1.
    pub depth: Option<u32>,
    /// Asked about each entry that the patterns leave.
    pub selects: Option<Arc<Selects>>,
    pub order: Order,
    /// Whether this scans a copy's source or its destination, if either. Tests can
    /// hold the reading of a directory of one of them. And a directory of a source
    /// can have got another inode number since it was seen, as on a memory card.
    pub hold: Option<bool>,
}

/// Whether a walk's filter selects an entry, found under a name in an open
/// directory of a root, for a filter that has to read more of it. This opens one
/// descriptor at most.
pub(crate) type Selects = dyn Fn(&Root, &File, &[u8], &Entry) -> Selected + Send + Sync;

/// What the filter says of an entry, or why it could not be read, for the walk to
/// report in its place. `None` leaves asking to the walk.
pub(crate) type Selected = Option<Result<bool>>;

/// The order in which a walk mostly takes directories, and threads read them.
#[derive(Clone, Copy)]
pub(crate) enum Order {
    /// What is in a directory follows it, and siblings are in byte order.
    Nested,
    /// By the bytes of whole paths: "a-" comes between "a" and "a/b".
    ByPath,
}

/// The number of a directory's start precedes its path in its place.
const START: usize = size_of::<u32>();

impl Order {
    /// The bytes by which the directory at `path` beneath a start is sorted.
    fn place(self, start: &[u8], path: &[u8]) -> Vec<u8> {
        let mut place = Vec::with_capacity(START + path.len() + 1);
        place.extend_from_slice(start);
        match self {
            // No name contains a NUL.
            Self::Nested => place.extend(path.iter().map(|&b| if b == b'/' { 0 } else { b })),
            Self::ByPath => {
                place.extend_from_slice(path);
                place.push(b'/');
            }
        }
        place
    }

    fn path(self, place: &[u8]) -> PathBytes {
        let path = &place[START..];
        match self {
            Self::Nested => path
                .iter()
                .map(|&b| if b == 0 { b'/' } else { b })
                .collect(),
            Self::ByPath => path[..path.len() - 1].to_vec(),
        }
    }
}

/// A directory seen in another, or one that a walk starts from. The walk and
/// the threads share it.
pub(crate) struct Directory {
    /// Where it comes in the walk, which also tells its path (`Order`).
    place: Vec<u8>,
    /// Its metadata, so that no other is entered in its place.
    seen: RootMetadata,
    level: u32,
    /// The directory it was found in, while that is still open.
    parent: Weak<File>,
}

impl Directory {
    /// How many levels this is below its start.
    pub fn level(&self) -> u32 {
        self.level
    }

    /// Whether threads read this before `other`, and what is in it too.
    pub fn precedes(&self, other: &Self) -> bool {
        self.place < other.place
    }

    /// Whether what this holds comes before `path` in `Order::ByPath`.
    pub fn comes_before(&self, path: &[u8]) -> bool {
        &self.place[START..] < path
    }
}

/// A directory as a key, sorted by its place.
pub(super) struct ByPlace(pub Arc<Directory>);

impl Borrow<[u8]> for ByPlace {
    fn borrow(&self) -> &[u8] {
        &self.0.place
    }
}

impl Ord for ByPlace {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.place.cmp(&other.0.place)
    }
}

impl PartialOrd for ByPlace {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for ByPlace {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for ByPlace {}

/// An entry, or the path of one that could not be inspected, beneath the base
/// of the reading. One that the walk enters comes with its directory, and each
/// with what `Reading::selects` said and with its length as the system gives
/// it, since `Entry::size` is only that of a file.
pub(crate) type Found =
    Result<(Entry, Option<Arc<Directory>>, Selected, u64), (PathBytes, anyhow::Error)>;

pub(crate) enum Contents {
    /// Entries by name, apart from ignored ones, in pieces as threads
    /// inspected them. The allocator keeps the most that each thread ever
    /// held, which one buffer for a large directory would raise for all.
    Listed {
        entries: Vec<Vec<Found>>,
        ignored: u64,
        /// The paths of ignored entries, sorted, if the walk wants them.
        left_out: Vec<PathBytes>,
    },
    /// `Reader::take_part` has the entries of this directory.
    Wide(Box<Wide>),
    Failed(anyhow::Error),
}

/// A directory with too many names to inspect them all at once. It holds no
/// descriptor once the walk has it: such directories can be nested.
pub(crate) struct Wide {
    directory: Arc<Directory>,
    /// What a thread has read of it, until the walk reads the rest.
    listing: Option<Listing>,
    /// The next part, once that has begun.
    next: Option<Next>,
    /// The names not inspected yet, sorted, each once.
    names: std::vec::IntoIter<RootDirectoryEntry>,
    /// How many names there is room for where these are.
    room: usize,
}

/// A part of a wide directory that is being read, or needed no reading.
enum Next {
    Underway,
    Ready(Contents),
}

impl Wide {
    pub fn directory(&self) -> &Arc<Directory> {
        &self.directory
    }

    /// Whether `Reader::take_part` has given everything.
    pub fn is_done(&self) -> bool {
        self.next.is_none() && self.names.len() == 0
    }

    /// How many names are left for later parts.
    pub fn left(&self) -> usize {
        self.names.len()
    }

    fn set_names(&mut self, names: Vec<RootDirectoryEntry>) {
        self.room = names.capacity();
        self.names = names.into_iter();
    }

    fn next_names(&mut self, extent: &Extent) -> Vec<RootDirectoryEntry> {
        let part = self.names.by_ref().take(extent.part).collect();
        // Wait until at least half the allocation can go. This bounds total
        // movement and avoids trimming a heap for small directories.
        let half = self.names.len() <= self.room / 2;
        if extent.trims && self.room > 2 * super::BATCH && half {
            let mut names: Vec<_> = self.names.by_ref().collect();
            names.shrink_to_fit();
            self.set_names(names);
            super::trim_heap();
        }
        part
    }
}

/// Names in a directory that are left after what its listing shows to be
/// ignored is taken out.
struct Names {
    kept: Vec<RootDirectoryEntry>,
    ignored: u64,
    left_out: Vec<PathBytes>,
}

/// Whether inspecting an entry needs system calls. Entries with macOS bulk
/// metadata skip the stat. A symlink may still need its target read and checked.
fn inspection_takes_calls(entry: &RootDirectoryEntry, read_symlink_target: bool) -> bool {
    entry
        .metadata()
        .is_none_or(|metadata| read_symlink_target && metadata.is_symlink())
}

/// Only share a batch if enough entries need system calls or a filter.
fn stat_pool(
    entries: &[RootDirectoryEntry],
    link_targets: bool,
    selects: bool,
) -> Option<&'static rayon::ThreadPool> {
    let calls = entries
        .iter()
        .filter(|entry| selects || inspection_takes_calls(entry, link_targets))
        .take(STAT_PAR_MIN)
        .count();
    if calls < STAT_PAR_MIN {
        return None;
    }
    static POOL: std::sync::OnceLock<Option<rayon::ThreadPool>> = std::sync::OnceLock::new();
    let start = || crate::resources::optional_pool("syq-scan-stat", STAT_THREADS);
    POOL.get_or_init(start).as_ref()
}

impl Reading {
    /// The start with that number, at `path` beneath its base.
    pub fn start(&self, number: u32, path: &[u8], seen: RootMetadata) -> Arc<Directory> {
        Arc::new(Directory {
            place: self.order.place(&number.to_be_bytes(), path),
            seen,
            level: 0,
            parent: Weak::new(),
        })
    }

    /// The path of a directory beneath the base of its start.
    pub fn path(&self, directory: &Directory) -> PathBytes {
        self.order.path(&directory.place)
    }

    fn base(&self, directory: &Directory) -> &(Arc<Root>, PathBytes, Option<u64>) {
        let mut number = [0; START];
        number.copy_from_slice(&directory.place[..START]);
        let number = u32::from_be_bytes(number) as usize;
        self.bases.get(number).unwrap_or(&self.bases[0])
    }

    pub fn root(&self, directory: &Directory) -> &Root {
        &self.base(directory).0
    }

    /// Open a directory, which must be the one that was seen.
    pub fn open(&self, directory: &Directory) -> Result<Arc<File>> {
        let path = self.path(directory);
        let (root, base, _) = self.base(directory);
        if let Some(parent) = directory.parent.upgrade() {
            let name = path.rsplit(|&byte| byte == b'/').next().unwrap_or(&path);
            let seen = directory.seen;
            // If this fails, opening it by its path says why, in words that do
            // not depend on what happens to be open.
            if let Ok(file) = root.open_child_directory_verified(&parent, name, seen) {
                return Ok(Arc::new(file));
            }
        }
        let path = RelativePath::new(&join(base, &path))?;
        let file = root.open_directory_verified(&path, directory.seen);
        let file = file.or_else(|error| {
            let renumbered = |file: &File| {
                let same_device = |found: std::fs::Metadata| found.dev() == directory.seen.dev;
                file.metadata().is_ok_and(same_device) && renumbers_files(file)
            };
            let found = (self.hold == Some(true)).then(|| root.open_directory(&path));
            found.and_then(Result::ok).filter(renumbered).ok_or(error)
        })?;
        Ok(Arc::new(file))
    }

    /// Whether any start is on network storage. Those on one device are asked
    /// about once.
    fn starts_on_network(&self) -> bool {
        let mut devices = HashSet::new();
        self.bases.iter().any(|(root, base, device)| {
            if device.is_some_and(|device| devices.contains(&device)) {
                return false;
            }
            if *device == Some(root.identity().dev) {
                devices.insert(root.identity().dev);
                return root.on_network_file_system();
            }
            let start = RelativePath::new(base).and_then(|path| root.open_directory(&path));
            start.is_ok_and(|start| {
                let device = start.metadata().map_or(0, |metadata| metadata.dev());
                devices.insert(device) && crate::fsops::on_network_file_system(&start, device)
            })
        })
    }

    /// Inspect `names` in order in the directory open as `file` at `path`.
    /// When `asks`, also run the filter on entries that are not ignored.
    /// A parallel walk with a limit can stop within a batch. For batches
    /// that do not enter the pool, it asks as it reaches each entry.
    pub fn entries(
        &self,
        file: &Arc<File>,
        (directory, path): (&Directory, &[u8]),
        names: &[RootDirectoryEntry],
        parallel: bool,
        asks: bool,
    ) -> Vec<Found> {
        let start = &directory.place[..START];
        let level = directory.level + 1;
        let enters = self.depth.is_none_or(|most| level < most);
        let root = self.root(directory);
        let selects = self.selects.as_ref().filter(|_| asks);
        let pool = if parallel {
            stat_pool(names, self.link_targets, selects.is_some())
        } else {
            None
        };
        let selects = selects.filter(|_| pool.is_some() || !parallel);

        let inspect = |listed: &RootDirectoryEntry| {
            let name = &listed.name;
            // Keep the path in the entry. Only rebuild it if inspection fails.
            let failed = |error| (join(path, name), error);
            let seen = match listed.metadata() {
                Some(metadata) => metadata,
                None => root.metadata_in_directory(file, name).map_err(failed)?,
            };
            let entry = rooted_entry_in_directory(
                root,
                file,
                name,
                join(path, name),
                seen,
                self.link_targets,
            )
            .map_err(failed)?;
            let selected = selects
                .filter(|_| !self.ignores_found(listed, &entry))
                .and_then(|selects| selects(root, file, name, &entry));
            let below = (enters && entry.kind == Kind::Dir).then(|| {
                Arc::new(Directory {
                    place: self.order.place(start, &entry.path),
                    seen,
                    level,
                    parent: Arc::downgrade(file),
                })
            });
            Ok((entry, below, selected, seen.len))
        };
        let Some(pool) = pool else {
            return names.iter().map(inspect).collect();
        };
        // An indexed iterator lets each worker fill its part of one output
        // vector. Aim for one part per worker.
        let chunk = (names.len() / STAT_THREADS).max(1);
        use rayon::prelude::*;
        pool.install(|| names.par_iter().with_min_len(chunk).map(inspect).collect())
    }

    /// Remove names in the directory at `parent` that the patterns leave out,
    /// as far as the listing tells what they are, and return their paths if
    /// those are to be reported.
    pub fn drop_ignored(
        &self,
        parent: &[u8],
        names: &mut Vec<RootDirectoryEntry>,
    ) -> Vec<PathBytes> {
        let mut left_out = Vec::new();
        if self.ignore.is_some() {
            let mut buf = Vec::new();
            names.retain(|name| {
                let Some(kind) = name.file_type else {
                    return true;
                };
                let path = crate::fsops::joined(parent, &name.name, &mut buf);
                let ignored = self.ignores(path, kind == MODE_DIRECTORY);
                if ignored && self.report_ignored {
                    left_out.push(path.to_vec());
                }
                !ignored
            });
        }
        left_out
    }

    fn sift(&self, parent: &[u8], mut names: Vec<RootDirectoryEntry>) -> Names {
        let listed = names.len();
        let left_out = self.drop_ignored(parent, &mut names);
        Names {
            ignored: (listed - names.len()) as u64,
            kept: names,
            left_out,
        }
    }

    /// Whether the patterns leave out `entry`, listed as `name`, where the
    /// listing did not tell or it has changed since.
    pub fn ignores_found(&self, name: &RootDirectoryEntry, entry: &Entry) -> bool {
        let directory = entry.kind == Kind::Dir;
        name.file_type.map(|kind| kind == MODE_DIRECTORY) != Some(directory)
            && self.ignores(&entry.path, directory)
    }

    /// Whether the patterns leave out the entry at `path`. The walk enters no
    /// directory they leave out, so its parents need no matching.
    fn ignores(&self, path: &[u8], directory: bool) -> bool {
        let path = Path::new(OsStr::from_bytes(path));
        self.ignore
            .as_ref()
            .is_some_and(|matcher| matcher.matched(path, directory).is_ignore())
    }
}

/// Names in one directory that several threads may inspect.
struct Open {
    directory: Arc<Directory>,
    /// These are a part of the names in a large directory.
    part: bool,
    path: PathBytes,
    file: Arc<File>,
    names: Vec<RootDirectoryEntry>,
    ignored: u64,
    inspected: Mutex<Inspected>,
}

/// What was found under the names so far, by the first name of each share.
#[derive(Default)]
struct Inspected {
    shares: BTreeMap<usize, Vec<Found>>,
    names: usize,
    left_out: Vec<PathBytes>,
}

enum Job {
    /// Read a directory, which the walk may need now.
    Read(Arc<Directory>, bool),
    /// Inspect a share of the names.
    Inspect(Arc<Open>, Range<usize>),
}

/// What a job came to.
enum Done {
    /// The contents of a directory, and those to read next.
    Contents(Arc<Directory>, Contents, Below),
    /// Shares of names for several threads to inspect.
    Open(Arc<Open>, Vec<Range<usize>>),
    /// Some of a directory's names, while others are being inspected.
    Share,
    /// Nothing, for want of descriptors or memory that others may hold.
    Short(Arc<Directory>, anyhow::Error),
}

/// Directories found in another, which is still open if there are any.
#[derive(Default)]
struct Below {
    directories: Vec<Arc<Directory>>,
    parent: Option<Arc<File>>,
}

struct State {
    extent: Extent,
    /// Directories found and not yet read, while threads may read them.
    wanted: BTreeSet<ByPlace>,
    /// Those of them that the walk takes next, whatever else is held.
    soon: VecDeque<Arc<Directory>>,
    /// Those of which the walk says later when to read what is in them.
    waiting: Vec<Arc<Directory>>,
    /// Shares of the names in directories already opened.
    shares: VecDeque<(Arc<Open>, Range<usize>)>,
    /// Directories the walk has not taken, `None` while they are read.
    read: BTreeMap<ByPlace, Option<Contents>>,
    /// Entries in `read`, and how many directories there are still being read.
    held: usize,
    underway: usize,
    /// Directories kept open for those in them, the latest last, and how many
    /// there can be. That is none while there may be few descriptors.
    parents: VecDeque<Arc<File>>,
    most_parents: usize,
    /// The usual number of entries in a directory, going by the last ones.
    usual: usize,
    /// How many threads there may be, or none once they are to end, how many
    /// there are, wait for a job, and have been called to one.
    most_threads: usize,
    threads: usize,
    idle: usize,
    called: usize,
    /// More descriptors than this have to be free for the threads that
    /// network storage keeps busy. `None` once it is known how many are.
    unasked: Option<u64>,
    /// There can be that many threads, if this is network storage.
    may_be_network: bool,
    /// The directory the walk waits for while a thread reads it.
    awaited: Option<Arc<Directory>>,
    /// The walk waits until the threads have ended.
    stopping: bool,
    closed: bool,
}

struct Ahead {
    reading: Reading,
    extent: Extent,
    state: Mutex<State>,
    /// A thread has been called, or the walk has ended.
    work: Condvar,
    /// The walk can go on, or inspect names.
    arrived: Condvar,
    /// There are to be no threads, so the walk divides no work. The stat pool
    /// may still help it, since that opens nothing, unless the walk was to do
    /// everything itself from the start.
    alone: AtomicBool,
    walks_alone: bool,
    /// The walk says when to read what is in a part (`Reader::expect`).
    told: bool,
    /// How many nanoseconds looking a name up took lately, and a whole job.
    pace: AtomicU64,
    job_pace: AtomicU64,
}

/// Take a `latest` time into the average that `pace` keeps.
fn keep_pace(pace: &AtomicU64, latest: u64) {
    // A thread that had to wait for a processor must not look slow.
    let average = match pace.load(Relaxed) {
        0 => latest,
        before => (before + latest.min(3 * before)) / 2,
    };
    pace.store(average.max(1), Relaxed);
}

/// The walk's side of the read-ahead. Threads end by themselves once it is
/// dropped, so that a walk that stops early need not wait for them.
pub(crate) struct Reader {
    ahead: Arc<Ahead>,
    /// What is left of `PATIENCE`.
    patience: Duration,
    starts: u32,
}

impl Drop for Reader {
    fn drop(&mut self) {
        let mut state = self.ahead.state.lock().unwrap_or_else(|e| e.into_inner());
        state.closed = true;
        // A thread that is slow to end must not keep this.
        let wanted = std::mem::take(&mut state.wanted);
        let soon = std::mem::take(&mut state.soon);
        let shares = std::mem::take(&mut state.shares);
        let read = std::mem::take(&mut state.read);
        let parents = std::mem::take(&mut state.parents);
        drop(state);
        self.ahead.work.notify_all();
        drop((wanted, soon, shares, read, parents));
    }
}

impl Reader {
    pub fn new(reading: Reading) -> Self {
        Self::with(reading, LOCAL_THREADS, PATIENCE, EXTENT, false).asking(1000)
    }

    /// A reader for a copy's scan, which hands on entries in such batches and
    /// takes so many names of a directory at a time however they are read,
    /// since the order of its entries follows from that.
    pub fn for_scan(reading: Reading, batches: Batching, part: usize) -> Self {
        let normal = Extent {
            whole: part,
            part,
            ..EXTENT
        };
        // The others are for when memory is short.
        let short = Extent {
            held: part,
            wide: part,
            whole: part,
            part,
            trims: true,
        };
        match batches {
            Batching::Normal => {
                // The copy's workers need descriptors too.
                Self::with(reading, LOCAL_THREADS, PATIENCE, normal, false).asking(4000)
            }
            Batching::Remote | Batching::Compact => {
                // Many threads would hold more than that by themselves.
                Self::with(reading, LOCAL_THREADS, PATIENCE, short, false).asking(u64::MAX)
            }
            Batching::Minimal => Self::with(reading, 0, PATIENCE, short, true),
        }
    }

    /// Once `patience` is over, ask how many descriptors are free, and have
    /// many threads on network storage only if there are more than `enough`.
    fn asking(self, enough: u64) -> Self {
        let mut state = self.ahead.lock();
        state.unasked = Some(enough);
        state.most_parents = 0;
        drop(state);
        self
    }

    fn with(
        reading: Reading,
        most_threads: usize,
        patience: Duration,
        extent: Extent,
        walks_alone: bool,
    ) -> Self {
        let ahead = Ahead {
            reading,
            extent,
            state: Mutex::new(State {
                extent,
                wanted: BTreeSet::new(),
                soon: VecDeque::new(),
                waiting: Vec::new(),
                shares: VecDeque::new(),
                read: BTreeMap::new(),
                held: 0,
                underway: 0,
                parents: VecDeque::new(),
                most_parents: if walks_alone {
                    WALK_PARENTS
                } else {
                    PARENTS * most_threads
                },
                // Read few directories at a time until their size is known.
                usual: (extent.held / 8).max(1),
                most_threads,
                threads: 0,
                idle: 0,
                called: 0,
                unasked: None,
                may_be_network: false,
                awaited: None,
                stopping: false,
                closed: false,
            }),
            work: Condvar::new(),
            arrived: Condvar::new(),
            alone: AtomicBool::new(most_threads == 0),
            walks_alone,
            told: extent.whole == extent.part,
            pace: AtomicU64::new(0),
            job_pace: AtomicU64::new(0),
        };
        Self {
            ahead: Arc::new(ahead),
            patience,
            starts: 0,
        }
    }

    /// Start the walk at `path` beneath the base of the reading, or also
    /// there. The walk takes its starts in the order they are given.
    pub fn start(&mut self, path: &[u8], seen: RootMetadata) -> Arc<Directory> {
        let start = self.ahead.reading.start(self.starts, path, seen);
        self.starts += 1;
        self.ahead.lock().want([start.clone()]);
        start
    }

    pub fn path(&self, directory: &Directory) -> PathBytes {
        self.ahead.reading.path(directory)
    }

    /// Say what a scan takes next, since it takes the parts of a large
    /// directory in an order of its own. Threads read `soon` before all else
    /// and whatever is held, and `later` if there is room. If what is in these
    /// `waits`, the scan names that as well when it comes to it.
    pub fn expect(&self, soon: Vec<Arc<Directory>>, later: Vec<Arc<Directory>>, waits: bool) {
        let mut state = self.ahead.lock();
        if state.most_threads == 0 {
            return;
        }
        let waiting = soon.iter().chain(&later).filter(|_| waits);
        state.waiting = waiting.cloned().collect();
        let unread = |state: &State, directory: &Directory| {
            let place = directory.place.as_slice();
            !state.read.contains_key(place)
        };
        for directory in soon {
            if unread(&state, &directory) {
                state.want([directory.clone()]);
                state.soon.push_back(directory);
            }
        }
        for directory in later {
            if unread(&state, &directory) {
                state.want([directory]);
            }
        }
        let room = if state.free() >= state.extent.held / 2 {
            state.room()
        } else {
            state.soon.len()
        };
        let called = state.call(self.ahead.worthwhile(room));
        drop(state);
        self.ahead.notify(called);
    }

    /// The contents of a directory. The walk takes each once, mostly in the
    /// order of the reading.
    pub fn take(&mut self, directory: &Arc<Directory>) -> Contents {
        let ahead = self.ahead.clone();
        let result = self.with_descriptors(|reader| {
            let mut contents = reader.wait_for(directory);
            if let Contents::Wide(wide) = &mut contents {
                if let Some(listing) = wide.listing.take() {
                    let started = Instant::now();
                    let names = ahead.reading.root(directory).finish_listing(listing)?;
                    wide.set_names(sorted_directory_entries(names));
                    reader.patience = reader.patience.saturating_sub(started.elapsed());
                }
            }
            match contents {
                Contents::Failed(error) => Err(error),
                contents => Ok(contents),
            }
        });
        result.unwrap_or_else(Contents::Failed)
    }

    /// Give `each` all that is in a directory, by name, also where that comes
    /// in parts, or the path of the directory and why it cannot be read.
    /// Returns how many entries were ignored.
    pub fn take_whole(
        &mut self,
        directory: &Arc<Directory>,
        mut each: impl FnMut(Found) -> Result<()>,
    ) -> Result<u64> {
        let (mut wide, mut left_out) = (None, 0);
        let mut taken = Some(self.take(directory));
        while let Some(contents) = taken {
            match contents {
                Contents::Listed {
                    entries, ignored, ..
                } => {
                    left_out += ignored;
                    entries.into_iter().flatten().try_for_each(&mut each)?;
                }
                Contents::Wide(found) => wide = Some(found),
                Contents::Failed(error) => each(Err((self.path(directory), error)))?,
            }
            taken = wide.as_mut().and_then(|wide| self.take_part(wide));
        }
        Ok(left_out)
    }

    /// Run `attempt`, and once more without threads that read if it was short
    /// of descriptors or memory that those may hold.
    fn with_descriptors<R>(
        &mut self,
        mut attempt: impl FnMut(&mut Self) -> Result<R>,
    ) -> Result<R> {
        attempt(self).or_else(|error| {
            if !crate::resources::exhausted(&error) {
                return Err(error);
            }
            self.stop_threads();
            attempt(self)
        })
    }

    /// What `take` gives for a start if it holds `names`.
    #[cfg(test)]
    pub(super) fn take_names(&self, names: Vec<RootDirectoryEntry>) -> Contents {
        let reading = &self.ahead.reading;
        let path = RelativePath::new(b"").unwrap();
        let start = reading.start(0, b"", reading.bases[0].0.metadata(&path).unwrap());
        let file = reading.open(&start).unwrap();
        let names = reading.sift(b"", names);
        let Done::Contents(_, contents, _) = self.ahead.share_out(start, false, file, names) else {
            panic!("the names are shared with threads");
        };
        contents
    }

    /// The next entries of a wide directory, or `None` after the last. The
    /// walk takes a part once it is done with the one before, and may have
    /// begun it.
    pub fn take_part(&mut self, wide: &mut Wide) -> Option<Contents> {
        self.begin_part(wide);
        Some(match wide.next.take()? {
            Next::Underway => self.wait_for(&wide.directory),
            Next::Ready(contents) => contents,
        })
    }

    /// Have the next part of a wide directory read, if there is one, while
    /// the walk does something else.
    pub fn begin_part(&mut self, wide: &mut Wide) {
        if wide.is_done() || wide.next.is_some() {
            return;
        }
        let ahead = self.ahead.clone();
        let directory = wide.directory.clone();
        let part = wide.next_names(&ahead.extent);
        let names = ahead.reading.sift(&ahead.reading.path(&directory), part);
        wide.next = Some(if names.kept.is_empty() {
            Next::Ready(Contents::Listed {
                entries: Vec::new(),
                ignored: names.ignored,
                left_out: names.left_out,
            })
        } else {
            match self.with_descriptors(|_| ahead.reading.open(&directory)) {
                Ok(file) => {
                    ahead.lock().begin(&directory);
                    self.settle(ahead.share_out(directory, true, file, names));
                    Next::Underway
                }
                Err(error) => {
                    wide.set_names(Vec::new());
                    Next::Ready(Contents::Failed(error))
                }
            }
        });
    }

    /// Take the contents of a directory once they are there. The walk reads
    /// it itself if no thread has started on it.
    fn wait_for(&mut self, directory: &Arc<Directory>) -> Contents {
        let place = directory.place.as_slice();
        loop {
            let mut state = self.ahead.lock();
            let job = match state.read.get_mut(place) {
                Some(read) => {
                    if let Some(contents) = read.take() {
                        state.read.remove(place);
                        let before = state.free();
                        state.held -= contents.held(&self.ahead.extent);
                        // Threads that found no room go on once there is some
                        // for a while.
                        let ample = state.extent.held / 2;
                        let ample = before < ample && state.free() >= ample;
                        let room = if ample { state.room() } else { 0 };
                        let called = state.call(self.ahead.worthwhile(room));
                        drop(state);
                        self.ahead.notify(called);
                        return contents;
                    }
                    // Help with names, which are mostly those of a directory
                    // near the walk. Reading another directory would only
                    // keep the walk from this one.
                    state.take_share()
                }
                None => {
                    state.wanted.remove(place);
                    state.soon.retain(|soon| soon.place != place);
                    state.begin(directory);
                    Some(Job::Read(directory.clone(), true))
                }
            };
            let Some(job) = job else {
                state.awaited = Some(directory.clone());
                let mut state = self.ahead.arrived.wait(state).unwrap();
                state.awaited = None;
                continue;
            };
            drop(state);
            self.work(job);
        }
    }

    /// Do a job as the walk.
    fn work(&mut self, job: Job) {
        let started = Instant::now();
        let done = match self.ahead.run(job) {
            // Tell the walk. A thread would leave the directory to it.
            Done::Short(directory, error) => {
                Done::Contents(directory, Contents::Failed(error), Below::default())
            }
            done => done,
        };
        self.patience = self.patience.saturating_sub(started.elapsed());
        self.settle(done);
    }

    fn settle(&self, done: Done) {
        self.ahead.settle(done, self.patience.is_zero(), |_| None);
    }

    /// Wait until the threads have ended, and nothing holds descriptors that
    /// was read ahead. The walk goes on alone.
    fn stop_threads(&mut self) {
        let ahead = self.ahead.clone();
        let mut state = ahead.lock();
        ahead.end_threads(&mut state);
        loop {
            if let Some(share) = state.take_share() {
                drop(state);
                self.work(share);
                state = ahead.lock();
            } else if state.threads > 0 {
                state.stopping = true;
                state = ahead.arrived.wait(state).unwrap();
                state.stopping = false;
            } else {
                break;
            }
        }
        // Listings hold descriptors as well. The walk will start them again.
        let listing = |contents: &Option<Contents>| matches!(contents, Some(Contents::Wide(_)));
        state.read.retain(|_, contents| !listing(contents));
        let held = |contents: &Contents| contents.held(&ahead.extent);
        state.held = state.read.values().flatten().map(held).sum();
    }
}

impl State {
    fn take_share(&mut self) -> Option<Job> {
        let (open, names) = self.shares.pop_front()?;
        Some(Job::Inspect(open, names))
    }

    /// Have threads read these directories, if there may be any.
    fn want(&mut self, directories: impl IntoIterator<Item = Arc<Directory>>) {
        if self.most_threads > 0 {
            self.wanted.extend(directories.into_iter().map(ByPlace));
        }
    }

    fn begin(&mut self, directory: &Arc<Directory>) {
        self.read.insert(ByPlace(directory.clone()), None);
        self.underway += 1;
    }

    fn keep(&mut self, directory: &Directory, contents: Contents) {
        // Threads can fail on the same directory. The first tells the walk.
        if let Some(read @ None) = self.read.get_mut(directory.place.as_slice()) {
            let entries = contents.held(&self.extent);
            *read = Some(contents);
            self.held += entries;
            self.underway -= 1;
            self.usual = (self.usual + entries).div_ceil(2);
        }
    }

    /// Keep `parent` open for a while. This returns the one that has been for
    /// longest if there are enough.
    fn keep_open(&mut self, parent: Arc<File>) -> Option<Arc<File>> {
        self.parents.push_back(parent);
        (self.parents.len() > self.most_parents).then(|| self.parents.pop_front())?
    }

    /// Whether the walk waits for this directory.
    fn awaits(&self, directory: &Directory) -> bool {
        let awaited = self.awaited.as_ref();
        awaited.is_some_and(|awaited| awaited.place == directory.place)
    }

    /// Entries in `read` once every directory there has been read.
    fn expected(&self) -> usize {
        self.held + self.underway * self.usual
    }

    /// How many more entries to read ahead.
    fn free(&self) -> usize {
        // What comes later in the walk must not keep threads from what comes
        // sooner.
        let first = self.wanted.first();
        let last = self.read.last_key_value();
        let sooner = first
            .zip(last)
            .is_some_and(|(first, (last, _))| first < last);
        let most = self.extent.held << usize::from(sooner);
        most.saturating_sub(self.expected())
    }

    /// How many directories threads may start to read.
    fn room(&self) -> usize {
        if self.is_over() {
            return 0;
        }
        let room = self.free().div_ceil(self.usual);
        room.max(self.soon.len()).min(self.wanted.len())
    }

    /// Whether threads are to end.
    fn is_over(&self) -> bool {
        self.closed || self.most_threads == 0
    }

    /// The next job for a thread that reads ahead.
    fn next(&mut self) -> Option<Job> {
        if self.is_over() {
            return None;
        }
        self.take_share().or_else(|| {
            if self.room() == 0 {
                return None;
            }
            let ByPlace(directory) = match self.soon.pop_front() {
                Some(soon) => self.wanted.take(soon.place.as_slice()),
                None => self.wanted.pop_first(),
            }?;
            self.begin(&directory);
            Some(Job::Read(directory, false))
        })
    }

    /// Call as many waiting threads as there are `jobs`, for `Ahead::notify`.
    fn call(&mut self, jobs: usize) -> usize {
        let called = jobs.min(self.idle);
        self.idle -= called;
        self.called += called;
        called
    }
}

/// `names` in pieces of `size`.
fn pieces(names: Range<usize>, size: usize) -> impl Iterator<Item = Range<usize>> {
    let end = names.end;
    names
        .step_by(size)
        .map(move |first| first..(first + size).min(end))
}

impl Contents {
    /// What this counts for in `State::held`.
    fn held(&self, extent: &Extent) -> usize {
        match self {
            Self::Listed {
                entries, left_out, ..
            } => entries.iter().map(Vec::len).sum::<usize>() + left_out.len() + 1,
            Self::Wide(wide) => match &wide.listing {
                Some(listing) if listing.is_finished() => listing.count(),
                // Few of these at a time, since each holds a descriptor.
                _ => extent.wide,
            },
            Self::Failed(_) => 1,
        }
    }
}

impl Ahead {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// Read ahead until that is over.
    fn help(self: Arc<Self>) {
        let mut job = self.wait_for_job();
        while let Some(next) = job {
            job = self
                .settle(self.run(next), true, State::next)
                .or_else(|| self.wait_for_job());
        }
        let mut state = self.lock();
        state.threads -= 1;
        let last = state.stopping && state.threads == 0;
        drop(state);
        if last {
            self.arrived.notify_one();
        }
    }

    fn wait_for_job(&self) -> Option<Job> {
        let mut state = self.lock();
        loop {
            let job = state.next();
            if job.is_some() || state.is_over() {
                return job;
            }
            state.idle += 1;
            let uncalled = |state: &mut State| {
                let called = state.called > 0;
                state.called -= usize::from(called);
                !called && !state.is_over()
            };
            state = self.work.wait_while(state, uncalled).unwrap();
        }
    }

    /// How many threads it takes to read so many directories, going by how
    /// long jobs took lately. Waking a thread or starting it takes a while.
    fn worthwhile(&self, jobs: usize) -> usize {
        let time = (jobs as u64).saturating_mul(self.job_pace.load(Relaxed));
        let threads = time / SHARE.as_nanos() as u64;
        jobs.min(usize::try_from(threads).unwrap_or(usize::MAX))
    }

    fn notify(&self, called: usize) {
        for _ in 0..called {
            self.work.notify_one();
        }
    }

    /// Have the threads end. The walk reads the rest.
    fn end_threads(&self, state: &mut State) {
        state.most_threads = 0;
        state.may_be_network = false;
        state.wanted.clear();
        state.soon.clear();
        state.most_parents = 0;
        state.parents.clear();
        self.alone.store(true, Relaxed);
        self.work.notify_all();
    }

    /// Keep what a job came to, and take a `next` one. This wakes the walk if
    /// it waited for that, calls threads for the jobs there are, and may
    /// `start` threads that are missing.
    fn settle(
        self: &Arc<Self>,
        done: Done,
        start: bool,
        next: impl FnOnce(&mut State) -> Option<Job>,
    ) -> Option<Job> {
        let mut state = self.lock();
        if state.closed {
            return None;
        }
        let mut arrived = false;
        // Closing a directory can take a while, so do it without the lock.
        let mut _closing = None;
        match done {
            Done::Contents(directory, contents, below) => {
                arrived = state.awaits(&directory);
                state.keep(&directory, contents);
                if !state.waiting.iter().any(|w| w.place == directory.place) {
                    state.want(below.directories);
                }
                _closing = below.parent.and_then(|parent| state.keep_open(parent));
            }
            Done::Open(open, shares) => {
                // The walk can help.
                arrived = state.awaited.is_some() || state.stopping;
                let shares = shares.into_iter().map(|names| (open.clone(), names));
                state.shares.extend(shares);
            }
            Done::Share => {}
            Done::Short(directory, _) => {
                arrived = state.awaits(&directory);
                state.read.remove(directory.place.as_slice());
                state.underway -= 1;
                self.end_threads(&mut state);
            }
        }
        let job = next(&mut state);
        // How many threads the jobs that there are would keep busy. Names are
        // divided so that each share does.
        let demand = |state: &State| state.shares.len() + self.worthwhile(state.room());
        let mut jobs = demand(&state);
        if start {
            if let Some(enough) = state.unasked.take() {
                // Counting them can take longer than reading a small tree, so
                // do it only now. There are no threads yet that could need
                // the lock.
                drop(state);
                let free = self.free_descriptors();
                state = self.lock();
                state.most_parents = PARENTS * state.most_threads;
                state.may_be_network = free > enough;
                // Leave most to others, as to a second walk or to the reading
                // of attributes.
                if free < 200 {
                    self.end_threads(&mut state);
                }
                jobs = demand(&state);
            }
        }
        let called = state.call(jobs);
        let missing = state.most_threads.saturating_sub(state.threads);
        let started = if start {
            (jobs - called).min(missing)
        } else {
            0
        };
        state.threads += started;
        // Asking can take as long as reading a directory, so do it only when
        // there is work for more threads. The next to come here starts them.
        let ask = start && state.may_be_network && jobs > called + started;
        state.may_be_network &= !ask;
        drop(state);
        if arrived {
            self.arrived.notify_one();
        }
        self.notify(called);
        for index in 0..started {
            let ahead = self.clone();
            let thread = std::thread::Builder::new()
                .name("syq-read-ahead".into())
                .spawn(move || ahead.help());
            if thread.is_err() {
                // The walk and the threads there are read everything.
                let mut state = self.lock();
                state.threads -= started - index;
                state.may_be_network = false;
                state.most_threads = state.most_threads.min(state.threads);
                if state.most_threads == 0 {
                    self.end_threads(&mut state);
                }
                return job;
            }
        }
        if ask && self.reading.starts_on_network() {
            let mut state = self.lock();
            if state.most_threads > 0 {
                state.most_threads = NETWORK_THREADS;
                state.most_parents = PARENTS * NETWORK_THREADS;
                state.extent.held = NETWORK_HELD;
            }
        }
        job
    }

    /// How many descriptors can still be opened, or more if that is plenty.
    fn free_descriptors(&self) -> u64 {
        let limit = crate::fsops::nofile_limits().map_or(u64::MAX, |limits| limits.rlim_cur);
        if limit >= PLENTY {
            return limit;
        }
        let open = crate::fsops::listed_open_descriptor_count(limit).or_else(|| {
            // Without a list, take the lowest free one as their number.
            let start = RelativePath::new(b"").ok()?;
            let next = self.reading.bases[0].0.open_directory(&start).ok()?;
            usize::try_from(next.as_raw_fd()).ok()
        });
        open.map_or(0, |open| limit.saturating_sub(open as u64))
    }

    fn run(&self, job: Job) -> Done {
        let directory = match &job {
            Job::Read(directory, _) => directory.clone(),
            Job::Inspect(open, _) => open.directory.clone(),
        };
        let started = Instant::now();
        let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match job {
            Job::Read(directory, now) => self.read(directory, now),
            Job::Inspect(open, names) => Ok(self.inspect_share(&open, names)),
        }));
        keep_pace(&self.job_pace, started.elapsed().as_nanos() as u64);
        // The walk waits for the directory, so it must get an answer.
        match done.unwrap_or_else(|_| Err(anyhow::anyhow!("reading the directory panicked"))) {
            Ok(done) => done,
            Err(error) if crate::resources::exhausted(&error) => Done::Short(directory, error),
            Err(error) => Done::Contents(directory, Contents::Failed(error), Below::default()),
        }
    }

    /// Read a directory. What the walk needs `now` does not come whole if it
    /// has more names than two parts, so that the first are there soon.
    fn read(&self, directory: Arc<Directory>, now: bool) -> Result<Done> {
        let root = self.reading.root(&directory);
        let path = self.reading.path(&directory);
        if let Some(source) = self.reading.hold {
            super::hold_descriptor_directory_for_test(&path, source)?;
        }
        #[cfg(test)]
        assert!(!path.ends_with(b"/panics"), "a test asks for this");
        let file = self.reading.open(&directory)?;
        let listing = root.start_listing(&file, self.extent.wide)?;
        let Extent { part, whole, .. } = self.extent;
        let most = if now { whole.min(2 * part) } else { whole };
        if listing.is_finished() && listing.count() <= most {
            let names = sorted_directory_entries(root.finish_listing(listing)?);
            let names = self.reading.sift(&path, names);
            return Ok(self.share_out(directory, false, file, names));
        }
        let wide = Box::new(Wide {
            directory: directory.clone(),
            listing: Some(listing),
            next: None,
            names: Vec::new().into_iter(),
            room: 0,
        });
        Ok(Done::Contents(
            directory,
            Contents::Wide(wide),
            Below::default(),
        ))
    }

    /// Divide `names` in `directory`, all or a `part`, between threads, or
    /// inspect them here when that takes less time.
    fn share_out(
        &self,
        directory: Arc<Directory>,
        part: bool,
        file: Arc<File>,
        names: Names,
    ) -> Done {
        let open = Open {
            path: self.reading.path(&directory),
            directory,
            part,
            file,
            names: names.kept,
            ignored: names.ignored,
            inspected: Mutex::default(),
        };
        let count = open.names.len();
        let mut inspected = Inspected {
            left_out: names.left_out,
            ..Inspected::default()
        };
        // Until it is known how long a lookup takes, do a few here.
        let alone = self.alone.load(Relaxed);
        if self.pace.load(Relaxed) == 0 && !alone {
            let lookups = (0..count).filter(|name| self.lookups(&open, *name..name + 1) > 0);
            inspected.names = lookups.take(SAMPLE).last().map_or(0, |last| last + 1);
            for names in pieces(0..inspected.names, PIECE) {
                let first = names.start;
                inspected.shares.insert(first, self.inspect(&open, names));
            }
        }
        let rest = inspected.names..count;
        let (here, share) = if alone {
            (true, PIECE)
        } else {
            self.division(&open, rest.clone())
        };
        let shares = pieces(rest, share);
        if here {
            for names in shares {
                let first = names.start;
                inspected.shares.insert(first, self.inspect(&open, names));
            }
            return self.finish(&open, inspected);
        }
        let shares = shares.collect();
        *open.inspected.lock().unwrap() = inspected;
        Done::Open(Arc::new(open), shares)
    }

    /// How many of `names` take system calls to inspect.
    fn lookups(&self, open: &Open, names: Range<usize>) -> usize {
        if self.reading.selects.is_some() {
            return names.len();
        }
        let calls =
            |name: &&RootDirectoryEntry| inspection_takes_calls(name, self.reading.link_targets);
        open.names[names].iter().filter(calls).count()
    }

    /// Whether to inspect `names` here, and how many at a time.
    fn division(&self, open: &Open, names: Range<usize>) -> (bool, usize) {
        let time = self.lookups(open, names.clone()) as u64 * self.pace.load(Relaxed);
        let shares = time.div_ceil(SHARE.as_nanos() as u64) as usize;
        if shares <= 1 || names.len() <= 1 {
            return (true, PIECE);
        }
        (false, names.len().div_ceil(shares).clamp(1, PIECE))
    }

    fn inspect_share(&self, open: &Open, names: Range<usize>) -> Done {
        let first = names.start;
        let share = self.inspect(open, names);
        let mut inspected = open.inspected.lock().unwrap();
        inspected.names += share.len();
        inspected.shares.insert(first, share);
        if inspected.names < open.names.len() {
            return Done::Share;
        }
        let inspected = std::mem::take(&mut *inspected);
        self.finish(open, inspected)
    }

    fn inspect(&self, open: &Open, names: Range<usize>) -> Vec<Found> {
        let directory = (&*open.directory, &*open.path);
        let entries = |names: Range<usize>, parallel: bool, asks: bool| {
            let names = &open.names[names];
            let reading = &self.reading;
            reading.entries(&open.file, directory, names, parallel, asks)
        };
        if self.alone.load(Relaxed) {
            // The walk asks `Reading::selects` itself, since each thread of the
            // pool would open an entry for that.
            return entries(names, !self.walks_alone, false);
        }
        let lookups = self.lookups(open, names.clone()) as u64;
        let started = Instant::now();
        let found = entries(names, false, true);
        if let Some(each) = (started.elapsed().as_nanos() as u64).checked_div(lookups) {
            keep_pace(&self.pace, each);
        }
        found
    }

    /// Drop what turned out to be ignored among the entries of a directory,
    /// and want the directories.
    fn finish(&self, open: &Open, inspected: Inspected) -> Done {
        let mut ignored = open.ignored;
        let mut left_out = inspected.left_out;
        let listed = left_out.len();
        let mut entries: Vec<_> = inspected.shares.into_values().collect();
        // What is in a part waits until the walk tells its turn.
        let waits = open.part && self.told;
        let (mut directories, mut enters) = (Vec::new(), false);
        let mut names = open.names.iter();
        for share in &mut entries {
            share.retain(|found| {
                let name = names.next().expect("each name was inspected");
                let Ok((entry, below, ..)) = found else {
                    return true;
                };
                if self.reading.ignores_found(name, entry) {
                    ignored += 1;
                    if self.reading.report_ignored {
                        left_out.push(entry.path.clone());
                    }
                    return false;
                }
                enters |= below.is_some();
                directories.extend(below.iter().filter(|_| !waits).cloned());
                true
            });
            share.shrink_to_fit();
        }
        // Only what is left counts for `State::held`.
        entries.retain(|share| !share.is_empty());
        entries.shrink_to_fit();
        if left_out.len() > listed {
            left_out.sort_unstable();
        }
        let contents = Contents::Listed {
            entries,
            ignored,
            left_out,
        };
        let below = Below {
            directories,
            parent: enters.then(|| open.file.clone()),
        };
        Done::Contents(open.directory.clone(), contents, below)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const HELD: usize = EXTENT.held;
    const WIDE: usize = EXTENT.wide;

    fn reader(reading: Reading, threads: usize, patience: Duration) -> Reader {
        reader_with(reading, threads, patience, EXTENT)
    }

    /// A reader that starts threads however fast the storage is.
    fn reader_with(reading: Reading, threads: usize, patience: Duration, extent: Extent) -> Reader {
        let reader = Reader::with(reading, threads, patience, extent, false);
        reader.ahead.job_pace.store(1 << 40, Relaxed);
        reader
    }

    fn base(root: &Path, path: &[u8]) -> (Arc<Root>, PathBytes, Option<u64>) {
        let root = Arc::new(Root::open(root).unwrap());
        let start = root.metadata(&RelativePath::new(path).unwrap()).unwrap();
        (root, path.to_vec(), Some(start.dev))
    }

    fn reading(root: &Path) -> Reading {
        Reading {
            bases: vec![base(root, b"")],
            ignore: None,
            report_ignored: false,
            link_targets: true,
            depth: None,
            selects: None,
            order: Order::Nested,
            hold: None,
        }
    }

    impl Reader {
        /// A walk's start at `path`, as that is now.
        fn start_at(&mut self, path: &str) -> Arc<Directory> {
            let seen = RelativePath::new(path.as_bytes()).unwrap();
            let seen = self.ahead.reading.bases[0].0.metadata(&seen).unwrap();
            self.start(path.as_bytes(), seen)
        }

        /// The entries of a directory that is not wide.
        fn entries(&mut self, directory: &Arc<Directory>) -> Vec<Found> {
            match self.take(directory) {
                Contents::Listed { entries, .. } => all(entries),
                Contents::Wide(_) => panic!("the directory is wide"),
                Contents::Failed(error) => panic!("{error:#}"),
            }
        }
    }

    /// Directories of many shapes, one wider than a listing read ahead.
    fn tree(root: &Path) {
        for outer in 0..12 {
            for inner in 0..9 {
                let directory = root.join(format!("d{outer}/e{inner}/deep-{inner}/x"));
                fs::create_dir_all(&directory).unwrap();
                for file in 0..(outer * inner) {
                    fs::write(directory.join(format!("f{file}")), b"data").unwrap();
                }
            }
            fs::write(root.join(format!("d{outer}/e")), b"").unwrap();
            std::os::unix::fs::symlink("e", root.join(format!("d{outer}/link"))).unwrap();
        }
        fs::create_dir(root.join("empty")).unwrap();
        fs::create_dir(root.join("shared")).unwrap();
        fs::create_dir(root.join("wide")).unwrap();
        for file in 0..PART / 2 + 7 {
            fs::write(root.join(format!("shared/f{file}")), b"").unwrap();
        }
        // Enough to fill more than one buffer beyond those a thread reads.
        for file in 0..2 * WIDE {
            let path = root.join(format!("wide/{file}"));
            if file % 100 == 7 {
                fs::create_dir_all(path.join("below")).unwrap();
            } else {
                fs::write(path, b"").unwrap();
            }
        }
    }

    fn all(entries: Vec<Vec<Found>>) -> Vec<Found> {
        entries.into_iter().flatten().collect()
    }

    /// The directories in `entries`.
    fn below(entries: Vec<Found>) -> Vec<Arc<Directory>> {
        let found = entries.into_iter().map(Result::unwrap);
        found.filter_map(|(_, directory, ..)| directory).collect()
    }

    /// What the threads have read when all of them have found no more to do.
    fn once_idle(reader: &Reader) -> MutexGuard<'_, State> {
        let started = Instant::now();
        loop {
            let state = reader.ahead.lock();
            if state.threads > 0 && state.idle == state.threads {
                return state;
            }
            drop(state);
            assert!(started.elapsed() < Duration::from_secs(60));
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Everything a walk in the reader's order takes, one line for each.
    fn walked(reading: Reading, threads: usize, patience: Duration) -> Vec<String> {
        walked_with(reading, threads, patience, EXTENT)
    }

    fn walked_with(
        reading: Reading,
        threads: usize,
        patience: Duration,
        extent: Extent,
    ) -> Vec<String> {
        let depth = reading.depth;
        let mut reader = reader_with(reading, threads, patience, extent);
        let mut lines = Vec::new();
        let mut next = BTreeSet::from([ByPlace(reader.start_at(""))]);
        while let Some(ByPlace(directory)) = next.pop_first() {
            let path = reader.path(&directory);
            let shown = String::from_utf8_lossy(&path).into_owned();
            let mut taken = Some(reader.take(&directory));
            let mut wide = None;
            let mut listed = [0; 2];
            while let Some(contents) = taken {
                match contents {
                    Contents::Listed {
                        entries, ignored, ..
                    } => {
                        for found in entries.into_iter().flatten() {
                            let (entry, below, ..) = found.unwrap();
                            let shown = String::from_utf8_lossy(&entry.path);
                            lines.push(format!("{shown} {:?}", entry.kind));
                            let level = directory.level() + 1;
                            let enters = depth.is_none_or(|most| level < most);
                            assert_eq!(below.is_some(), entry.kind == Kind::Dir && enters);
                            if let Some(below) = below {
                                assert_eq!(below.level(), level);
                                assert_eq!(reader.path(&below), entry.path);
                                next.insert(ByPlace(below));
                            }
                            listed[0] += 1;
                        }
                        listed[1] += ignored;
                    }
                    Contents::Wide(found) => {
                        assert!(Arc::ptr_eq(found.directory(), &directory));
                        wide = Some(found);
                    }
                    Contents::Failed(error) => lines.push(format!("{shown}: {error:#}")),
                }
                taken = wide.as_mut().and_then(|wide| reader.take_part(wide));
            }
            lines.push(format!("{shown}: {} and {}", listed[0], listed[1]));
        }
        lines
    }

    #[test]
    fn threads_change_nothing_in_what_a_walk_takes() {
        let directory = crate::test_support::tempdir().unwrap();
        tree(directory.path());
        let ignore = super::super::build_ignore(&["e3".into(), "*/f1*".into()]).unwrap();
        let ignore = ignore.map(Arc::new);
        for order in [Order::Nested, Order::ByPath] {
            let ignore = ignore.clone();
            for (ignore, depth) in [(None, None), (ignore.clone(), None), (ignore, Some(3))] {
                let reading = || Reading {
                    order,
                    ignore: ignore.clone(),
                    depth,
                    ..reading(directory.path())
                };
                let alone = walked(reading(), 0, Duration::MAX);
                assert!(alone.contains(&format!("wide: {} and 0", 2 * WIDE)));
                let deep = alone
                    .iter()
                    .any(|line| line == "wide/8007/below: 0 and 0" || line.contains("deep-8/x "));
                assert_eq!(deep, depth.is_none());
                let ignored = !alone.iter().any(|line| line.contains("/e3 "));
                assert_eq!(ignored, ignore.is_some());
                for threads in [0, 1, 3, 16] {
                    let shared = walked(reading(), threads, Duration::ZERO);
                    assert_eq!(shared, alone, "{threads} threads");
                }
            }
        }
    }

    #[test]
    fn a_small_batch_keeps_failed_paths_in_order_and_can_defer_the_filter() {
        let tree = crate::test_support::tempdir().unwrap();
        fs::create_dir_all(tree.path().join("d/below")).unwrap();
        fs::write(tree.path().join("d/skip.tmp"), b"").unwrap();
        fs::write(tree.path().join("d/last"), b"abc").unwrap();
        let selects = |_: &Root, _: &File, _: &[u8], entry: &Entry| {
            assert_ne!(entry.path, b"d/skip.tmp");
            Some(Ok(entry.kind == Kind::File))
        };
        let reading = Reading {
            ignore: super::super::build_ignore(&["*.tmp".into()])
                .unwrap()
                .map(Arc::new),
            selects: Some(Arc::new(selects)),
            ..reading(tree.path())
        };
        let start = reader(reading.clone(), 0, Duration::MAX).start_at("d");
        let file = reading.open(&start).unwrap();
        let names = ["below", "gone", "skip.tmp", "last"]
            .map(|name| RootDirectoryEntry::from_name(name.as_bytes().to_vec(), None));

        for (parallel, asks) in [(true, true), (false, true), (false, false)] {
            let entries = reading.entries(&file, (&start, b"d"), &names, parallel, asks);
            let mut entries = entries.into_iter();
            let (entry, below, selected, _) = entries.next().unwrap().unwrap();
            assert_eq!(entry.path, b"d/below");
            assert_eq!(reading.path(&below.unwrap()), b"d/below");
            assert_eq!(
                selected.transpose().unwrap(),
                (!parallel && asks).then_some(false)
            );
            let (path, _) = entries.next().unwrap().err().unwrap();
            assert_eq!(path, b"d/gone");
            let (ignored, _, selected, _) = entries.next().unwrap().unwrap();
            assert_eq!(ignored.path, b"d/skip.tmp");
            assert!(selected.is_none());
            let (entry, _, selected, size) = entries.next().unwrap().unwrap();
            assert_eq!(entry.path, b"d/last");
            assert_eq!(size, 3);
            assert_eq!(
                selected.transpose().unwrap(),
                (!parallel && asks).then_some(true)
            );
            assert!(entries.next().is_none());
        }
    }

    #[test]
    fn a_batch_large_enough_to_share_keeps_each_error_in_place() {
        let tree = crate::test_support::tempdir().unwrap();
        let parent = tree.path().join("d");
        fs::create_dir(&parent).unwrap();
        let mut names = Vec::new();
        for i in 0..2 * STAT_PAR_MIN + 1 {
            let name = format!("f{i:04}");
            if i % 3 != 1 {
                fs::write(parent.join(&name), b"").unwrap();
            }
            names.push(RootDirectoryEntry::from_name(name.into_bytes(), None));
        }
        let reading = reading(tree.path());
        let start = reader(reading.clone(), 0, Duration::MAX).start_at("d");
        let file = reading.open(&start).unwrap();
        let entries = reading.entries(&file, (&start, b"d"), &names, true, false);
        assert_eq!(entries.len(), names.len());
        for (i, entry) in entries.into_iter().enumerate() {
            assert_eq!(entry.is_err(), i % 3 == 1);
            let path = match entry {
                Ok((entry, ..)) => entry.path,
                Err((path, _)) => path,
            };
            assert_eq!(path, format!("d/f{i:04}").as_bytes());
        }
    }

    /// The filter is asked about each entry that is not ignored, by several
    /// threads at a time, and each answer comes with the entry it is about.
    #[test]
    fn threads_ask_the_filter_together_about_what_is_left() {
        use std::sync::atomic::AtomicUsize;
        let directory = crate::test_support::tempdir().unwrap();
        for index in 0..60 {
            let path = directory.path().join(format!("d{}", index % 6));
            fs::create_dir_all(&path).unwrap();
            fs::write(path.join(format!("f{index:02}")), b"").unwrap();
            fs::write(path.join(format!("g{index:02}.tmp")), b"").unwrap();
        }
        let ignore = super::super::build_ignore(&["*.tmp".into()]).unwrap();
        for threads in [0, 4] {
            let asked = Arc::new(AtomicUsize::new(0));
            let (inside, together) = (AtomicUsize::new(0), Arc::new(AtomicBool::new(false)));
            let (count, met) = (asked.clone(), together.clone());
            let selects = move |root: &Root, file: &File, name: &[u8], entry: &Entry| {
                count.fetch_add(1, Relaxed);
                assert!(!name.ends_with(b".tmp"));
                let seen = root.metadata_in_directory(file, name).unwrap();
                assert_eq!(seen.ino, entry.ino);
                // Wait a while for another thread to come here as well.
                inside.fetch_add(1, Relaxed);
                let started = Instant::now();
                while threads > 0 && !met.load(Relaxed) {
                    let several = inside.load(Relaxed) > 1;
                    met.fetch_or(several, Relaxed);
                    assert!(started.elapsed() < Duration::from_secs(60));
                    std::thread::yield_now();
                }
                inside.fetch_sub(1, Relaxed);
                match entry.ino % 3 {
                    0 => None,
                    left => Some(Ok(left == 1)),
                }
            };
            let reading = Reading {
                ignore: ignore.clone().map(Arc::new),
                selects: Some(Arc::new(selects)),
                ..reading(directory.path())
            };
            let mut reader = reader(reading, threads, Duration::ZERO);
            // The walk would inspect a few by itself to learn how long it takes.
            reader.ahead.pace.store(1 << 40, Relaxed);
            let start = reader.start_at("");
            let check = |found: Vec<Found>| {
                for (entry, _, selected, _) in found.iter().map(|found| found.as_ref().unwrap()) {
                    // The walk asks for itself if it reads alone.
                    let expected = [None, Some(true), Some(false)][entry.ino as usize % 3];
                    let expected = expected.filter(|_| threads > 0);
                    assert_eq!(selected.as_ref().map(|s| *s.as_ref().unwrap()), expected);
                }
                below(found)
            };
            for directory in check(reader.entries(&start)) {
                let found = reader.entries(&directory);
                assert_eq!(found.len(), 10);
                assert!(check(found).is_empty());
            }
            assert_eq!(asked.load(Relaxed), if threads > 0 { 66 } else { 0 });
            assert_eq!(together.load(Relaxed), threads > 0);
        }
    }

    #[test]
    fn a_place_tells_the_path_and_keeps_starts_apart() {
        for (order, sorted) in [
            (Order::Nested, ["a", "a/b", "a/b/c", "a-", "a-/b"]),
            (Order::ByPath, ["a-", "a-/b", "a", "a/b", "a/b/c"]),
        ] {
            let place = |start: u32, path: &str| {
                let place = order.place(&start.to_be_bytes(), path.as_bytes());
                assert_eq!(order.path(&place), path.as_bytes());
                place
            };
            assert!(sorted.map(|path| place(0, path)).is_sorted());
            assert!(place(255, "") < place(255, "z"));
            assert!(place(255, "z") < place(256, ""));
        }
    }

    /// Each start is found beneath a base of its own, in whichever root.
    #[test]
    fn starts_can_lie_in_different_roots() {
        let directory = crate::test_support::tempdir().unwrap();
        for path in ["x/one/in/file", "y/two/in/other"] {
            fs::create_dir_all(directory.path().join(path)).unwrap();
        }
        let base = |root: &str, path: &[u8]| base(&directory.path().join(root), path);
        let reading = Reading {
            bases: vec![base("x", b"one"), base("y/two", b"")],
            ..reading(directory.path())
        };
        for threads in [0, 2] {
            let mut reader = reader(reading.clone(), threads, Duration::ZERO);
            let starts = reading.bases.iter().map(|(root, base, _)| {
                let base = RelativePath::new(base).unwrap();
                reader.start(b"", root.metadata(&base).unwrap())
            });
            let starts: Vec<_> = starts.collect();
            for (start, path) in starts.iter().zip(["in/file", "in/other"]) {
                let [inner] = below(reader.entries(start)).try_into().ok().unwrap();
                let [last] = below(reader.entries(&inner)).try_into().ok().unwrap();
                assert_eq!(reader.path(&last), path.as_bytes());
                assert!(reader.entries(&last).is_empty());
            }
        }
    }

    /// Threads read the starts that come next, and what is in them.
    #[test]
    fn every_start_is_read_ahead_in_turn() {
        let directory = crate::test_support::tempdir().unwrap();
        // They come in the order given, not in that of their names.
        let starts: Vec<_> = (0..300).rev().map(|index| format!("s{index}/in")).collect();
        for (index, start) in starts.iter().enumerate() {
            let below = directory.path().join(start).join("below");
            fs::create_dir_all(&below).unwrap();
            for file in 0..index % 5 {
                fs::write(below.join(format!("f{file}")), b"").unwrap();
            }
        }
        for threads in [0, 4] {
            let mut reader = reader(reading(directory.path()), threads, Duration::ZERO);
            let begun: Vec<_> = starts.iter().map(|path| reader.start_at(path)).collect();
            assert!(begun.is_sorted_by(|a, b| a.place < b.place));
            // Nothing is kept for threads that there will not be.
            let wanted = reader.ahead.lock().wanted.len();
            assert_eq!(wanted, if threads > 0 { starts.len() } else { 0 });
            for (index, start) in begun.iter().enumerate() {
                let [below] = below(reader.entries(start)).try_into().ok().unwrap();
                let path = format!("{}/below", starts[index]);
                assert_eq!(reader.path(&below), path.as_bytes());
                if index == 0 && threads > 0 {
                    // The rest of the starts, and one directory in each.
                    let state = once_idle(&reader);
                    assert_eq!(state.read.len(), 2 * starts.len() - 1);
                }
                assert_eq!(reader.entries(&below).len(), index % 5);
            }
            let state = reader.ahead.lock();
            assert_eq!((state.read.len(), state.held), (0, 0));
        }
    }

    #[test]
    fn names_keep_their_order_while_their_memory_shrinks() {
        let directory = crate::test_support::tempdir().unwrap();
        for batches in [
            Batching::Compact,
            Batching::Minimal,
            Batching::Remote,
            Batching::Normal,
        ] {
            let part = match batches {
                Batching::Minimal => super::super::SMALL_BATCH,
                _ => PART,
            };
            let mut reader = Reader::for_scan(reading(directory.path()), batches, part);
            let mut wide = Wide {
                directory: reader.start_at(""),
                listing: None,
                next: None,
                names: Vec::new().into_iter(),
                room: 0,
            };
            let extent = reader.ahead.extent;
            let count = 4 * super::super::BATCH + 1;
            let name = |index: usize| format!("name-{index:08}").into_bytes();
            let kind = Some(crate::sys::MODE_REGULAR);
            let names = (0..count).rev().map(name);
            let names = names.map(|name| RootDirectoryEntry::from_name(name, kind));
            wide.set_names(sorted_directory_entries(names.collect()));
            let (mut next, mut shrinks) = (0, 0);
            while next < count {
                let before = wide.room;
                let part = wide.next_names(&extent);
                if wide.room < before {
                    assert!(wide.names.len() <= before / 2);
                    shrinks += 1;
                }
                assert_eq!(part.len(), extent.part.min(count - next));
                for entry in part {
                    assert_eq!(entry.name, name(next));
                    assert_eq!(entry.file_type, kind);
                    next += 1;
                }
                assert_eq!(wide.names.len(), count - next);
            }
            assert!(wide.next_names(&extent).is_empty());
            assert_eq!(shrinks > 0, batches != Batching::Normal);
        }
    }

    #[test]
    fn a_wide_directory_is_taken_in_parts() {
        let directory = crate::test_support::tempdir().unwrap();
        tree(directory.path());
        for threads in [0, 5] {
            let mut reader = reader(reading(directory.path()), threads, Duration::ZERO);
            let start = reader.start_at("wide");
            let Contents::Wide(mut wide) = reader.take(&start) else {
                panic!("the directory is not wide");
            };
            // It holds no descriptor.
            assert!(wide.listing.is_none());
            let mut names = wide.names.as_slice().to_vec();
            assert_eq!(names.len(), 2 * WIDE);
            assert!(names.is_sorted_by(|a, b| a.name < b.name));
            // One that is gone when its turn comes is reported there.
            names.insert(1, RootDirectoryEntry::from_name(b"gone".to_vec(), None));
            wide.names = names.clone().into_iter();
            let mut found_below = 0;
            for part in names.chunks(PART) {
                // Its names make a few jobs, and threads are woken for what is
                // in it, however long those seem to take.
                reader.ahead.pace.store(1_000, Relaxed);
                reader.ahead.job_pace.store(1 << 40, Relaxed);
                let Some(Contents::Listed { entries, .. }) = reader.take_part(&mut wide) else {
                    panic!("the part was not read");
                };
                let entries = all(entries);
                assert_eq!(entries.len(), part.len());
                let mut directories = Vec::new();
                for (name, found) in part.iter().zip(entries) {
                    let expected = [b"wide/", name.name.as_slice()].concat();
                    match found {
                        Ok((entry, below, ..)) => {
                            assert_eq!(entry.path, expected);
                            directories.extend(below);
                        }
                        Err((path, _)) => {
                            assert_eq!(path, expected);
                            assert_eq!(name.name, b"gone");
                        }
                    }
                }
                found_below += directories.len();
                // Threads read these and the one in each, and no others,
                // before the walk does.
                if threads > 0 {
                    let state = once_idle(&reader);
                    assert_eq!(state.read.len(), 2 * directories.len());
                    assert!(state.read.values().all(Option::is_some));
                }
                for directory in directories {
                    let held = below(reader.entries(&directory));
                    assert_eq!(held.len(), 1);
                    assert!(reader.path(&held[0]).ends_with(b"/below"));
                    assert!(reader.entries(&held[0]).is_empty());
                }
            }
            assert_eq!(found_below, (2 * WIDE).div_ceil(100));
            assert!(reader.take_part(&mut wide).is_none());
        }
    }

    /// The walk gets the first entries of a directory it waits for without
    /// the rest, while threads read as much of one as they may ahead.
    #[test]
    fn a_directory_the_walk_needs_comes_in_smaller_parts() {
        let directory = crate::test_support::tempdir().unwrap();
        for (name, files) in [("a", 0), ("b", 2 * PART + 1), ("c", 2 * PART)] {
            fs::create_dir(directory.path().join(name)).unwrap();
            for file in 0..files {
                fs::write(directory.path().join(format!("{name}/{file}")), b"").unwrap();
            }
        }
        let mut alone = reader(reading(directory.path()), 0, Duration::MAX);
        let [b, c] = ["b", "c"].map(|name| alone.start_at(name));
        let Contents::Wide(mut wide) = alone.take(&b) else {
            panic!("the walk did not get a part");
        };
        for held in [PART, PART, 1] {
            let part = alone.take_part(&mut wide).unwrap();
            assert_eq!(part.held(&EXTENT), held + 1);
        }
        assert!(alone.take_part(&mut wide).is_none());
        assert_eq!(alone.entries(&c).len(), 2 * PART);

        let mut helped = reader(reading(directory.path()), 2, Duration::ZERO);
        let start = helped.start_at("");
        let found = below(helped.entries(&start));
        drop(once_idle(&helped));
        assert_eq!(helped.entries(&found[1]).len(), 2 * PART + 1);
    }

    /// Threads stop reading ahead of a walk that does not go on.
    #[test]
    fn what_is_read_ahead_is_bounded() {
        let directory = crate::test_support::tempdir().unwrap();
        let count = 2 * PART;
        for index in 0..count {
            let below = directory.path().join(format!("d{index:05}"));
            fs::create_dir(&below).unwrap();
            for file in 0..15 {
                fs::write(below.join(format!("f{file}")), b"").unwrap();
            }
        }
        let threads = 4;
        let mut reader = reader(reading(directory.path()), threads, Duration::ZERO);
        let start = reader.start_at("");
        let directories = below(reader.entries(&start));
        assert_eq!(directories.len(), count);
        // For what takes no time, it would not wake a thread.
        let wakes = || reader.ahead.job_pace.store(1 << 40, Relaxed);
        wakes();
        reader.expect(Vec::new(), Vec::new(), false);
        let mut state = once_idle(&reader);
        // They stop at the most, or found it reached while the start was
        // there as well.
        let most = HELD + 16 * threads;
        assert!(state.held <= most && state.held + count + 1 >= HELD);
        assert!(!state.wanted.is_empty());
        let before = state.read.len();
        // The walk can still ask for what it takes next when there is no room.
        let asked = state.wanted.first().unwrap().0.clone();
        let held = std::mem::replace(&mut state.extent.held, 0);
        drop(state);
        wakes();
        let soon = vec![directories[0].clone(), asked.clone()];
        reader.expect(soon, Vec::new(), false);
        let mut state = once_idle(&reader);
        assert!(state.read.contains_key(asked.place.as_slice()) && state.soon.is_empty());
        assert_eq!(state.read.len(), before + 1);
        state.extent.held = held;
        drop(state);
        for (index, directory) in directories.iter().enumerate() {
            assert_eq!(reader.take(directory).held(&EXTENT), 16);
            // They go on once the walk has taken half of that.
            let taken = index + 1;
            if taken == before / 2 + 8 {
                let state = once_idle(&reader);
                assert!(taken + state.read.len() > before);
                assert!(state.held <= most && state.held > HELD / 2);
            }
        }
        assert_eq!(reader.ahead.lock().held, 0);
    }

    #[test]
    fn a_complete_listing_counts_for_its_names() {
        let directory = crate::test_support::tempdir().unwrap();
        let extent = Extent {
            wide: 4,
            whole: 2,
            ..EXTENT
        };
        let mut reader = reader_with(reading(directory.path()), 0, Duration::MAX, extent);
        for (names, held) in [(2, 3), (3, 3), (5, extent.wide)] {
            for name in 0..names {
                fs::create_dir_all(directory.path().join(format!("{names}/{name}"))).unwrap();
            }
            let start = reader.start_at(&names.to_string());
            let Ok(Done::Contents(_, contents, _)) = reader.ahead.read(start, false) else {
                panic!("the directory was not read");
            };
            assert_eq!(matches!(contents, Contents::Wide(_)), names > extent.whole);
            assert_eq!(contents.held(&extent), held);
        }
    }

    #[test]
    fn stopping_leaves_no_threads_and_no_listings() {
        let directory = crate::test_support::tempdir().unwrap();
        for path in ["a/below", "wide/0", "wide/1", "wide/2", "wide/3"] {
            fs::create_dir_all(directory.path().join(path)).unwrap();
        }
        let extent = Extent { wide: 3, ..EXTENT };
        let mut reader = reader_with(reading(directory.path()), 3, Duration::ZERO, extent);
        let start = reader.start_at("");
        let [a, wide] = below(reader.entries(&start)).try_into().ok().unwrap();
        let state = once_idle(&reader);
        let held = |directory: &Directory| {
            let contents = &state.read[directory.place.as_slice()];
            contents.as_ref().unwrap().held(&extent)
        };
        // A listing holds a descriptor however few names it has read.
        assert_eq!([held(&a), held(&wide)], [2, extent.wide]);
        // The directory in "a" is there as well.
        assert_eq!(state.held, 2 + extent.wide + 1);
        drop(state);
        reader.stop_threads();
        let state = reader.ahead.lock();
        assert_eq!((state.threads, state.underway, state.held), (0, 0, 3));
        assert!(!state.read.contains_key(wide.place.as_slice()));
        drop(state);
        // The walk reads the rest itself.
        let Contents::Wide(mut found) = reader.take(&wide) else {
            panic!("the directory is not wide");
        };
        assert_eq!(reader.take_part(&mut found).unwrap().held(&extent), 5);
        assert!(reader.take_part(&mut found).is_none());
        let state = reader.ahead.lock();
        assert_eq!((state.threads, state.wanted.len()), (0, 0));
    }

    #[test]
    fn the_budget_favors_what_comes_sooner_and_counts_each_directory_once() {
        let directory = crate::test_support::tempdir().unwrap();
        let mut reader = reader(reading(directory.path()), 4, Duration::ZERO);
        let start = reader.start_at("");
        let at = |path: &[u8]| {
            Arc::new(Directory {
                place: Order::Nested.place(&[0; START], path),
                seen: start.seen,
                level: 1,
                parent: Weak::new(),
            })
        };
        let [b, m, z] = [b"b", b"m", b"z"].map(|path| at(path));
        let mut state = reader.ahead.lock();
        state.wanted.clear();
        // Too much is held, but that comes later in the walk than "b".
        state.begin(&m);
        state.held = HELD;
        state.want([z]);
        assert_eq!(state.room(), 0);
        state.want([b]);
        assert!(state.room() > 0);
        state.held = 2 * HELD;
        assert_eq!(state.room(), 0);
        // Two threads that fail on one directory give one answer.
        let failed = || Contents::Failed(anyhow::anyhow!("twice"));
        state.held = 0;
        state.keep(&m, failed());
        state.keep(&m, failed());
        assert_eq!((state.underway, state.held), (0, 1));
        assert!(matches!(
            state.read.remove(m.place.as_slice()),
            Some(Some(Contents::Failed(_)))
        ));
        state.keep(&m, failed());
        assert!(state.read.is_empty());
        assert_eq!((state.underway, state.held), (0, 1));
    }

    #[test]
    fn entries_of_unknown_type_are_looked_up_and_free_what_is_ignored() {
        let directory = crate::test_support::tempdir().unwrap();
        fs::create_dir_all(directory.path().join("d/below")).unwrap();
        fs::write(directory.path().join("d/kept"), b"").unwrap();
        let ignored = 2 * PIECE;
        let mut names = vec!["below".to_owned(), "kept".to_owned()];
        for index in 0..ignored {
            names.push(format!("z{index}.tmp"));
            fs::write(directory.path().join("d").join(&names[index + 2]), b"").unwrap();
        }
        let ignore = super::super::build_ignore(&["*.tmp".into()]).unwrap();
        for depth in [None, Some(1)] {
            let reading = Reading {
                depth,
                ignore: ignore.clone().map(Arc::new),
                ..reading(directory.path())
            };
            let mut reader = reader(reading.clone(), 0, Duration::MAX);
            // Slow lookups are divided only when threads can help.
            reader.ahead.pace.store(1 << 40, Relaxed);
            let start = reader.start_at("d");
            let file = reading.open(&start).unwrap();
            let names = names.iter().map(|name| name.clone().into_bytes());
            let names = names.map(|name| RootDirectoryEntry::from_name(name, None));
            let names = reading.sift(b"d", names.collect());
            let done = reader.ahead.share_out(start, false, file, names);
            let Done::Contents(_, contents, below) = done else {
                panic!("no thread is there to help");
            };
            assert_eq!(contents.held(&EXTENT), 3);
            let Contents::Listed {
                entries,
                ignored: left_out,
                ..
            } = contents
            else {
                panic!("the directory is small");
            };
            assert_eq!(left_out, ignored as u64);
            assert_eq!(entries.iter().map(Vec::capacity).sum::<usize>(), 2);
            assert!(entries.capacity() <= 2);
            let entries = all(entries).into_iter().map(Result::unwrap);
            let kinds: Vec<_> = entries.map(|(entry, ..)| entry.kind).collect();
            assert_eq!(kinds, [Kind::Dir, Kind::File]);
            assert_eq!(below.directories.len(), usize::from(depth.is_none()));
            assert_eq!(below.parent.is_some(), depth.is_none());
        }
    }

    #[test]
    fn a_part_with_only_ignored_names_opens_nothing_and_one_that_fails_is_the_last() {
        let directory = crate::test_support::tempdir().unwrap();
        for index in 0..32 {
            let kind = if index < 16 { "tmp" } else { "kept" };
            let path = format!("wide/{index:02}.{kind}");
            fs::create_dir_all(directory.path().join(path)).unwrap();
        }
        let ignore = super::super::build_ignore(&["*.tmp".into()]).unwrap();
        let reading = Reading {
            ignore: ignore.map(Arc::new),
            report_ignored: true,
            ..reading(directory.path())
        };
        let extent = Extent {
            wide: 8,
            part: 8,
            ..EXTENT
        };
        let mut reader = reader_with(reading, 0, Duration::ZERO, extent);
        let start = reader.start_at("wide");
        let Contents::Wide(mut wide) = reader.take(&start) else {
            panic!("the directory is not wide");
        };
        // Some filesystems list no types.
        let mut names = wide.names.as_slice().to_vec();
        for name in &mut names {
            name.file_type = Some(MODE_DIRECTORY);
        }
        wide.set_names(names);
        // From here on, opening it fails.
        let moved = directory.path().join("moved");
        fs::rename(directory.path().join("wide"), moved).unwrap();
        for _ in 0..2 {
            let Some(Contents::Listed {
                entries,
                ignored,
                left_out,
            }) = reader.take_part(&mut wide)
            else {
                panic!("the part was not taken");
            };
            assert_eq!((entries.len(), ignored, left_out.len()), (0, 8, 8));
        }
        let part = reader.take_part(&mut wide);
        assert!(matches!(part, Some(Contents::Failed(_))));
        assert!(reader.take_part(&mut wide).is_none());
    }

    #[test]
    fn a_directory_that_fails_or_panics_is_reported_in_its_place() {
        let directory = crate::test_support::tempdir().unwrap();
        for path in ["a", "b/panics", "c"] {
            fs::create_dir_all(directory.path().join(path)).unwrap();
        }
        for threads in [0, 2] {
            let mut reader = reader(reading(directory.path()), threads, Duration::ZERO);
            let start = reader.start_at("");
            let [a, b, _] = below(reader.entries(&start)).try_into().ok().unwrap();
            let [panics] = below(reader.entries(&b)).try_into().ok().unwrap();
            assert!(reader.entries(&a).is_empty());
            let mut failed = |directory: &Arc<Directory>| match reader.take(directory) {
                Contents::Failed(error) => format!("{error:#}"),
                _ => panic!("the directory was read"),
            };
            assert_eq!(failed(&panics), "reading the directory panicked");
            // The walk does not enter another directory than it saw.
            let other = |path: &[u8]| {
                Arc::new(Directory {
                    place: Order::Nested.place(&[1; START], path),
                    seen: a.seen,
                    level: 1,
                    parent: Weak::new(),
                })
            };
            assert!(failed(&other(b"beyond")).contains("No such file"));
            assert!(failed(&other(b"c")).contains("changed identity"));
        }
    }

    #[test]
    fn network_storage_gets_many_threads_unless_memory_is_short() {
        let directory = crate::test_support::tempdir().unwrap();
        for index in 0..100 {
            fs::create_dir(directory.path().join(format!("d{index}"))).unwrap();
        }
        for (batches, most) in [
            (Batching::Normal, NETWORK_THREADS),
            (Batching::Remote, LOCAL_THREADS),
            (Batching::Compact, LOCAL_THREADS),
            (Batching::Minimal, 0),
        ] {
            let reading = reading(directory.path());
            reading.bases[0].0.assume_network_file_system_for_test();
            let mut reader = Reader::for_scan(reading, batches, PART);
            reader.patience = Duration::ZERO;
            reader.ahead.job_pace.store(1 << 40, Relaxed);
            if batches == Batching::Normal {
                // Whatever the limit is here, that is enough.
                reader = reader.asking(0);
            }
            let start = reader.start_at("");
            for directory in below(reader.entries(&start)) {
                assert!(reader.entries(&directory).is_empty());
            }
            assert_eq!(reader.ahead.lock().most_threads, most);
        }
    }

    /// So it does if only a later start is there.
    #[cfg(target_os = "linux")]
    #[test]
    fn any_start_on_network_storage_counts() {
        let here = crate::test_support::tempdir().unwrap();
        let Ok(other) = tempfile::Builder::new().tempdir_in("/dev/shm") else {
            return;
        };
        let (here, other) = (here.path(), other.path());
        if base(here, b"").2 == base(other, b"").2 {
            return;
        }
        fs::create_dir(other.join("in")).unwrap();
        for network in [None, Some(here), Some(other)] {
            let last = base(other, b"");
            // This is on the device of its root, which is asked instead.
            let beneath = (last.0.clone(), b"in".to_vec(), last.2);
            let bases = [base(here, b""), base(here, b""), beneath, last];
            let network = network.and_then(|root| base(root, b"").2);
            for (root, ..) in bases.iter().filter(|(.., on)| *on == network) {
                root.assume_network_file_system_for_test();
            }
            let reading = Reading {
                bases: bases.into(),
                ..reading(here)
            };
            assert_eq!(reading.starts_on_network(), network.is_some());
        }
    }

    /// A scan of large directories that waits each time it has sent `part`
    /// entries, until they are taken.
    struct HeldScan {
        ahead: Arc<Ahead>,
        part: usize,
        rx: std::sync::mpsc::Receiver<super::super::ScanChunk>,
        taken: usize,
    }

    impl HeldScan {
        fn start(root: &Path, part: usize, held: usize) -> Self {
            let reading = reading(root);
            let root = reading.bases[0].0.clone();
            let seen = RelativePath::new(b"").and_then(|path| root.metadata(&path));
            let mut reader = Reader::for_scan(reading, Batching::Normal, part);
            reader.patience = Duration::ZERO;
            reader.ahead.job_pace.store(1 << 40, Relaxed);
            reader.ahead.lock().extent.held = held;
            let ahead = reader.ahead.clone();
            let scan = super::super::Scan {
                reader,
                batches: Batching::Normal,
                together: 8,
                scans: vec![vec![(Vec::new(), seen.unwrap())]],
            };
            let (tx, rx) = std::sync::mpsc::sync_channel(0);
            std::thread::spawn(move || {
                // It stops when the test does.
                let _ = scan.walk(&mut super::super::Events {
                    tx,
                    chunk: Vec::new(),
                    size: part,
                });
            });
            Self {
                ahead,
                part,
                rx,
                taken: 0,
            }
        }

        /// Once so many `parts` have been taken in all and the scan waits
        /// again, threads come to have read directories so that `enough`.
        fn once_read(&mut self, parts: usize, enough: impl Fn(&[String]) -> bool) {
            while self.taken < parts {
                assert_eq!(self.rx.recv().unwrap().len(), self.part);
                self.taken += 1;
            }
            let started = Instant::now();
            loop {
                let mut state = self.ahead.lock();
                let read = state.read.iter().filter(|(_, contents)| contents.is_some());
                let path = |place: &ByPlace| self.ahead.reading.path(&place.0);
                let read = read.map(|(place, _)| String::from_utf8(path(place)).unwrap());
                let read: Vec<_> = read.collect();
                // For what takes no time, the scan may not wake a thread.
                let room = state.room();
                let called = state.call(room);
                drop(state);
                self.ahead.notify(called);
                if enough(&read) {
                    return;
                }
                assert!(started.elapsed() < Duration::from_secs(20), "{read:?}");
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }

    /// Threads read what a scan says it takes next, and what is in a large
    /// directory only then.
    #[test]
    fn a_scan_has_threads_read_what_it_takes_next() {
        let directory = crate::test_support::tempdir().unwrap();
        let part = 100;
        for outer in ["a", "b"] {
            for index in 0..2 * part + 1 {
                let path = format!("{outer}/{index:03}/in");
                fs::create_dir_all(directory.path().join(path)).unwrap();
            }
        }
        let mut scan = HeldScan::start(directory.path(), part, HELD);
        // The scan sends the first part of "a".
        scan.once_read(0, |read| read == ["b"]);
        // It sends the second, and takes that of "b" and six directories next.
        // What is in those comes after all parts.
        let next = ["a/000", "a/001", "a/002", "a/003", "a/004", "a/005", "b"];
        scan.once_read(2, |read| read == next);
        // It is done with the names and takes one directory after another.
        // They read those of the second parts, which come before the others.
        let first = |path: &String| path.contains("/0");
        scan.once_read(4, |read| read.len() > part && !read.iter().any(first));
    }

    /// A scan that goes from one part of a large directory to the one before
    /// first enters what is in the last directories of the part. It comes to
    /// what is in those it took along with a part after all parts.
    #[test]
    fn what_is_in_a_part_comes_before_the_part_before() {
        let directory = crate::test_support::tempdir().unwrap();
        let part = 100;
        let create = |path: String| fs::create_dir_all(directory.path().join(path)).unwrap();
        (0..part + 3).for_each(|index| create(format!("{index:03}")));
        for index in 0..60 {
            create(format!("000/{index:02}/in"));
            create(format!("102/{index:02}/in"));
        }
        let mut scan = HeldScan::start(directory.path(), part, part / 2);
        let many = |read: &[String], parent: &str| {
            let read = read.iter().filter(|path| path.starts_with(parent));
            read.count() > 16
        };
        // The scan sends the names in "102", the last one. Threads read what
        // is in it, and not the rest of the first part.
        scan.once_read(1, |read| {
            many(read, "102/") && !read.contains(&"012".into())
        });
        // It is done with that and has come to what is in "000".
        scan.once_read(2, |read| many(read, "000/"));
    }

    /// A scan takes the last part of a large directory first once it is done
    /// with the names, so it says itself when threads are to read which.
    #[test]
    fn what_is_in_a_part_waits_until_the_scan_expects_it() {
        let directory = crate::test_support::tempdir().unwrap();
        let count = 2 * PART + 1;
        for index in 0..count {
            fs::create_dir(directory.path().join(format!("{index:04}"))).unwrap();
        }
        for told in [true, false] {
            let reading = reading(directory.path());
            let mut reader = if told {
                Reader::for_scan(reading, Batching::Normal, PART)
            } else {
                Reader::new(reading)
            };
            // There is no thread to read them.
            reader.patience = Duration::MAX;
            let start = reader.start_at("");
            let Contents::Wide(mut wide) = reader.take(&start) else {
                panic!("the directory is not wide");
            };
            let mut found = Vec::new();
            for part in 1..=3 {
                let Some(Contents::Listed { entries, .. }) = reader.take_part(&mut wide) else {
                    panic!("the part was not read");
                };
                found.extend(below(all(entries)));
                let wanted = reader.ahead.lock().wanted.len();
                assert_eq!(wanted, if told { 0 } else { count.min(part * PART) });
            }
            assert!(wide.is_done());
            let [first, last, other] = [0, count - 1, PART].map(|index| found[index].clone());
            // What is being read is not read again.
            let mut state = reader.ahead.lock();
            state.wanted.remove(found[6].place.as_slice());
            state.begin(&found[6]);
            drop(state);
            reader.expect(
                vec![last.clone(), first.clone(), found[6].clone()],
                vec![other.clone(), found[6].clone()],
                false,
            );
            let mut state = reader.ahead.lock();
            assert!(!state.wanted.contains(found[6].place.as_slice()));
            for expected in [last, first] {
                let Some(Job::Read(next, false)) = state.next() else {
                    panic!("there is nothing to read");
                };
                assert!(Arc::ptr_eq(&next, &expected));
            }
            if told {
                assert_eq!(state.wanted.len(), 1);
                assert!(state.wanted.contains(other.place.as_slice()));
            }
        }
    }

    #[test]
    fn a_directory_the_walk_takes_itself_is_no_longer_asked_for() {
        let directory = crate::test_support::tempdir().unwrap();
        for name in ["a", "b"] {
            fs::create_dir(directory.path().join(name)).unwrap();
        }
        // The walk's patience lasts, so there is no thread to take them.
        let mut reader = reader(reading(directory.path()), 2, Duration::MAX);
        let start = reader.start_at("");
        let found = below(reader.entries(&start));
        reader.expect(found.clone(), Vec::new(), false);
        assert_eq!(reader.ahead.lock().soon.len(), 2);
        assert!(reader.entries(&found[0]).is_empty());
        let mut state = reader.ahead.lock();
        assert_eq!((state.soon.len(), state.wanted.len()), (1, 1));
        let Some(Job::Read(next, false)) = state.next() else {
            panic!("there is nothing to read");
        };
        assert!(Arc::ptr_eq(&next, &found[1]));
    }

    /// A directory opens through the one it is in while that is among the last
    /// that were read, so that a deep one takes no walk through all its parents.
    #[test]
    fn the_last_parents_stay_open_and_others_do_not() {
        let directory = crate::test_support::tempdir().unwrap();
        for parent in 0..=WALK_PARENTS {
            for child in ["c", "d"] {
                let path = format!("p{parent}/{child}/file");
                fs::create_dir_all(directory.path().join(path)).unwrap();
            }
        }
        let mut reader = Reader::for_scan(reading(directory.path()), Batching::Minimal, PART);
        let start = reader.start_at("");
        let parents = below(reader.entries(&start));
        let [first, _] = below(reader.entries(&parents[0])).try_into().ok().unwrap();
        let rename = |from: &str, to: &str| {
            fs::rename(directory.path().join(from), directory.path().join(to)).unwrap();
        };
        // By its path, it would not be found.
        rename("p0", "moved");
        assert_eq!(reader.entries(&first).len(), 1);
        rename("moved", "p0");
        // Another that has taken its place is not entered.
        rename("p0/c", "c");
        fs::create_dir(directory.path().join("p0/c")).unwrap();
        let Contents::Failed(error) = reader.take(&first) else {
            panic!("another directory was read");
        };
        assert!(format!("{error:#}").contains("changed identity"));
        fs::remove_dir(directory.path().join("p0/c")).unwrap();
        rename("c", "p0/c");
        let [_, second] = below(reader.entries(&parents[0])).try_into().ok().unwrap();
        for parent in &parents[1..] {
            assert_eq!(below(reader.entries(parent)).len(), 2);
            assert!(reader.ahead.lock().parents.len() <= WALK_PARENTS);
        }
        rename("p0", "moved");
        assert!(matches!(reader.take(&second), Contents::Failed(_)));
        rename("moved", "p0");
        assert_eq!(reader.entries(&second).len(), 1);
        reader.stop_threads();
        assert_eq!(below(reader.entries(&parents[0])).len(), 2);
        assert!(reader.ahead.lock().parents.is_empty());
    }

    /// Until it is known that there are descriptors, a walk keeps none and has
    /// no threads. It counts them once it has taken a while.
    #[test]
    fn descriptors_are_counted_before_any_are_kept() {
        let directory = crate::test_support::tempdir().unwrap();
        for index in 0..20 {
            fs::create_dir_all(directory.path().join(format!("d{index}/in"))).unwrap();
        }
        let threads = 2;
        for patience in [Duration::MAX, Duration::ZERO] {
            let over = patience.is_zero();
            let mut walk = reader(reading(directory.path()), threads, patience).asking(1);
            let start = walk.start_at("");
            for directory in below(walk.entries(&start)) {
                assert_eq!(walk.entries(&directory).len(), 1);
                let state = walk.ahead.lock();
                let most = if over { threads * PARENTS } else { 0 };
                assert!(state.parents.len() <= most);
            }
            let state = walk.ahead.lock();
            assert_eq!((state.unasked.is_none(), state.threads > 0), (over, over));
            assert_eq!(!state.parents.is_empty(), over);
            drop(state);
            walk.stop_threads();
            // None are kept once some were missing.
            let start = walk.start_at("");
            assert_eq!(walk.entries(&start).len(), 20);
            assert!(walk.ahead.lock().parents.is_empty());
            // They are counted even if there is nothing for a thread to do.
            let empty = directory.path().join("d0/in");
            let mut walk = reader(reading(&empty), threads, patience).asking(1);
            let start = walk.start_at("");
            assert!(walk.entries(&start).is_empty());
            let state = walk.ahead.lock();
            assert_eq!((state.unasked.is_none(), state.threads), (over, 0));
        }
    }

    /// Threads that run out of descriptors leave the rest to the walk, which
    /// gets by with a few.
    #[test]
    fn a_shortage_of_descriptors_only_ends_the_reading_ahead() {
        const CHILD_ENV: &str = "SYQ_TEST_READ_AHEAD_LOW_FD_CHILD";
        const TEST_NAME: &str =
            "scan::ahead::tests::a_shortage_of_descriptors_only_ends_the_reading_ahead";
        if std::env::var_os(CHILD_ENV).is_none() {
            use crate::process::CommandExt as _;
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST_NAME, "--nocapture"])
                .env(CHILD_ENV, "1")
                .status_guarded()
                .unwrap();
            assert!(status.success(), "low descriptor subprocess failed");
            return;
        }
        let directory = crate::test_support::tempdir().unwrap();
        for outer in 0..40 {
            for inner in 0..5 {
                let below = directory.path().join(format!("d{outer:02}/e{inner}"));
                fs::create_dir_all(&below).unwrap();
                for file in 0..inner * 5 {
                    fs::write(below.join(format!("f{file}")), b"").unwrap();
                }
            }
        }
        // Most directories are wide in this, so that threads hold listings.
        let extent = Extent {
            held: 100,
            wide: 4,
            whole: 8,
            part: 3,
            trims: true,
        };
        let reading = reading(directory.path());
        let mut starting = reader_with(reading.clone(), 16, Duration::ZERO, extent);
        let start = starting.start_at("");
        // With so few, there are to be few threads or none.
        reading.bases[0].0.assume_network_file_system_for_test();
        for (free, most) in [(400, LOCAL_THREADS), (150, 0)] {
            let mut limits = crate::fsops::nofile_limits().unwrap();
            let open = crate::fsops::listed_open_descriptor_count(limits.rlim_cur);
            limits.rlim_cur = open.unwrap() as u64 + free;
            crate::fsops::set_nofile_limits(&limits).unwrap();
            let mut reader =
                reader_with(reading.clone(), LOCAL_THREADS, Duration::ZERO, EXTENT).asking(1000);
            let start = reader.start_at("");
            for directory in below(reader.entries(&start)) {
                assert_eq!(reader.entries(&directory).len(), 5);
            }
            assert_eq!(reader.ahead.lock().most_threads, most);
        }
        let expected = walked_with(reading.clone(), 0, Duration::MAX, extent);
        assert!(expected.contains(&"d39/e4: 20 and 0".to_owned()));
        let mut limits = crate::fsops::nofile_limits().unwrap();
        limits.rlim_cur = 256;
        crate::fsops::set_nofile_limits(&limits).unwrap();
        // Use up all descriptors, whichever this process was started with.
        let mut others = Vec::new();
        while let Ok(other) = File::open("/dev/null") {
            others.push(other);
        }
        // A directory takes two, one to hold it and one to list it.
        for free in 1..12 {
            others.truncate(others.len() - 2);
            for whole in [false, true] {
                syq_rooted::sys::refuse_partial_listings(whole);
                let found = walked_with(reading.clone(), 16, Duration::ZERO, extent);
                assert_eq!(found, expected, "{} free, whole {whole}", 2 * free);
            }
        }
        while let Ok(other) = File::open("/dev/null") {
            others.push(other);
        }
        let Contents::Failed(error) = starting.take(&start) else {
            panic!("a directory was read without a descriptor");
        };
        assert!(crate::resources::exhausted(&error), "{error:#}");
        assert_eq!(starting.ahead.lock().most_threads, 0);
    }
}
