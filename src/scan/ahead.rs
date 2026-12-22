//! Reads the directories of a depth-first walk before the walk comes to them.
//!
//! A walk that reads one directory at a time waits for storage once or more
//! for each. Here several threads read the directories that come next, and
//! those found in them, while the walk takes them in its own order. The walk
//! reads too: it alone is enough for a small tree on fast storage, and the
//! other threads start once it has spent `PATIENCE` reading.

use super::{
    inspect_descriptor_entries, inspection_takes_calls, sorted_directory_entries, Batching,
};
use crate::fsops::join;
use crate::proto::{Entry, Kind, PathBytes};
use crate::rooted::{Listing, RelativePath, Root, RootDirectoryEntry, RootMetadata};
use crate::sys::MODE_DIRECTORY;
use anyhow::Result;
use ignore::gitignore::Gitignore;
use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsStr;
use std::fs::File;
use std::ops::Range;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// How long the walk reads by itself before other threads join it.
const PATIENCE: Duration = Duration::from_micros(500);
/// Threads on local storage, where they mostly keep processors busy, and on
/// network storage, where they mostly wait. Each holds at most two
/// descriptors, and each wide directory read ahead holds one.
const LOCAL_THREADS: usize = 8;
const NETWORK_THREADS: usize = 32;

/// How much to read ahead.
#[derive(Clone, Copy)]
struct Extent {
    /// Entries read ahead of the walk, about, those being read included.
    /// There can be twice as many while threads go back to what comes sooner,
    /// and a directory for each thread until its size is known.
    held: usize,
    /// Threads stop at about this many names in a directory. The walk reads
    /// the rest once it is there and takes the entries in parts, and threads
    /// read ahead only the directories in a part.
    wide: usize,
    part: usize,
    /// Give memory back while the names of a very wide directory are used up.
    trims: bool,
}

pub(super) const PART: usize = 1 << 10;
const EXTENT: Extent = Extent {
    held: 16 << 10,
    wide: 4 << 10,
    part: PART,
    trims: false,
};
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
    pub root: Arc<Root>,
    /// The directory the walk starts from, beneath `root`.
    pub base: PathBytes,
    pub ignore: Option<Arc<Gitignore>>,
    /// Give the paths of ignored entries, not only their number.
    pub report_ignored: bool,
    pub link_targets: bool,
    /// The deepest level to read; direct children of the start are level 1.
    pub depth: Option<u32>,
    /// A directory's place in the walk: the walk takes them in this order.
    pub place: fn(&[u8]) -> Vec<u8>,
    /// Let tests hold the reading of a directory, of a source or not.
    pub hold: Option<bool>,
}

/// The place in a walk where a directory's contents follow it and siblings
/// are in byte order. No name contains a NUL.
pub(crate) fn nested(path: &[u8]) -> Vec<u8> {
    let separated = |byte: &u8| if *byte == b'/' { 0 } else { *byte };
    path.iter().map(separated).collect()
}

/// An entry, or the path of one that could not be inspected, beneath the
/// start. A directory the walk enters comes with its metadata, so that the
/// walk enters no other.
pub(crate) type Found = Result<(Entry, Option<Box<RootMetadata>>), (PathBytes, anyhow::Error)>;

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
    Wide(Wide),
    Failed(anyhow::Error),
}

/// A directory with too many names to inspect them all at once. It holds no
/// descriptor once the walk has it: such directories can be nested.
pub(crate) struct Wide {
    directory: Directory,
    /// What a thread has read of it, until the walk reads the rest.
    listing: Option<Listing>,
    /// The names not inspected yet, sorted, each once.
    names: std::vec::IntoIter<RootDirectoryEntry>,
    /// How many names there is room for where these are.
    room: usize,
}

impl Wide {
    pub fn path(&self) -> &[u8] {
        &self.directory.path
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

impl Reading {
    /// Open the directory at `path`, which must be the one the walk saw.
    pub fn open(&self, path: &[u8], expected: &RootMetadata) -> Result<File> {
        let path = RelativePath::new(&join(&self.base, path))?;
        self.root.open_directory_verified(&path, *expected)
    }

    fn starts_on_network(&self) -> bool {
        if self.base.is_empty() {
            return self.root.on_network_file_system();
        }
        let start = RelativePath::new(&self.base).and_then(|path| self.root.open_directory(&path));
        start.is_ok_and(|start| {
            let device = start.metadata().map_or(0, |metadata| metadata.dev());
            crate::fsops::on_network_file_system(&start, device)
        })
    }

    /// Whether the walk enters the directories in one on `level`.
    fn enters(&self, level: u32) -> bool {
        self.depth.is_none_or(|most| level + 1 < most)
    }

    /// Inspect `names` in `directory` on `level`, whose path beneath the
    /// start is `parent`.
    pub fn entries(
        &self,
        directory: &File,
        (parent, level): (&[u8], u32),
        names: &[RootDirectoryEntry],
        parallel: bool,
    ) -> Vec<Found> {
        inspect_descriptor_entries(
            &self.root,
            directory,
            parent,
            names,
            parallel,
            self.link_targets,
        )
        .into_iter()
        .map(|(path, found)| match found {
            Ok((entry, seen)) => {
                let enters = entry.kind == Kind::Dir && self.enters(level);
                Ok((entry, enters.then(|| Box::new(seen))))
            }
            Err(error) => Err((path, error)),
        })
        .collect()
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
            names.retain(|name| {
                let Some(kind) = name.file_type else {
                    return true;
                };
                let path = join(parent, &name.name);
                let ignored = self.ignores(&path, kind == MODE_DIRECTORY);
                if ignored && self.report_ignored {
                    left_out.push(path);
                }
                !ignored
            });
        }
        left_out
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

#[derive(Clone)]
struct Directory {
    path: PathBytes,
    /// What the walk saw of it.
    expected: Box<RootMetadata>,
    level: u32,
}

/// Names in one directory that several threads may inspect.
struct Open {
    place: Vec<u8>,
    directory: Directory,
    file: Arc<File>,
    names: Vec<RootDirectoryEntry>,
    ignored: u64,
    left_out: Vec<PathBytes>,
    inspected: Mutex<Inspected>,
}

/// What was found under the names so far, by the first name of each share.
#[derive(Default)]
struct Inspected {
    shares: BTreeMap<usize, Vec<Found>>,
    names: usize,
}

enum Job {
    Read(Vec<u8>, Directory),
    /// Inspect a share of the names.
    Inspect(Arc<Open>, Range<usize>),
}

/// What a job came to.
enum Done {
    /// The contents of the directory at a place, and those to read next.
    Contents(Vec<u8>, Contents, Vec<(Vec<u8>, Directory)>),
    /// Shares of names for several threads to inspect.
    Open(Arc<Open>, Vec<Range<usize>>),
    /// Some of a directory's names, while others are being inspected.
    Share,
    /// Nothing, for want of descriptors or memory that others may hold.
    Short(Vec<u8>, anyhow::Error),
}

struct State {
    extent: Extent,
    /// Directories found and not yet read, by their place in the walk.
    wanted: BTreeMap<Vec<u8>, Directory>,
    /// Shares of the names in directories already opened.
    shares: VecDeque<(Arc<Open>, Range<usize>)>,
    /// Directories the walk has not taken, `None` while they are read.
    read: BTreeMap<Vec<u8>, Option<Contents>>,
    /// Entries in `read`, and how many directories there are still being read.
    held: usize,
    underway: usize,
    /// The usual number of entries in a directory, going by the last ones.
    usual: usize,
    /// How many threads there may be, or none once they are to end, how many
    /// there are, wait for a job, and have been called to one.
    most_threads: usize,
    threads: usize,
    idle: usize,
    called: usize,
    /// The directory the walk waits for while a thread reads it.
    awaited: Option<Vec<u8>>,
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
    /// There may be more threads if the storage is a network's.
    unasked: AtomicBool,
    /// There are no threads, but the stat pool opens nothing.
    pooled: bool,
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
}

impl Drop for Reader {
    fn drop(&mut self) {
        let mut state = self.ahead.state.lock().unwrap_or_else(|e| e.into_inner());
        state.closed = true;
        // A thread that is slow to end must not keep this.
        let wanted = std::mem::take(&mut state.wanted);
        let shares = std::mem::take(&mut state.shares);
        let read = std::mem::take(&mut state.read);
        drop(state);
        self.ahead.work.notify_all();
        drop((wanted, shares, read));
    }
}

impl Reader {
    pub fn new(reading: Reading) -> Self {
        Self::with_free(reading, 1000)
    }

    /// `new`, which starts many threads on network storage if there are at
    /// least so many descriptors free.
    fn with_free(reading: Reading, enough: u64) -> Self {
        // Leave most descriptors to others, as to a second walk or to the
        // reading of attributes.
        let limit = crate::fsops::nofile_limits().map_or(u64::MAX, |limits| limits.rlim_cur);
        let open = crate::fsops::listed_open_descriptor_count(limit).or_else(|| {
            // Without a list, take the lowest free one as their number.
            let start = RelativePath::new(b"").ok()?;
            let next = reading.root.open_directory(&start).ok()?;
            usize::try_from(next.as_raw_fd()).ok()
        });
        let free = open.map_or(0, |open| limit.saturating_sub(open as u64));
        let threads = if free < 200 { 0 } else { LOCAL_THREADS };
        let reader = Self::with(reading, threads, PATIENCE, EXTENT);
        reader.ahead.unasked.store(free >= enough, Relaxed);
        reader
    }

    /// A reader for a copy's scan, which hands on entries in such batches.
    pub fn for_scan(reading: Reading, batches: Batching) -> Self {
        // The copy's workers need descriptors too.
        const ENOUGH: u64 = 4000;
        match batches {
            Batching::Normal => Self::with_free(reading, ENOUGH),
            Batching::Remote | Batching::Compact => {
                let mut reader = Self::with_free(reading, ENOUGH);
                // These are for when memory is short.
                reader.shrink(Extent {
                    held: PART,
                    wide: PART,
                    part: PART,
                    trims: true,
                });
                reader
            }
            Batching::Minimal => {
                let extent = Extent {
                    held: 0,
                    wide: super::SMALL_BATCH,
                    part: super::SMALL_BATCH,
                    trims: true,
                };
                let mut reader = Self::with(reading, 0, Duration::MAX, extent);
                let ahead = Arc::get_mut(&mut reader.ahead).expect("no thread has started");
                ahead.pooled = false;
                reader
            }
        }
    }

    /// Change how much to read ahead before anything is.
    fn shrink(&mut self, extent: Extent) {
        let ahead = Arc::get_mut(&mut self.ahead).expect("no thread has started");
        ahead.extent = extent;
        let state = ahead.state.get_mut().expect("nothing has panicked");
        state.extent = extent;
        state.usual = extent.held / 8;
    }

    fn with(reading: Reading, most_threads: usize, patience: Duration, extent: Extent) -> Self {
        let ahead = Ahead {
            reading,
            extent,
            state: Mutex::new(State {
                extent,
                wanted: BTreeMap::new(),
                shares: VecDeque::new(),
                read: BTreeMap::new(),
                held: 0,
                underway: 0,
                // Read few directories at a time until their size is known.
                usual: (extent.held / 8).max(1),
                most_threads,
                threads: 0,
                idle: 0,
                called: 0,
                awaited: None,
                stopping: false,
                closed: false,
            }),
            work: Condvar::new(),
            arrived: Condvar::new(),
            unasked: AtomicBool::new(false),
            pooled: most_threads == 0,
            pace: AtomicU64::new(0),
            job_pace: AtomicU64::new(0),
        };
        Self {
            ahead: Arc::new(ahead),
            patience,
        }
    }

    /// The contents of the directory at `path`, which is on level `level`.
    /// `expected` is its metadata as the walk saw it. The walk takes each
    /// directory once, in the order of their places.
    pub fn take(&mut self, path: &[u8], expected: &RootMetadata, level: u32) -> Contents {
        let directory = Directory {
            path: path.to_vec(),
            expected: Box::new(*expected),
            level,
        };
        let place = (self.ahead.reading.place)(path);
        let ahead = self.ahead.clone();
        let result = self.with_descriptors(|reader| {
            let mut contents = reader.wait_for(&place, Some(&directory));
            if let Contents::Wide(wide) = &mut contents {
                if let Some(listing) = wide.listing.take() {
                    let started = Instant::now();
                    let names = ahead.reading.root.finish_listing(listing)?;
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

    /// What `take` gives for the start if it holds `names`.
    #[cfg(test)]
    pub(super) fn take_names(&self, names: Vec<RootDirectoryEntry>) -> Contents {
        let start = RelativePath::new(b"").unwrap();
        let root = &self.ahead.reading.root;
        let directory = Directory {
            path: Vec::new(),
            expected: Box::new(root.metadata(&start).unwrap()),
            level: 0,
        };
        let file = root.open_directory(&start).unwrap();
        let done = self.ahead.share_out(Vec::new(), directory, file, names);
        let Done::Contents(_, contents, _) = done else {
            panic!("the names are shared with threads");
        };
        contents
    }

    /// The next entries of a wide directory, or `None` after the last. The
    /// walk takes a part once it is done with the one before.
    pub fn take_part(&mut self, wide: &mut Wide) -> Option<Contents> {
        let part = wide.next_names(&self.ahead.extent);
        if part.is_empty() {
            return None;
        }
        let directory = &wide.directory;
        let ahead = self.ahead.clone();
        let open = || ahead.reading.open(&directory.path, &directory.expected);
        let file = match self.with_descriptors(|_| open()) {
            Ok(file) => file,
            Err(error) => {
                wide.set_names(Vec::new());
                return Some(Contents::Failed(error));
            }
        };
        let place = (self.ahead.reading.place)(&directory.path);
        self.ahead.lock().begin(place.clone());
        let done = self
            .ahead
            .share_out(place.clone(), directory.clone(), file, part);
        self.settle(done);
        Some(self.wait_for(&place, None))
    }

    /// Take the contents of the directory at `place` once they are there. The
    /// walk reads `directory` itself if no thread has started on it.
    fn wait_for(&mut self, place: &[u8], directory: Option<&Directory>) -> Contents {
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
                        let ample = self.ahead.extent.held / 2;
                        let ample = before < ample && state.free() >= ample;
                        let room = if ample { state.room() } else { 0 };
                        let called = state.call(room);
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
                    let directory = directory.expect("a part is being read").clone();
                    Some(state.start(place.to_vec(), directory))
                }
            };
            let Some(job) = job else {
                state.awaited = Some(place.to_vec());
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
            Done::Short(place, error) => Done::Contents(place, Contents::Failed(error), Vec::new()),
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
        state.most_threads = 0;
        ahead.work.notify_all();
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

    fn begin(&mut self, place: Vec<u8>) {
        self.read.insert(place, None);
        self.underway += 1;
    }

    fn start(&mut self, place: Vec<u8>, directory: Directory) -> Job {
        self.begin(place.clone());
        Job::Read(place, directory)
    }

    fn keep(&mut self, place: Vec<u8>, contents: Contents) {
        // Threads can fail on the same directory. The first tells the walk.
        if let Some(read @ None) = self.read.get_mut(&place) {
            let entries = contents.held(&self.extent);
            *read = Some(contents);
            self.held += entries;
            self.underway -= 1;
            self.usual = (self.usual + entries).div_ceil(2);
        }
    }

    /// Entries in `read` once every directory there has been read.
    fn expected(&self) -> usize {
        self.held + self.underway * self.usual
    }

    /// How many more entries to read ahead.
    fn free(&self) -> usize {
        // What comes later in the walk must not keep threads from what comes
        // sooner.
        let first = self.wanted.first_key_value();
        let last = self.read.last_key_value();
        let sooner = first
            .zip(last)
            .is_some_and(|((first, _), (last, _))| first < last);
        let most = self.extent.held << usize::from(sooner);
        most.saturating_sub(self.expected())
    }

    /// How many directories threads may start to read.
    fn room(&self) -> usize {
        if self.is_over() {
            return 0;
        }
        self.free().div_ceil(self.usual).min(self.wanted.len())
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
            let (place, directory) = self.wanted.pop_first()?;
            Some(self.start(place, directory))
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
            // Few of these at a time, since each holds a descriptor.
            Self::Wide(_) => extent.wide,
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

    fn notify(&self, called: usize) {
        for _ in 0..called {
            self.work.notify_one();
        }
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
        match done {
            Done::Contents(place, contents, found) => {
                arrived = state.awaited.as_ref() == Some(&place);
                state.keep(place, contents);
                state.wanted.extend(found);
            }
            Done::Open(open, shares) => {
                // The walk can help.
                arrived = state.awaited.is_some() || state.stopping;
                let shares = shares.into_iter().map(|names| (open.clone(), names));
                state.shares.extend(shares);
            }
            Done::Share => {}
            Done::Short(place, _) => {
                arrived = state.awaited.as_ref() == Some(&place);
                state.read.remove(&place);
                state.underway -= 1;
                state.most_threads = 0;
                self.work.notify_all();
            }
        }
        let job = next(&mut state);
        let jobs = state.shares.len() + state.room();
        let called = state.call(jobs);
        let missing = state.most_threads.saturating_sub(state.threads);
        let time = jobs as u64 * self.job_pace.load(Relaxed);
        let worth = usize::try_from(time / SHARE.as_nanos() as u64).unwrap_or(usize::MAX);
        let started = if start {
            (jobs - called).min(missing).min(worth)
        } else {
            0
        };
        state.threads += started;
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
                state.most_threads = state.most_threads.min(state.threads);
                self.unasked.store(false, Relaxed);
                break;
            }
        }
        // Asking can take as long as reading a directory, so do it only when
        // there is work for more threads. The next to come here starts them.
        let lack = start && jobs.min(worth) > called + started;
        if lack && self.unasked.swap(false, Relaxed) && self.reading.starts_on_network() {
            let mut state = self.lock();
            if state.most_threads > 0 {
                state.most_threads = NETWORK_THREADS;
            }
        }
        job
    }

    fn run(&self, job: Job) -> Done {
        let place = match &job {
            Job::Read(place, _) => place.clone(),
            Job::Inspect(open, _) => open.place.clone(),
        };
        let started = Instant::now();
        let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match job {
            Job::Read(place, directory) => self.read(place, directory),
            Job::Inspect(open, names) => Ok(self.inspect_share(&open, names)),
        }));
        keep_pace(&self.job_pace, started.elapsed().as_nanos() as u64);
        // The walk waits for the directory, so it must get an answer.
        match done.unwrap_or_else(|_| Err(anyhow::anyhow!("reading the directory panicked"))) {
            Ok(done) => done,
            Err(error) if crate::resources::exhausted(&error) => Done::Short(place, error),
            Err(error) => Done::Contents(place, Contents::Failed(error), Vec::new()),
        }
    }

    fn read(&self, place: Vec<u8>, directory: Directory) -> Result<Done> {
        let root = &self.reading.root;
        if let Some(source) = self.reading.hold {
            super::hold_descriptor_directory_for_test(&directory.path, source)?;
        }
        let file = self.reading.open(&directory.path, &directory.expected)?;
        let listing = root.start_listing(&file, self.extent.wide)?;
        if listing.is_finished() && listing.count() <= 2 * self.extent.wide {
            let names = sorted_directory_entries(root.finish_listing(listing)?);
            return Ok(self.share_out(place, directory, file, names));
        }
        let wide = Wide {
            directory,
            listing: Some(listing),
            names: Vec::new().into_iter(),
            room: 0,
        };
        Ok(Done::Contents(place, Contents::Wide(wide), Vec::new()))
    }

    /// Divide `names` in `directory` between threads, or inspect them here
    /// when that takes less time.
    fn share_out(
        &self,
        place: Vec<u8>,
        directory: Directory,
        file: File,
        mut names: Vec<RootDirectoryEntry>,
    ) -> Done {
        let listed = names.len();
        let left_out = self.reading.drop_ignored(&directory.path, &mut names);
        let open = Open {
            place,
            directory,
            file: Arc::new(file),
            ignored: (listed - names.len()) as u64,
            left_out,
            names,
            inspected: Mutex::default(),
        };
        let count = open.names.len();
        let mut inspected = Inspected::default();
        // Until it is known how long a lookup takes, do a few here.
        if self.pace.load(Relaxed) == 0 && !self.pooled {
            let lookups = (0..count).filter(|name| self.lookups(&open, *name..name + 1) > 0);
            inspected.names = lookups.take(SAMPLE).last().map_or(0, |last| last + 1);
            for names in pieces(0..inspected.names, PIECE) {
                let first = names.start;
                inspected.shares.insert(first, self.inspect(&open, names));
            }
        }
        let rest = inspected.names..count;
        let (here, share) = self.division(&open, rest.clone());
        let shares = pieces(rest, share);
        if here {
            let mut entries: Vec<_> = inspected.shares.into_values().collect();
            entries.extend(shares.map(|names| self.inspect(&open, names)));
            return self.finish(&open, entries);
        }
        let shares = shares.collect();
        *open.inspected.lock().unwrap() = inspected;
        Done::Open(Arc::new(open), shares)
    }

    /// How many of `names` take system calls to inspect.
    fn lookups(&self, open: &Open, names: Range<usize>) -> usize {
        let calls =
            |name: &&RootDirectoryEntry| inspection_takes_calls(name, self.reading.link_targets);
        open.names[names].iter().filter(calls).count()
    }

    /// Whether to inspect `names` here, and how many at a time.
    fn division(&self, open: &Open, names: Range<usize>) -> (bool, usize) {
        let time = self.lookups(open, names.clone()) as u64 * self.pace.load(Relaxed);
        let shares = time.div_ceil(SHARE.as_nanos() as u64) as usize;
        if self.pooled || shares <= 1 || names.len() <= 1 {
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
        let shares = std::mem::take(&mut inspected.shares);
        drop(inspected);
        self.finish(open, shares.into_values().collect())
    }

    fn inspect(&self, open: &Open, names: Range<usize>) -> Vec<Found> {
        let lookups = self.lookups(open, names.clone()) as u64;
        let started = Instant::now();
        let directory = (&*open.directory.path, open.directory.level);
        let found = self
            .reading
            .entries(&open.file, directory, &open.names[names], self.pooled);
        if let Some(each) = (started.elapsed().as_nanos() as u64).checked_div(lookups) {
            keep_pace(&self.pace, each);
        }
        found
    }

    /// Drop what turned out to be ignored among the `entries` of a directory,
    /// and want the directories.
    fn finish(&self, open: &Open, mut entries: Vec<Vec<Found>>) -> Done {
        let mut ignored = open.ignored;
        let mut left_out = open.left_out.clone();
        let mut directories = Vec::new();
        let mut names = open.names.iter();
        for share in &mut entries {
            share.retain(|found| {
                let name = names.next().expect("each name was inspected");
                let Ok((entry, seen)) = found else {
                    return true;
                };
                if self.reading.ignores_found(name, entry) {
                    ignored += 1;
                    if self.reading.report_ignored {
                        left_out.push(entry.path.clone());
                    }
                    return false;
                }
                if let Some(seen) = seen {
                    let directory = Directory {
                        path: entry.path.clone(),
                        expected: seen.clone(),
                        level: open.directory.level + 1,
                    };
                    directories.push(((self.reading.place)(&entry.path), directory));
                }
                true
            });
            share.shrink_to_fit();
        }
        // Only what is left counts for `State::held`.
        entries.retain(|share| !share.is_empty());
        entries.shrink_to_fit();
        left_out.sort_unstable();
        let contents = Contents::Listed {
            entries,
            ignored,
            left_out,
        };
        Done::Contents(open.place.clone(), contents, directories)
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
        let reader = Reader::with(reading, threads, patience, extent);
        reader.ahead.job_pace.store(1 << 40, Relaxed);
        reader
    }

    /// The order of `diff`: by the bytes of whole paths.
    fn by_path(path: &[u8]) -> Vec<u8> {
        [path, b"/"].concat()
    }

    fn reading(root: &Path) -> Reading {
        Reading {
            root: Arc::new(Root::open(root).unwrap()),
            base: Vec::new(),
            ignore: None,
            report_ignored: false,
            link_targets: true,
            depth: None,
            place: nested,
            hold: None,
        }
    }

    impl Reading {
        fn seen(&self, path: &[u8]) -> RootMetadata {
            let path = RelativePath::new(path).unwrap();
            self.root.metadata(&path).unwrap()
        }

        fn directory(&self, path: &[u8]) -> Directory {
            Directory {
                path: path.to_vec(),
                expected: Box::new(self.seen(path)),
                level: 1,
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
        let (place, depth) = (reading.place, reading.depth);
        let start = (Vec::new(), Box::new(reading.seen(b"")), 0);
        let mut reader = reader_with(reading, threads, patience, extent);
        let mut lines = Vec::new();
        let mut next = BTreeMap::from([(place(b""), start)]);
        while let Some((_, (path, expected, level))) = next.pop_first() {
            let shown = String::from_utf8_lossy(&path).into_owned();
            let mut taken = Some(reader.take(&path, &expected, level));
            let mut wide = None;
            while let Some(contents) = taken {
                match contents {
                    Contents::Listed {
                        entries, ignored, ..
                    } => {
                        let entries = all(entries);
                        lines.push(format!("{shown}: {} and {ignored}", entries.len()));
                        for found in entries {
                            let (entry, seen) = found.unwrap();
                            let shown = String::from_utf8_lossy(&entry.path);
                            lines.push(format!("{shown} {:?}", entry.kind));
                            let enters = depth.is_none_or(|most| level + 1 < most);
                            assert_eq!(seen.is_some(), entry.kind == Kind::Dir && enters);
                            if let Some(seen) = seen {
                                next.insert(place(&entry.path), (entry.path, seen, level + 1));
                            }
                        }
                    }
                    Contents::Wide(found) => {
                        assert_eq!(found.path(), path);
                        lines.push(format!("{shown}: wide"));
                        wide = Some(found);
                    }
                    Contents::Failed(error) => lines.push(format!("{shown}: {error:#}")),
                }
                taken = wide.as_mut().and_then(|wide| reader.take_part(wide));
            }
        }
        lines
    }

    #[test]
    fn threads_change_nothing_in_what_a_walk_takes() {
        let directory = crate::test_support::tempdir().unwrap();
        tree(directory.path());
        let ignore = super::super::build_ignore(&["e3".into(), "*/f1*".into()]).unwrap();
        let ignore = ignore.map(Arc::new);
        for place in [nested, by_path as fn(&[u8]) -> Vec<u8>] {
            let ignore = ignore.clone();
            for (ignore, depth) in [(None, None), (ignore.clone(), None), (ignore, Some(3))] {
                let reading = || Reading {
                    place,
                    ignore: ignore.clone(),
                    depth,
                    ..reading(directory.path())
                };
                let alone = walked(reading(), 0, Duration::MAX);
                assert!(alone.iter().any(|line| line == "wide: wide"));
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
    fn names_keep_their_order_while_their_memory_shrinks() {
        let directory = crate::test_support::tempdir().unwrap();
        for batches in [
            Batching::Compact,
            Batching::Minimal,
            Batching::Remote,
            Batching::Normal,
        ] {
            let reading = reading(directory.path());
            let mut wide = Wide {
                directory: reading.directory(b""),
                listing: None,
                names: Vec::new().into_iter(),
                room: 0,
            };
            let extent = Reader::for_scan(reading, batches).ahead.extent;
            let count = 4 * super::super::BATCH + 1;
            let name = |index: usize| format!("name-{index:08}").into_bytes();
            let names = (0..count).rev().map(name);
            let names = names.map(|name| RootDirectoryEntry::from_name(name, None));
            wide.set_names(sorted_directory_entries(names.collect()));
            let (mut next, mut shrinks) = (0, 0);
            while next < count {
                let before = wide.room;
                let part = wide.next_names(&extent);
                if wide.room < before {
                    assert!(wide.room <= before / 2);
                    shrinks += 1;
                }
                assert_eq!(part.len(), extent.part.min(count - next));
                for entry in part {
                    assert_eq!(entry.name, name(next));
                    next += 1;
                }
            }
            assert!(wide.next_names(&extent).is_empty());
            // Half of that is small enough.
            assert_eq!(shrinks, u32::from(batches != Batching::Normal));
        }
    }

    #[test]
    fn a_wide_directory_is_taken_in_parts() {
        let directory = crate::test_support::tempdir().unwrap();
        tree(directory.path());
        for threads in [0, 5] {
            let reading = reading(directory.path());
            let start = reading.seen(b"wide");
            let below = |path: &[u8]| {
                let path = RelativePath::new(path).unwrap();
                Root::open(directory.path())
                    .unwrap()
                    .metadata(&path)
                    .unwrap()
            };
            let mut reader = reader(reading, threads, Duration::ZERO);
            let Contents::Wide(mut wide) = reader.take(b"wide", &start, 1) else {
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
                let Some(Contents::Listed { entries, .. }) = reader.take_part(&mut wide) else {
                    panic!("the part was not read");
                };
                let entries = all(entries);
                assert_eq!(entries.len(), part.len());
                let mut directories = Vec::new();
                for (name, found) in part.iter().zip(entries) {
                    let expected = [b"wide/", name.name.as_slice()].concat();
                    match found {
                        Ok((entry, _)) => {
                            assert_eq!(entry.path, expected);
                            if entry.kind == Kind::Dir {
                                directories.push(entry.path);
                            }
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
                for path in directories {
                    for (path, held) in [(path.clone(), 1), (join(&path, b"below"), 0)] {
                        let Contents::Listed { entries, .. } = reader.take(&path, &below(&path), 2)
                        else {
                            panic!("the directory was not read");
                        };
                        assert_eq!(all(entries).len(), held);
                    }
                }
            }
            assert_eq!(found_below, (2 * WIDE).div_ceil(100));
            assert!(reader.take_part(&mut wide).is_none());
        }
    }

    /// Threads stop reading ahead of a walk that does not go on.
    #[test]
    fn what_is_read_ahead_is_bounded() {
        let directory = crate::test_support::tempdir().unwrap();
        let directories: Vec<_> = (0..HELD / 8).map(|index| format!("d{index:05}")).collect();
        for name in &directories {
            let below = directory.path().join(name);
            fs::create_dir(&below).unwrap();
            for file in 0..15 {
                fs::write(below.join(format!("f{file}")), b"").unwrap();
            }
        }
        let reading = reading(directory.path());
        let seen: Vec<_> = directories
            .iter()
            .map(|name| reading.seen(name.as_bytes()))
            .collect();
        let threads = 4;
        let start = reading.seen(b"");
        let mut reader = reader(reading, threads, Duration::ZERO);
        let taken = reader.take(b"", &start, 0);
        assert_eq!(taken.held(&EXTENT), directories.len() + 1);
        let state = once_idle(&reader);
        // They stop at the most, or found it reached while the start was
        // there as well.
        let most = HELD + 16 * threads;
        assert!(state.held <= most && state.held + directories.len() >= HELD);
        assert!(!state.wanted.is_empty());
        let before = state.read.len();
        drop(state);
        for (index, name) in directories.iter().enumerate() {
            assert_eq!(
                reader.take(name.as_bytes(), &seen[index], 1).held(&EXTENT),
                16
            );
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
    fn stopping_leaves_no_threads_and_no_listings() {
        let directory = crate::test_support::tempdir().unwrap();
        for path in ["a/below", "wide/0", "wide/1", "wide/2", "wide/3"] {
            fs::create_dir_all(directory.path().join(path)).unwrap();
        }
        let extent = Extent { wide: 3, ..EXTENT };
        let reading = reading(directory.path());
        let [start, wide] = [b"".as_slice(), b"wide"].map(|path| reading.seen(path));
        let mut reader = reader_with(reading, 3, Duration::ZERO, extent);
        assert_eq!(reader.take(b"", &start, 0).held(&extent), 3);
        let state = once_idle(&reader);
        let held = |path: &[u8]| state.read[path].as_ref().unwrap().held(&extent);
        // A listing holds a descriptor however few names it has read.
        assert_eq!([held(b"a"), held(b"wide")], [2, extent.wide]);
        assert_eq!(state.held, held(b"a") + held(b"a\0below") + extent.wide);
        drop(state);
        reader.stop_threads();
        let state = reader.ahead.lock();
        assert_eq!((state.threads, state.underway, state.held), (0, 0, 3));
        assert!(!state.read.contains_key(b"wide".as_slice()));
        drop(state);
        // The walk reads the rest itself.
        let Contents::Wide(mut found) = reader.take(b"wide", &wide, 1) else {
            panic!("the directory is not wide");
        };
        assert_eq!(reader.take_part(&mut found).unwrap().held(&extent), 5);
        assert!(reader.take_part(&mut found).is_none());
        assert_eq!(reader.ahead.lock().threads, 0);
    }

    #[test]
    fn the_budget_favors_what_comes_sooner_and_counts_each_directory_once() {
        let directory = crate::test_support::tempdir().unwrap();
        let reading = reading(directory.path());
        let any = reading.directory(b"");
        let reader = reader(reading, 4, Duration::ZERO);
        let mut state = reader.ahead.lock();
        // Too much is held, but that comes later in the walk than "b".
        state.begin(b"m".to_vec());
        state.held = HELD;
        state.wanted.insert(b"z".to_vec(), any.clone());
        assert_eq!(state.room(), 0);
        state.wanted.insert(b"b".to_vec(), any);
        assert!(state.room() > 0);
        state.held = 2 * HELD;
        assert_eq!(state.room(), 0);
        // Two threads that fail on one directory give one answer.
        let failed = || Contents::Failed(anyhow::anyhow!("twice"));
        state.held = 0;
        state.keep(b"m".to_vec(), failed());
        state.keep(b"m".to_vec(), failed());
        assert_eq!((state.underway, state.held), (0, 1));
        assert!(matches!(
            state.read.remove(b"m".as_slice()),
            Some(Some(Contents::Failed(_)))
        ));
        state.keep(b"m".to_vec(), failed());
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
        for depth in [None, Some(2)] {
            let reading = Reading {
                depth,
                ignore: ignore.clone().map(Arc::new),
                ..reading(directory.path())
            };
            let below = reading.directory(b"d");
            let file = reading.open(b"d", &below.expected).unwrap();
            let names = names.iter().map(|name| name.clone().into_bytes());
            let names = names.map(|name| RootDirectoryEntry::from_name(name, None));
            let reader = reader(reading, 0, Duration::MAX);
            let done = reader
                .ahead
                .share_out(b"d".to_vec(), below, file, names.collect());
            let Done::Contents(_, contents, directories) = done else {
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
            let kinds: Vec<_> = entries.map(|(entry, _)| entry.kind).collect();
            assert_eq!(kinds, [Kind::Dir, Kind::File]);
            assert_eq!(directories.len(), usize::from(depth.is_none()));
        }
    }

    #[test]
    fn a_directory_that_fails_or_panics_is_reported_in_its_place() {
        fn place(path: &[u8]) -> Vec<u8> {
            assert!(!path.ends_with(b"/panics"), "test panic");
            nested(path)
        }
        let directory = crate::test_support::tempdir().unwrap();
        for path in ["a", "b/panics", "c"] {
            fs::create_dir_all(directory.path().join(path)).unwrap();
        }
        for threads in [0, 2] {
            let reading = Reading {
                place,
                ..reading(directory.path())
            };
            let seen = |path: &[u8]| reading.seen(path);
            let known = [b"".as_slice(), b"a", b"b", b"c"].map(|path| (path, seen(path)));
            let mut reader = reader(reading.clone(), threads, Duration::ZERO);
            let mut taken = |path: &[u8], seen: usize| match reader.take(path, &known[seen].1, 0) {
                Contents::Listed { entries, .. } => all(entries).len().to_string(),
                Contents::Wide(_) => "wide".into(),
                Contents::Failed(error) => format!("{error:#}"),
            };
            assert_eq!(taken(b"", 0), "3");
            assert_eq!(taken(b"a", 1), "0");
            assert_eq!(taken(b"b", 2), "reading the directory panicked");
            assert!(taken(b"beyond", 2).contains("No such file"));
            // The walk does not enter another directory than it saw.
            if threads == 0 {
                assert!(taken(b"c", 1).contains("changed identity"));
            }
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
            part: 3,
            trims: true,
        };
        let reading = reading(directory.path());
        let start = reading.seen(b"");
        let expected = walked_with(reading.clone(), 0, Duration::MAX, extent);
        assert!(expected.iter().any(|line| line == "d39/e4: wide"));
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
        let mut reader = reader_with(reading, 16, Duration::ZERO, extent);
        let Contents::Failed(error) = reader.take(b"", &start, 0) else {
            panic!("a directory was read without a descriptor");
        };
        assert!(crate::resources::exhausted(&error), "{error:#}");
        assert_eq!(reader.ahead.lock().most_threads, 0);
    }
}
