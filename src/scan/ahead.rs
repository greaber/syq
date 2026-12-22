//! Reads the directories of a depth-first walk before the walk comes to them.
//!
//! A walk that reads one directory at a time waits for storage once or more
//! for each. Here several threads read the directories that come next, and
//! those found in them, while the walk takes them in its own order. The walk
//! reads too: it alone is enough for a small tree on fast storage, and the
//! other threads start once it has spent `PATIENCE` reading.

use super::{inspect_descriptor_entries, inspection_takes_calls, sorted_directory_entries};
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
/// Entries read ahead of the walk, about, those being read included.
const HELD: usize = 16 << 10;
/// Threads stop at about this many names in a directory. The walk reads the
/// rest once it is there and takes the entries in parts of `PART`, and
/// threads read ahead only the directories in a part.
const WIDE: usize = 4 << 10;
pub(super) const PART: usize = 1 << 10;
/// The names of a directory are divided between threads so that each is busy
/// for about this long, but they are never inspected more than `PIECE` at a
/// time.
const SHARE: Duration = Duration::from_micros(200);
const PIECE: usize = 128;
/// Names to inspect before it is known how long one takes.
const SAMPLE: usize = 4;

/// What a walk wants to know of each directory.
#[derive(Clone)]
pub(crate) struct Reading {
    pub root: Arc<Root>,
    /// The directory the walk starts from, beneath `root`.
    pub base: PathBytes,
    pub ignore: Option<Arc<Gitignore>>,
    /// Look every entry up. Otherwise the walk only wants names and types,
    /// and only directories it enters are looked up if the listing tells.
    pub metadata: bool,
    pub link_targets: bool,
    /// The deepest level to read; direct children of the start are level 1.
    pub depth: Option<u32>,
    /// A directory's place in the walk: the walk takes them in this order.
    pub place: fn(&[u8]) -> Vec<u8>,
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
}

impl Wide {
    pub fn path(&self) -> &[u8] {
        &self.directory.path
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

    /// Whether the walk needs more of `name`, in a directory on `level`, than
    /// the listing says.
    fn is_looked_up(&self, name: &RootDirectoryEntry, level: u32) -> bool {
        let enters = |kind| kind == MODE_DIRECTORY && self.enters(level);
        self.metadata || name.file_type.is_none_or(enters)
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
        let inspect = |names: &[RootDirectoryEntry]| {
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
        };
        if self.metadata {
            return inspect(names).collect();
        }
        // The rest is only named.
        let looked_up = |name: &RootDirectoryEntry| self.is_looked_up(name, level);
        let unknown: Vec<_> = names
            .iter()
            .filter(|name| looked_up(name))
            .cloned()
            .collect();
        let mut inspected = inspect(&unknown);
        let name = |name: &RootDirectoryEntry| match name.file_type {
            Some(kind) if !looked_up(name) => {
                let entry = crate::fsops::named_entry(join(parent, &name.name), kind);
                Ok((entry, None))
            }
            _ => inspected.next().expect("one for each name"),
        };
        names.iter().map(name).collect()
    }

    /// Remove names in the directory at `parent` that the patterns leave out,
    /// as far as the listing tells what they are.
    pub fn drop_ignored(&self, parent: &[u8], names: &mut Vec<RootDirectoryEntry>) {
        if self.ignore.is_some() {
            names.retain(|name| {
                name.file_type.is_none_or(|kind| {
                    !self.ignores(&join(parent, &name.name), kind == MODE_DIRECTORY)
                })
            });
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
    inspected: Mutex<Inspected>,
}

/// What was found under the names so far, by the first name of each share.
#[derive(Default)]
struct Inspected {
    shares: BTreeMap<usize, Vec<Found>>,
    names: usize,
}

enum Job {
    /// Read a directory. If that is the `last` attempt, no other thread holds
    /// what it may lack.
    Read(Vec<u8>, Directory, bool),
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
    Short(Vec<u8>),
}

struct State {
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
    /// How many threads there may be, none when the walk is to read alone,
    /// how many there are, wait for a job, and have been called to one.
    most_threads: usize,
    threads: usize,
    idle: usize,
    called: usize,
    /// The directory the walk waits for while a thread reads it.
    awaited: Option<Vec<u8>>,
    /// The walk waits until no directory is being read.
    stopping: bool,
    closed: bool,
}

struct Ahead {
    reading: Reading,
    state: Mutex<State>,
    /// A thread has been called, or the walk has ended.
    work: Condvar,
    /// The walk can go on, or inspect names.
    arrived: Condvar,
    /// There may be more threads if the storage is a network's.
    unasked: AtomicBool,
    /// There are no threads, but the stat pool opens nothing.
    pooled: bool,
    /// How many nanoseconds looking a name up took lately.
    pace: AtomicU64,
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
        drop(state);
        self.ahead.work.notify_all();
    }
}

impl Reader {
    pub fn new(reading: Reading) -> Self {
        // Leave most descriptors to others, as to a second walk.
        let free = crate::resources::Descriptors::current()
            .map_or(u64::MAX, |fds| fds.limit.saturating_sub(fds.open));
        let threads = if free < 200 { 0 } else { LOCAL_THREADS };
        let reader = Self::with_threads(reading, threads, PATIENCE);
        reader.ahead.unasked.store(free >= 1000, Relaxed);
        reader
    }

    fn with_threads(reading: Reading, most_threads: usize, patience: Duration) -> Self {
        let ahead = Ahead {
            reading,
            state: Mutex::new(State {
                wanted: BTreeMap::new(),
                shares: VecDeque::new(),
                read: BTreeMap::new(),
                held: 0,
                underway: 0,
                // Read few directories at a time until their size is known.
                usual: HELD / 8,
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
        let reading = &self.ahead.reading;
        let place = (reading.place)(path);
        let root = reading.root.clone();
        let mut contents = self.wait_for(&place, Some(&directory));
        if let Contents::Wide(wide) = &mut contents {
            if let Some(listing) = wide.listing.take() {
                let started = Instant::now();
                match root.finish_listing(listing) {
                    Ok(names) => wide.names = sorted_directory_entries(names).into_iter(),
                    Err(error) => return Contents::Failed(error),
                }
                self.patience = self.patience.saturating_sub(started.elapsed());
            }
        }
        contents
    }

    /// The next entries of a wide directory, or `None` after the last. The
    /// walk takes a part once it is done with the one before.
    pub fn take_part(&mut self, wide: &mut Wide) -> Option<Contents> {
        let part: Vec<_> = wide.names.by_ref().take(PART).collect();
        if part.is_empty() {
            return None;
        }
        let directory = &wide.directory;
        let file = match self.open(directory) {
            Ok(file) => file,
            Err(error) => {
                wide.names = Vec::new().into_iter();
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

    /// Open `directory` for the walk, whatever threads hold.
    fn open(&mut self, directory: &Directory) -> Result<File> {
        let ahead = self.ahead.clone();
        let open = || ahead.reading.open(&directory.path, &directory.expected);
        open().or_else(|error| {
            if !crate::resources::exhausted(&error) {
                return Err(error);
            }
            self.stop_threads();
            open()
        })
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
                        state.held -= contents.held();
                        // Threads that found no room go on once there is some
                        // for a while.
                        let ample = before < HELD / 2 && state.free() >= HELD / 2;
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
            if self.work(job) {
                self.stop_threads();
            }
        }
    }

    /// Do a job as the walk. Returns whether it was short of something.
    fn work(&mut self, job: Job) -> bool {
        let started = Instant::now();
        let done = self.ahead.run(job);
        self.patience = self.patience.saturating_sub(started.elapsed());
        let short = matches!(done, Done::Short(_));
        self.settle(done);
        short
    }

    fn settle(&self, done: Done) {
        self.ahead.settle(done, self.patience.is_zero(), |_| None);
    }

    /// Have threads read no more directories, and wait until none is being
    /// read, so that they hold no descriptors.
    fn stop_threads(&mut self) {
        let ahead = self.ahead.clone();
        let mut state = ahead.lock();
        state.most_threads = 0;
        while state.underway > 0 {
            if let Some(share) = state.take_share() {
                drop(state);
                self.work(share);
                state = ahead.lock();
            } else {
                state.stopping = true;
                state = ahead.arrived.wait(state).unwrap();
                state.stopping = false;
            }
        }
        // Listings hold descriptors as well. The walk will read them again.
        let unfinished = |contents: &Option<Contents>| matches!(contents, Some(Contents::Wide(_)));
        state.read.retain(|_, contents| !unfinished(contents));
        state.held = state.read.values().flatten().map(Contents::held).sum();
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
        let last = self.most_threads == 0 && self.underway == 0;
        self.begin(place.clone());
        Job::Read(place, directory, last)
    }

    fn keep(&mut self, place: Vec<u8>, contents: Contents) {
        // Threads can fail on the same directory. The first tells the walk.
        if let Some(read @ None) = self.read.get_mut(&place) {
            let entries = contents.held();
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
        let most = if sooner { 2 * HELD } else { HELD };
        most.saturating_sub(self.expected())
    }

    /// How many directories threads may start to read.
    fn room(&self) -> usize {
        if self.most_threads == 0 {
            return 0;
        }
        self.free().div_ceil(self.usual).min(self.wanted.len())
    }

    /// The next job for a thread that reads ahead.
    fn next(&mut self) -> Option<Job> {
        if self.closed {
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

impl Contents {
    /// What this counts for in `State::held`.
    fn held(&self) -> usize {
        match self {
            Self::Listed { entries, .. } => entries.iter().map(Vec::len).sum::<usize>() + 1,
            Self::Wide(wide) => wide.listing.as_ref().map_or(0, Listing::count) + 1,
            Self::Failed(_) => 1,
        }
    }
}

impl Ahead {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// Read ahead until the walk ends.
    fn help(self: Arc<Self>) {
        let mut job = self.wait_for_job();
        while let Some(next) = job {
            job = self
                .settle(self.run(next), true, State::next)
                .or_else(|| self.wait_for_job());
        }
    }

    fn wait_for_job(&self) -> Option<Job> {
        let mut state = self.lock();
        loop {
            let job = state.next();
            if job.is_some() || state.closed {
                return job;
            }
            state.idle += 1;
            let uncalled = |state: &mut State| {
                let called = state.called > 0;
                state.called -= usize::from(called);
                !called && !state.closed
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
        let start = start && !state.closed;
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
            Done::Short(place) => {
                arrived = state.awaited.as_ref() == Some(&place);
                state.read.remove(&place);
                state.underway -= 1;
                state.most_threads = 0;
            }
        }
        arrived |= state.stopping && state.underway == 0;
        let job = next(&mut state);
        let jobs = state.shares.len() + state.room();
        let called = state.call(jobs);
        let missing = state.most_threads.saturating_sub(state.threads);
        let started = if start {
            (jobs - called).min(missing)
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
                state.most_threads = state.threads;
                break;
            }
        }
        // Asking can take as long as reading a directory, so do it only when
        // there is work for more threads. The next to come here starts them.
        let lack = start && jobs > called + started;
        if lack && self.unasked.swap(false, Relaxed) && self.reading.starts_on_network() {
            let mut state = self.lock();
            if state.most_threads > 0 {
                state.most_threads = NETWORK_THREADS;
            }
        }
        job
    }

    fn run(&self, job: Job) -> Done {
        let (place, last) = match &job {
            Job::Read(place, _, last) => (place.clone(), *last),
            Job::Inspect(open, _) => (open.place.clone(), true),
        };
        let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match job {
            Job::Read(place, directory, _) => self.read(place, directory),
            Job::Inspect(open, names) => Ok(self.inspect_share(&open, names)),
        }));
        // The walk waits for the directory, so it must get an answer.
        match done.unwrap_or_else(|_| Err(anyhow::anyhow!("reading the directory panicked"))) {
            Ok(done) => done,
            Err(error) if !last && crate::resources::exhausted(&error) => Done::Short(place),
            Err(error) => Done::Contents(place, Contents::Failed(error), Vec::new()),
        }
    }

    fn read(&self, place: Vec<u8>, directory: Directory) -> Result<Done> {
        let root = &self.reading.root;
        let file = self.reading.open(&directory.path, &directory.expected)?;
        let listing = root.start_listing(&file, WIDE)?;
        if listing.is_finished() {
            let names = sorted_directory_entries(root.finish_listing(listing)?);
            return Ok(self.share_out(place, directory, file, names));
        }
        let wide = Wide {
            directory,
            listing: Some(listing),
            names: Vec::new().into_iter(),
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
        self.reading.drop_ignored(&directory.path, &mut names);
        let open = Open {
            place,
            directory,
            file: Arc::new(file),
            ignored: (listed - names.len()) as u64,
            names,
            inspected: Mutex::default(),
        };
        let count = open.names.len();
        let mut entries = Vec::new();
        let mut first = 0;
        if self.pace.load(Relaxed) == 0 && !self.pooled {
            first = SAMPLE.min(count);
            entries.push(self.inspect(&open, 0..first));
        }
        let (here, share) = self.division(&open, first..count);
        let shares: Vec<_> = (first..count)
            .step_by(share)
            .map(|first| first..(first + share).min(count))
            .collect();
        if here {
            entries.extend(shares.into_iter().map(|names| self.inspect(&open, names)));
            return self.finish(&open, entries);
        }
        let inspected = Inspected {
            shares: entries.into_iter().map(|entries| (0, entries)).collect(),
            names: first,
        };
        *open.inspected.lock().unwrap() = inspected;
        Done::Open(Arc::new(open), shares)
    }

    /// How many of `names` take system calls to inspect.
    fn lookups(&self, open: &Open, names: Range<usize>) -> usize {
        let level = open.directory.level;
        let looks_up = |name: &&RootDirectoryEntry| {
            self.reading.is_looked_up(name, level)
                && inspection_takes_calls(name, self.reading.link_targets)
        };
        open.names[names].iter().filter(looks_up).count()
    }

    /// Whether to inspect `names` here, and how many at a time.
    fn division(&self, open: &Open, names: Range<usize>) -> (bool, usize) {
        let time = self.lookups(open, names.clone()) as u64 * self.pace.load(Relaxed);
        let shares = time.div_ceil(SHARE.as_nanos() as u64) as usize;
        if self.pooled || shares <= 1 {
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
            // A thread that had to wait for a processor must not look slow.
            let pace = match self.pace.load(Relaxed) {
                0 => each,
                before => (before + each.min(3 * before)) / 2,
            };
            self.pace.store(pace.max(1), Relaxed);
        }
        found
    }

    /// Drop what turned out to be ignored among the `entries` of a directory,
    /// and want the directories.
    fn finish(&self, open: &Open, mut entries: Vec<Vec<Found>>) -> Done {
        let mut ignored = open.ignored;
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
            // Only what is left counts for `State::held`.
            share.shrink_to_fit();
        }
        let contents = Contents::Listed { entries, ignored };
        Done::Contents(open.place.clone(), contents, directories)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// The order of `find`: a directory's contents follow it.
    fn nested(path: &[u8]) -> Vec<u8> {
        let separated = |byte: &u8| if *byte == b'/' { 0 } else { *byte };
        path.iter().map(separated).collect()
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
            metadata: true,
            link_targets: true,
            depth: None,
            place: nested,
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
    fn once_idle(reader: &Reader, threads: usize) -> MutexGuard<'_, State> {
        let started = Instant::now();
        loop {
            let state = reader.ahead.lock();
            if state.idle == threads {
                return state;
            }
            drop(state);
            assert!(started.elapsed() < Duration::from_secs(60));
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Everything a walk in the reader's order takes, one line for each.
    fn walked(reading: Reading, threads: usize, patience: Duration) -> Vec<String> {
        let (place, metadata, depth) = (reading.place, reading.metadata, reading.depth);
        let start = (Vec::new(), Box::new(reading.seen(b"")), 0);
        let mut reader = Reader::with_threads(reading, threads, patience);
        let mut lines = Vec::new();
        let mut next = BTreeMap::from([(place(b""), start)]);
        while let Some((_, (path, expected, level))) = next.pop_first() {
            let shown = String::from_utf8_lossy(&path).into_owned();
            let mut taken = Some(reader.take(&path, &expected, level));
            let mut wide = None;
            while let Some(contents) = taken {
                match contents {
                    Contents::Listed { entries, ignored } => {
                        let entries = all(entries);
                        lines.push(format!("{shown}: {} and {ignored}", entries.len()));
                        for found in entries {
                            let (entry, seen) = found.unwrap();
                            let shown = String::from_utf8_lossy(&entry.path);
                            lines.push(format!("{shown} {:?}", entry.kind));
                            let enters = depth.is_none_or(|most| level + 1 < most);
                            assert_eq!(seen.is_some(), entry.kind == Kind::Dir && enters);
                            assert_eq!(entry.ino != 0, metadata || seen.is_some(), "{shown}");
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
                let reading = |metadata| Reading {
                    place,
                    metadata,
                    ignore: ignore.clone(),
                    depth,
                    ..reading(directory.path())
                };
                let alone = walked(reading(true), 0, Duration::MAX);
                assert!(alone.iter().any(|line| line == "wide: wide"));
                let deep = alone
                    .iter()
                    .any(|line| line == "wide/8007/below: 0 and 0" || line.contains("deep-8/x "));
                assert_eq!(deep, depth.is_none());
                let ignored = !alone.iter().any(|line| line.contains("/e3 "));
                assert_eq!(ignored, ignore.is_some());
                for threads in [0, 1, 3, 16] {
                    for metadata in [true, false] {
                        let shared = walked(reading(metadata), threads, Duration::ZERO);
                        assert_eq!(shared, alone, "{threads} threads, metadata {metadata}");
                    }
                }
            }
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
            let mut reader = Reader::with_threads(reading, threads, Duration::ZERO);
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
                    let state = once_idle(&reader, threads);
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
        let mut reader = Reader::with_threads(reading, threads, Duration::ZERO);
        let taken = reader.take(b"", &start, 0);
        assert_eq!(taken.held(), directories.len() + 1);
        let state = once_idle(&reader, threads);
        // They stop at the most, or found it reached while the start was
        // there as well.
        let most = HELD + 16 * threads;
        assert!(state.held <= most && state.held + directories.len() >= HELD);
        assert!(!state.wanted.is_empty());
        let before = state.read.len();
        drop(state);
        for (index, name) in directories.iter().enumerate() {
            assert_eq!(reader.take(name.as_bytes(), &seen[index], 1).held(), 16);
            // They go on once the walk has taken half of that.
            let taken = index + 1;
            if taken == before / 2 + 8 {
                let state = once_idle(&reader, threads);
                assert!(taken + state.read.len() > before);
                assert!(state.held <= most && state.held > HELD / 2);
            }
        }
        assert_eq!(reader.ahead.lock().held, 0);
    }

    #[test]
    fn the_budget_favors_what_comes_sooner_and_counts_each_directory_once() {
        let directory = crate::test_support::tempdir().unwrap();
        let reading = reading(directory.path());
        let any = reading.directory(b"");
        let reader = Reader::with_threads(reading, 4, Duration::ZERO);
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
        for (metadata, depth) in [(true, None), (false, None), (false, Some(2))] {
            let reading = Reading {
                metadata,
                depth,
                ignore: ignore.clone().map(Arc::new),
                ..reading(directory.path())
            };
            let below = reading.directory(b"d");
            let file = reading.open(b"d", &below.expected).unwrap();
            let names = names.iter().map(|name| name.clone().into_bytes());
            let names = names.map(|name| RootDirectoryEntry::from_name(name, None));
            let reader = Reader::with_threads(reading, 0, Duration::MAX);
            let done = reader
                .ahead
                .share_out(b"d".to_vec(), below, file, names.collect());
            let Done::Contents(_, contents, directories) = done else {
                panic!("no thread is there to help");
            };
            assert_eq!(contents.held(), 3);
            let Contents::Listed {
                entries,
                ignored: left_out,
            } = contents
            else {
                panic!("the directory is small");
            };
            assert_eq!(left_out, ignored as u64);
            assert_eq!(entries.iter().map(Vec::capacity).sum::<usize>(), 2);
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
            let mut reader = Reader::with_threads(reading.clone(), threads, Duration::ZERO);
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
        tree(directory.path());
        let expected = walked(reading(directory.path()), 0, Duration::MAX);
        let ready = [(); 4].map(|()| reading(directory.path()));
        let start = ready[0].seen(b"");
        let mut limits = crate::fsops::nofile_limits().unwrap();
        let open = crate::resources::Descriptors::current().unwrap().open;
        for (free, reading) in (3..).step_by(3).zip(ready.clone()) {
            limits.rlim_cur = open + free;
            crate::fsops::set_nofile_limits(&limits).unwrap();
            assert_eq!(walked(reading, 16, Duration::ZERO), expected, "{free} free");
        }
        // The walk alone cannot do without either.
        limits.rlim_cur = open;
        crate::fsops::set_nofile_limits(&limits).unwrap();
        let mut reader = Reader::with_threads(ready[0].clone(), 16, Duration::ZERO);
        let Contents::Failed(error) = reader.take(b"", &start, 0) else {
            panic!("a directory was read without a descriptor");
        };
        assert!(crate::resources::exhausted(&error), "{error:#}");
        assert_eq!(reader.ahead.lock().most_threads, 0);
    }
}
