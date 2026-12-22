//! Reads the directories of a depth-first walk before the walk comes to them.
//!
//! A walk that reads one directory at a time waits for storage once or more
//! for each. Here several threads read the directories that come next, and
//! those found in them, while the walk takes them in its own order. The walk
//! reads too: it alone is enough for a small tree on fast storage, and the
//! other threads start once it has spent `PATIENCE` reading.

use super::{inspect_descriptor_entries, sorted_directory_entries};
use crate::fsops::join;
use crate::proto::{Entry, Kind, PathBytes};
use crate::rooted::{Listing, RelativePath, Root, RootDirectoryEntry, RootMetadata};
use crate::sys::MODE_DIRECTORY;
use anyhow::Result;
use ignore::gitignore::Gitignore;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::ffi::OsStr;
use std::fs::File;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::Scope;
use std::time::{Duration, Instant};

/// How long the walk reads by itself before other threads join it.
const PATIENCE: Duration = Duration::from_micros(500);
/// Threads on local storage, where they mostly keep processors busy, and on
/// network storage, where they mostly wait. Each holds at most two
/// descriptors.
const LOCAL_THREADS: usize = 8;
const NETWORK_THREADS: usize = 32;
/// Entries read ahead of the walk, about, those being read included.
const HELD: usize = 16 << 10;
/// Threads stop at about this many names in a directory. The walk reads the
/// rest once it is there and takes the entries in parts of `PART`, and
/// threads read ahead only the directories in a part.
const WIDE: usize = 4 << 10;
const PART: usize = 1 << 10;

/// What a walk wants to know of each directory.
#[derive(Clone)]
pub(crate) struct Reading<'a> {
    pub root: &'a Root,
    /// The directory the walk starts from, beneath `root`.
    pub base: &'a [u8],
    pub ignore: Option<&'a Gitignore>,
    /// Stat every entry. Otherwise those whose type the listing gives are
    /// only named.
    pub metadata: bool,
    pub link_targets: bool,
    /// The deepest level to read; direct children of the start are level 1.
    pub depth: Option<u32>,
    /// A directory's place in the walk: the walk takes them in this order.
    pub place: fn(&[u8]) -> Vec<u8>,
}

/// An entry, or the path of one that could not be inspected. A directory
/// comes with its metadata, unless the walk only wants names, so that the
/// walk enters no other. Paths are beneath the start.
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

/// A directory with too many names to inspect them all at once.
pub(crate) struct Wide {
    directory: Directory,
    file: Arc<File>,
    /// The names a thread has read, until the walk reads the rest.
    listing: Option<Listing>,
    /// The names not inspected yet, sorted, each once.
    names: std::vec::IntoIter<RootDirectoryEntry>,
}

impl Wide {
    pub fn path(&self) -> &[u8] {
        &self.directory.path
    }
}

impl Reading<'_> {
    /// Open the directory at `path`, which must be the one the walk saw.
    pub fn open(&self, path: &[u8], expected: Option<&RootMetadata>) -> Result<File> {
        let path = RelativePath::new(&join(self.base, path))?;
        match expected {
            Some(expected) => self.root.open_directory_verified(&path, *expected),
            None => self.root.open_directory(&path),
        }
    }

    /// Inspect `names` in `directory`, whose path beneath the start is
    /// `parent`, or only name them when that is all the walk wants.
    pub fn entries(
        &self,
        directory: &File,
        parent: &[u8],
        names: &[RootDirectoryEntry],
        parallel: bool,
    ) -> Vec<Found> {
        let inspect = |names: &[RootDirectoryEntry]| {
            inspect_descriptor_entries(
                self.root,
                directory,
                parent,
                names,
                parallel,
                self.link_targets,
            )
            .into_iter()
            .map(|(path, found)| match found {
                Ok((entry, seen)) if entry.kind == Kind::Dir => Ok((entry, Some(Box::new(seen)))),
                Ok((entry, _)) => Ok((entry, None)),
                Err(error) => Err((path, error)),
            })
        };
        if self.metadata {
            return inspect(names).collect();
        }
        let mut found = Vec::with_capacity(names.len());
        for name in names {
            let Some(kind) = name.file_type else {
                found.extend(inspect(std::slice::from_ref(name)));
                continue;
            };
            let entry = crate::fsops::named_entry(join(parent, &name.name), kind);
            found.push(Ok((entry, None)));
        }
        found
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
            .is_some_and(|matcher| matcher.matched(path, directory).is_ignore())
    }
}

#[derive(Clone)]
struct Directory {
    path: PathBytes,
    /// What the walk saw of it, when it read metadata.
    expected: Option<Box<RootMetadata>>,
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

struct Inspected {
    shares: BTreeMap<usize, Vec<Found>>,
    missing: usize,
}

enum Job {
    Read(Vec<u8>, Directory),
    /// Inspect the share of the names that starts there.
    Inspect(Arc<Open>, usize),
}

/// What a job came to.
enum Done {
    /// The contents of the directory at a place, and those to read next.
    Contents(Vec<u8>, Contents, Vec<(Vec<u8>, Directory)>),
    /// Names for several threads to inspect.
    Open(Arc<Open>),
    /// Some of a directory's names, while others are being inspected.
    Share,
}

struct State {
    /// Directories found and not yet read, by their place in the walk.
    wanted: BTreeMap<Vec<u8>, Directory>,
    /// Shares of directories already opened, by their first name.
    shares: VecDeque<(Arc<Open>, usize)>,
    /// Directories the walk has not taken, `None` while they are read.
    read: HashMap<Vec<u8>, Option<Contents>>,
    /// Entries in `read`, and how many directories there are still being read.
    held: usize,
    underway: usize,
    /// The usual number of entries in a directory, going by the last ones.
    usual: usize,
    threads: usize,
    idle: usize,
    /// The directory the walk waits for while a thread reads it.
    awaited: Option<Vec<u8>>,
    closed: bool,
}

struct Ahead<'a> {
    reading: Reading<'a>,
    state: Mutex<State>,
    /// There is a job, or room for what it reads, or the walk has ended.
    work: Condvar,
    /// The walk can go on, or inspect names.
    arrived: Condvar,
    most_threads: usize,
    /// Names of one directory that one thread inspects at a time, so that a
    /// part gives every thread some.
    share: usize,
}

/// The walk's side of the read-ahead.
pub(crate) struct Reader<'scope, 'env, 'a> {
    ahead: &'env Ahead<'a>,
    scope: &'scope Scope<'scope, 'env>,
    /// What is left of `PATIENCE`.
    patience: Duration,
}

/// Run `walk` with a reader of the directories `reading` describes. Threads
/// it started have ended when this returns.
pub(crate) fn with_reader<R>(
    reading: Reading<'_>,
    walk: impl FnOnce(&mut Reader<'_, '_, '_>) -> R,
) -> R {
    // Threads that open directories need more descriptors than this leaves.
    let few = crate::fsops::nofile_limits().is_ok_and(|limits| limits.rlim_cur < 256);
    let threads = match reading.root.on_network_file_system() {
        _ if few => 0,
        true => NETWORK_THREADS,
        false => LOCAL_THREADS,
    };
    with_threads(reading, threads, PATIENCE, walk)
}

fn with_threads<R>(
    reading: Reading<'_>,
    most_threads: usize,
    patience: Duration,
    walk: impl FnOnce(&mut Reader<'_, '_, '_>) -> R,
) -> R {
    let ahead = Ahead {
        reading,
        state: Mutex::new(State {
            wanted: BTreeMap::new(),
            shares: VecDeque::new(),
            read: HashMap::new(),
            held: 0,
            underway: 0,
            // Read few directories at a time until their size is known.
            usual: HELD / 8,
            threads: 0,
            idle: 0,
            awaited: None,
            closed: false,
        }),
        work: Condvar::new(),
        arrived: Condvar::new(),
        most_threads,
        share: PART / most_threads.max(LOCAL_THREADS),
    };
    std::thread::scope(|scope| {
        let _closed = Closed(&ahead);
        walk(&mut Reader {
            ahead: &ahead,
            scope,
            patience,
        })
    })
}

struct Closed<'env, 'a>(&'env Ahead<'a>);

impl Drop for Closed<'_, '_> {
    fn drop(&mut self) {
        // A thread that panicked with the state locked is reported by the
        // scope. The others must still end.
        let mut state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        state.closed = true;
        drop(state);
        self.0.work.notify_all();
    }
}

impl<'scope, 'env> Reader<'scope, 'env, '_> {
    /// The contents of the directory at `path`, which is on level `level`.
    /// `expected` is its metadata as the walk saw it. The walk takes each
    /// directory once, in the order of their places.
    pub fn take(&mut self, path: &[u8], expected: Option<&RootMetadata>, level: u32) -> Contents {
        let place = (self.ahead.reading.place)(path);
        let directory = Directory {
            path: path.to_vec(),
            expected: expected.copied().map(Box::new),
            level,
        };
        let mut contents = self.wait_for(&place, Some(directory));
        if let Contents::Wide(wide) = &mut contents {
            if let Some(listing) = wide.listing.take() {
                let root = self.ahead.reading.root;
                match root.finish_listing(&wide.file, listing) {
                    Ok(names) => wide.names = sorted_directory_entries(names).into_iter(),
                    Err(error) => return Contents::Failed(error),
                }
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
        let place = (self.ahead.reading.place)(&wide.directory.path);
        self.ahead.state.lock().unwrap().begin(place.clone());
        let done = self.ahead.share_out(
            place.clone(),
            wide.directory.clone(),
            wide.file.clone(),
            part,
        );
        self.ahead.settle(done, self.helpers(), |_| None);
        Some(self.wait_for(&place, None))
    }

    /// Where to start threads, once the walk has read long enough.
    fn helpers(&self) -> Option<&'scope Scope<'scope, 'env>> {
        self.patience.is_zero().then_some(self.scope)
    }

    /// Take the contents of the directory at `place` once they are there. The
    /// walk reads `directory` itself if no thread has started on it.
    fn wait_for(&mut self, place: &[u8], mut directory: Option<Directory>) -> Contents {
        let ahead = self.ahead;
        let mut state = ahead.state.lock().unwrap();
        loop {
            let job = match state.read.get_mut(place) {
                Some(read) => {
                    if let Some(contents) = read.take() {
                        state.read.remove(place);
                        let before = state.expected();
                        state.held -= contents.held();
                        // Threads that found no room go on once half of it
                        // is free.
                        let half = before >= HELD / 2 && state.expected() < HELD / 2;
                        let wake = if half {
                            state.room().min(state.idle)
                        } else {
                            0
                        };
                        drop(state);
                        for _ in 0..wake {
                            ahead.work.notify_one();
                        }
                        return contents;
                    }
                    // Help with names, which are mostly those of a directory
                    // near the walk. Reading another directory would only
                    // keep the walk from this one.
                    state.take_share()
                }
                None => {
                    let wanted = state.wanted.remove(place);
                    let directory = directory.take().or(wanted).expect("read only once");
                    Some(state.start(place.to_vec(), directory))
                }
            };
            let Some(job) = job else {
                state.awaited = Some(place.to_vec());
                state = ahead.arrived.wait(state).unwrap();
                state.awaited = None;
                continue;
            };
            drop(state);
            let started = Instant::now();
            let done = ahead.run(job);
            self.patience = self.patience.saturating_sub(started.elapsed());
            ahead.settle(done, self.helpers(), |_| None);
            state = ahead.state.lock().unwrap();
        }
    }
}

impl State {
    fn take_share(&mut self) -> Option<Job> {
        let (open, first) = self.shares.pop_front()?;
        Some(Job::Inspect(open, first))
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
        let entries = contents.held();
        self.held += entries;
        self.underway -= 1;
        self.usual = (self.usual + entries).div_ceil(2);
        self.read.insert(place, Some(contents));
    }

    /// Entries in `read` once every directory there has been read.
    fn expected(&self) -> usize {
        self.held + self.underway * self.usual
    }

    /// How many directories threads may start to read.
    fn room(&self) -> usize {
        let room = HELD.saturating_sub(self.expected());
        room.div_ceil(self.usual).min(self.wanted.len())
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
}

impl Contents {
    /// What this counts for in `State::held`.
    fn held(&self) -> usize {
        match self {
            Self::Listed { entries, .. } => entries.iter().map(Vec::len).sum::<usize>() + 1,
            Self::Wide(wide) => wide.listing.as_ref().map_or(1, Listing::count),
            Self::Failed(_) => 1,
        }
    }
}

impl<'env> Ahead<'_> {
    /// Read ahead until the walk ends.
    fn help<'scope>(&'env self, scope: &'scope Scope<'scope, 'env>) {
        let mut job = self.wait_for_job();
        while let Some(next) = job {
            job = self
                .settle(self.run(next), Some(scope), State::next)
                .or_else(|| self.wait_for_job());
        }
    }

    fn wait_for_job(&self) -> Option<Job> {
        let mut state = self.state.lock().unwrap();
        loop {
            let job = state.next();
            if job.is_some() || state.closed {
                return job;
            }
            state.idle += 1;
            state = self.work.wait(state).unwrap();
            state.idle -= 1;
        }
    }

    /// Keep what a job came to, and take a `next` one. This wakes the walk if
    /// it waited for that, and threads for the jobs there are. With `helpers`,
    /// it starts threads that are missing.
    fn settle<'scope>(
        &'env self,
        done: Done,
        helpers: Option<&'scope Scope<'scope, 'env>>,
        next: impl FnOnce(&mut State) -> Option<Job>,
    ) -> Option<Job> {
        let mut state = self.state.lock().unwrap();
        let arrived = match done {
            Done::Contents(place, contents, found) => {
                let arrived = state.awaited.as_ref() == Some(&place);
                state.keep(place, contents);
                state.wanted.extend(found);
                arrived
            }
            Done::Open(open) => {
                let shares = (0..open.names.len()).step_by(self.share);
                state
                    .shares
                    .extend(shares.map(|first| (open.clone(), first)));
                state.awaited.is_some()
            }
            Done::Share => false,
        };
        let job = next(&mut state);
        let jobs = state.shares.len() + state.room();
        let wake = jobs.min(state.idle);
        let missing = match helpers {
            Some(_) => self.most_threads - state.threads,
            None => 0,
        };
        let start = jobs.saturating_sub(state.idle).min(missing);
        state.threads += start;
        drop(state);
        if arrived {
            self.arrived.notify_one();
        }
        for _ in 0..wake {
            self.work.notify_one();
        }
        for _ in 0..start {
            let scope = helpers.expect("threads start only with helpers");
            let started = std::thread::Builder::new()
                .name("syq-read-ahead".into())
                .spawn_scoped(scope, move || self.help(scope));
            if started.is_err() {
                // The walk and the threads there are read everything.
                self.state.lock().unwrap().threads -= 1;
            }
        }
        job
    }

    fn run(&self, job: Job) -> Done {
        let place = match &job {
            Job::Read(place, _) => place.clone(),
            Job::Inspect(open, _) => open.place.clone(),
        };
        // The walk waits for the directory, so it must get an answer.
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match job {
            Job::Read(place, directory) => self.read(place, directory),
            Job::Inspect(open, first) => Ok(self.inspect_share(&open, first)),
        }))
        .unwrap_or_else(|_| Err(anyhow::anyhow!("reading the directory panicked")))
        .unwrap_or_else(|error| Done::Contents(place, Contents::Failed(error), Vec::new()))
    }

    fn read(&self, place: Vec<u8>, directory: Directory) -> Result<Done> {
        let Reading { root, .. } = self.reading;
        let expected = directory.expected.as_deref();
        let file = Arc::new(self.reading.open(&directory.path, expected)?);
        let listing = root.start_listing(&file, WIDE)?;
        if listing.is_finished() {
            let names = sorted_directory_entries(root.finish_listing(&file, listing)?);
            return Ok(self.share_out(place, directory, file, names));
        }
        let wide = Wide {
            directory,
            file,
            listing: Some(listing),
            names: Vec::new().into_iter(),
        };
        Ok(Done::Contents(place, Contents::Wide(wide), Vec::new()))
    }

    /// Let threads inspect `names` in `directory`, or do so here when that
    /// takes less time.
    fn share_out(
        &self,
        place: Vec<u8>,
        directory: Directory,
        file: Arc<File>,
        mut names: Vec<RootDirectoryEntry>,
    ) -> Done {
        let listed = names.len();
        self.reading.drop_ignored(&directory.path, &mut names);
        let looked_up = |name: &RootDirectoryEntry| {
            name.metadata().is_none() && (self.reading.metadata || name.file_type.is_none())
        };
        let shares = names.len().div_ceil(self.share);
        let alone = shares <= 1 || !names.iter().any(looked_up);
        let open = Open {
            place,
            directory,
            file,
            ignored: (listed - names.len()) as u64,
            names,
            inspected: Mutex::new(Inspected {
                shares: BTreeMap::new(),
                missing: shares,
            }),
        };
        if alone {
            let shares = (0..open.names.len()).step_by(self.share);
            let entries = shares.map(|first| self.inspect(&open, first)).collect();
            return self.finish(&open, entries);
        }
        Done::Open(Arc::new(open))
    }

    fn inspect_share(&self, open: &Open, first: usize) -> Done {
        let share = self.inspect(open, first);
        let mut inspected = open.inspected.lock().unwrap();
        inspected.shares.insert(first, share);
        inspected.missing -= 1;
        if inspected.missing > 0 {
            return Done::Share;
        }
        let shares = std::mem::take(&mut inspected.shares);
        drop(inspected);
        self.finish(open, shares.into_values().collect())
    }

    /// Inspect the share of the names that starts at `first`.
    fn inspect(&self, open: &Open, first: usize) -> Vec<Found> {
        let last = (first + self.share).min(open.names.len());
        let names = &open.names[first..last];
        // Without threads of its own, the walk still has the stat pool, whose
        // threads open nothing.
        let parallel = self.most_threads == 0;
        self.reading
            .entries(&open.file, &open.directory.path, names, parallel)
    }

    /// Drop what turned out to be ignored among the `entries` of a directory,
    /// and want the directories.
    fn finish(&self, open: &Open, mut entries: Vec<Vec<Found>>) -> Done {
        let level = open.directory.level + 1;
        let enters = self.reading.depth.is_none_or(|most| level < most);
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
                if entry.kind == Kind::Dir && enters {
                    let directory = Directory {
                        path: entry.path.clone(),
                        expected: seen.clone(),
                        level,
                    };
                    directories.push(((self.reading.place)(&entry.path), directory));
                }
                true
            });
        }
        let contents = Contents::Listed { entries, ignored };
        Done::Contents(open.place.clone(), contents, directories)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::Path;

    /// The order of `find`: a directory's contents follow it.
    fn nested(path: &[u8]) -> Vec<u8> {
        let separated = |byte: &u8| if *byte == b'/' { 0 } else { *byte };
        path.iter().map(separated).collect()
    }

    /// The order of `diff`: by the bytes of whole paths.
    fn by_path(path: &[u8]) -> Vec<u8> {
        [path, b"/"].concat()
    }

    fn reading<'a>(root: &'a Root, ignore: Option<&'a Gitignore>) -> Reading<'a> {
        Reading {
            root,
            base: b"",
            ignore,
            metadata: true,
            link_targets: true,
            depth: None,
            place: nested,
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
        for file in 0..WIDE {
            let path = root.join(format!("wide/{file}"));
            if file % 100 == 7 {
                fs::create_dir_all(path.join("below")).unwrap();
            } else {
                fs::write(path, b"").unwrap();
            }
        }
        fs::write(root.join("wide/last"), b"").unwrap();
    }

    fn all(entries: Vec<Vec<Found>>) -> Vec<Found> {
        entries.into_iter().flatten().collect()
    }

    /// What the threads have read when all of them have found no more to do.
    fn once_idle<'env>(
        reader: &Reader<'_, 'env, '_>,
        threads: usize,
    ) -> std::sync::MutexGuard<'env, State> {
        let started = Instant::now();
        loop {
            let state = reader.ahead.state.lock().unwrap();
            // A thread that has been woken counts as idle until it runs.
            let jobs = state.shares.len() + state.room();
            if state.idle == threads && jobs == 0 {
                return state;
            }
            drop(state);
            assert!(started.elapsed() < Duration::from_secs(60));
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Everything a walk in the reader's order takes, one line for each.
    fn walked(reading: Reading<'_>, threads: usize, patience: Duration) -> Vec<String> {
        let place = reading.place;
        with_threads(reading, threads, patience, |reader| {
            let mut lines = Vec::new();
            let mut next = BTreeMap::from([(place(b""), (Vec::new(), None))]);
            while let Some((_, (path, expected))) = next.pop_first() {
                let shown = String::from_utf8_lossy(&path).into_owned();
                let mut taken = Some(reader.take(&path, expected.as_deref(), 0));
                let mut wide = None;
                while let Some(contents) = taken {
                    match contents {
                        Contents::Listed { entries, ignored } => {
                            let entries = all(entries);
                            lines.push(format!("{shown}: {} and {ignored}", entries.len()));
                            for found in entries {
                                let (entry, metadata) = found.unwrap();
                                assert_eq!(metadata.is_some(), entry.kind == Kind::Dir);
                                let shown = String::from_utf8_lossy(&entry.path);
                                lines.push(format!("{shown} {:?} {}", entry.kind, entry.size));
                                if entry.kind == Kind::Dir {
                                    next.insert(place(&entry.path), (entry.path, metadata));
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
        })
    }

    #[test]
    fn threads_change_nothing_in_what_a_walk_takes() {
        let directory = crate::test_support::tempdir().unwrap();
        tree(directory.path());
        let root = Root::open(directory.path()).unwrap();
        let ignore = super::super::build_ignore(&["e3".into(), "*/f1*".into()]).unwrap();
        for place in [nested, by_path as fn(&[u8]) -> Vec<u8>] {
            for ignore in [None, ignore.as_ref()] {
                let reading = Reading {
                    place,
                    ..reading(&root, ignore)
                };
                let alone = walked(reading.clone(), 0, Duration::MAX);
                for line in ["wide: wide", "wide/2007/below: 0 and 0"] {
                    assert!(alone.iter().any(|found| found == line), "{line}");
                }
                assert_eq!(
                    alone.iter().any(|line| line.contains("/e3/")),
                    ignore.is_none()
                );
                for threads in [1, 3, 16] {
                    let shared = walked(reading.clone(), threads, Duration::ZERO);
                    assert_eq!(shared, alone, "{threads} threads");
                }
            }
        }
    }

    #[test]
    fn a_wide_directory_is_taken_in_parts() {
        let directory = crate::test_support::tempdir().unwrap();
        tree(directory.path());
        let root = Root::open(directory.path()).unwrap();
        for threads in [0, 5] {
            with_threads(reading(&root, None), threads, Duration::ZERO, |reader| {
                let Contents::Wide(mut wide) = reader.take(b"wide", None, 1) else {
                    panic!("the directory is not wide");
                };
                let mut names = wide.names.as_slice().to_vec();
                assert_eq!(names.len(), WIDE + 1);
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
                        let state = once_idle(reader, threads);
                        assert_eq!(state.read.len(), 2 * directories.len());
                    }
                    for path in directories {
                        for (path, held) in [(join(&path, b""), 1), (join(&path, b"below"), 0)] {
                            let Contents::Listed { entries, .. } = reader.take(&path, None, 2)
                            else {
                                panic!("the directory was not read");
                            };
                            assert_eq!(all(entries).len(), held);
                        }
                    }
                }
                assert_eq!(found_below, WIDE.div_ceil(100));
                assert!(reader.take_part(&mut wide).is_none());
            });
        }
    }

    /// Threads stop reading ahead of a walk that does not go on.
    #[test]
    fn what_is_read_ahead_is_bounded() {
        let directory = crate::test_support::tempdir().unwrap();
        for index in 0..HELD / 8 {
            let below = directory.path().join(format!("d{index}"));
            fs::create_dir(&below).unwrap();
            for file in 0..15 {
                fs::write(below.join(format!("f{file}")), b"").unwrap();
            }
        }
        let root = Root::open(directory.path()).unwrap();
        let threads = 4;
        with_threads(reading(&root, None), threads, Duration::ZERO, |reader| {
            assert!(matches!(reader.take(b"", None, 0), Contents::Listed { .. }));
            let state = once_idle(reader, threads);
            assert!((HELD..HELD + 16 * threads).contains(&state.held));
            assert!(!state.wanted.is_empty());
            drop(state);
            // They go on once the walk does.
            for index in 0..HELD / 8 {
                let taken = reader.take(format!("d{index}").as_bytes(), None, 1);
                assert_eq!(taken.held(), 16);
            }
            assert_eq!(reader.ahead.state.lock().unwrap().held, 0);
        });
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
        let root = Root::open(directory.path()).unwrap();
        for threads in [0, 2] {
            let reading = Reading {
                place,
                ..reading(&root, None)
            };
            with_threads(reading, threads, Duration::ZERO, |reader| {
                let mut taken = |path: &[u8]| match reader.take(path, None, 0) {
                    Contents::Listed { entries, .. } => all(entries).len().to_string(),
                    Contents::Wide(_) => "wide".into(),
                    Contents::Failed(error) => format!("{error:#}"),
                };
                assert_eq!(taken(b""), "3");
                assert_eq!(taken(b"a"), "0");
                assert_eq!(taken(b"b"), "reading the directory panicked");
                assert!(taken(b"beyond").contains("No such file"));
                assert_eq!(taken(b"c"), "0");
            });
        }
    }

    #[test]
    fn names_alone_are_listed_without_metadata() {
        let directory = crate::test_support::tempdir().unwrap();
        tree(directory.path());
        let root = Root::open(directory.path()).unwrap();
        let names = Reading {
            metadata: false,
            link_targets: false,
            ..reading(&root, None)
        };
        with_threads(names, 0, Duration::MAX, |reader| {
            let Contents::Listed { entries, .. } = reader.take(b"d1", None, 1) else {
                panic!("the directory was not listed");
            };
            let entries = all(entries);
            assert_eq!(entries.len(), 11);
            for found in entries {
                let (entry, metadata) = found.unwrap();
                assert!(metadata.is_none() && entry.ino == 0 && entry.link.is_none());
                assert!(matches!(entry.kind, Kind::Dir | Kind::File | Kind::Symlink));
            }
        });
    }
}
