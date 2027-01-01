//! What a filesystem endpoint does for a comparison: walk its tree in path
//! order, apply the selection and hash the files it selects, or those of them
//! that the reader needs. The helper on an SSH endpoint runs this itself. It
//! hashes files unasked for as long as their digests are of use, and a reader
//! asks for others while more entries come. So comparing contents waits for no
//! round trip per file or batch, nor for one before the first file.

use crate::fsops::FsOps;
use crate::hashing::HashAlgorithm;
use crate::proto::{ContentDigest, Entry, Kind, PathBytes, RegisteredPath};
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::{
    mpsc::{channel, sync_channel, Sender},
    Arc, Condvar, Mutex,
};
use std::time::Duration;

/// A registered tree to read, and what to read of it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Tree {
    pub source: RegisteredPath,
    /// With a mapping, inspect just these entries beneath the registered
    /// directory. A listed directory never implies its children.
    pub mapped: Option<Paths>,
    /// The path as given: the selection matches a named file by its name.
    pub path: PathBytes,
    /// The path must name a directory.
    pub directory: bool,
    pub ignore: Vec<String>,
    pub where_expression: Option<String>,
    pub expression_now: i128,
    /// Hash the selected regular files with this algorithm.
    pub digest: Option<HashAlgorithm>,
    /// Not all of them, but only those that the reader needs (`Wanted`).
    pub on_request: Option<OnRequest>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Paths(#[serde(with = "crate::wire_budget::budgeted_vec_bytes")] pub Vec<PathBytes>);

/// How far a tree goes ahead of what its reader says.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnRequest {
    /// What the rows may take (`room`) that the reader has yet to decide about or
    /// waits for digests of. It is sent no more until there are fewer, which
    /// bounds the memory on both sides.
    pub window: usize,
    /// The contents that may be hashed before the reader has said whether it
    /// needs them. What it does need does not count, so this is the most that is
    /// read in vain.
    pub unasked: u64,
}

/// An entry, and its digest when the tree asks for one.
pub type Row = (Entry, Option<ContentDigest>);

/// What a read passes on.
pub(crate) enum Reply {
    /// In path order. Without a digest where the reader has to ask for it, and
    /// an empty batch then says that these were all.
    Rows(Vec<Row>),
    /// Of the files that the reader has asked for, in the same order.
    Digests(Vec<ContentDigest>),
    /// The reader has been sent all that it needs.
    End,
}

/// What the reader has to say about the rows it was sent.
pub(crate) enum Wanted {
    /// For each of the next rows, whether the digest of its file is needed. A row
    /// that came without one asks for it by that.
    Rows(Vec<bool>),
    /// Nothing for now.
    Nothing,
    /// It has decided about all rows.
    End,
}

/// Waits for the reader up to the given time.
pub(crate) type Wants<'a> = dyn FnMut(Duration) -> Result<Wanted> + Send + 'a;

/// The window of a helper, about 140,000 rows with usual paths. No more files than
/// that are compared per round trip. With half of it, a million files took a third
/// longer at 200 ms per round trip. A larger one would take more memory.
pub(crate) const REMOTE_WINDOW: usize = 32 << 20;
/// That of a tree in this process, where there is no round trip to make up for,
/// but maybe another tree that is still connecting.
pub(crate) const LOCAL_WINDOW: usize = 3 << 20;

/// What may be hashed unasked if either tree is not in this process. An equal tree
/// with more contents than this can take longer than it would without a limit, as it
/// has to be asked for the rest. One that has nothing in common reads up to this
/// much in vain. Each file that grows while it is hashed can add up to one MiB.
pub(crate) const UNASKED: u64 = 256 << 20;
/// What a file takes of that at least, since to open it takes time as well.
const UNASKED_FILE: u64 = 1 << 10;

/// The most rows that fit in a window.
pub(crate) fn window_rows(window: usize) -> usize {
    window / Entry::FIXED_SIZE
}

/// What a row takes of a window, whether or not its digest came along.
pub(super) fn room(entry: &Entry) -> usize {
    entry.size_hint() + size_of::<ContentDigest>()
}

/// About what a row takes in a reply.
pub(crate) fn row_size((entry, digest): &Row) -> usize {
    entry.size_hint() + digest.map_or(1, |digest| digest.len() + 1)
}

/// Batches the walk may be ahead of the one whose digests are due, so that a
/// long file does not keep the files after it waiting.
const AHEAD: usize = 8;
/// The most hashing threads, on a machine with as many processors.
const THREADS: usize = 16;
/// Files below this size share a job, up to this many.
const SMALL: u64 = 64 << 10;
pub(super) const SMALL_FILES: usize = 32;

/// How often a wait for digests looks whether they are still wanted.
pub(super) const ATTENTION: Duration = Duration::from_millis(100);

/// Pass the selected entries of `tree` to `sink` in path order. This ends
/// early, with an error, once `abandoned` says that nobody waits for them.
pub(crate) fn read(
    ops: &FsOps,
    tree: &Tree,
    abandoned: &(dyn Fn() -> bool + Sync),
    wants: &mut Wants,
    sink: &mut dyn FnMut(Reply) -> Result<()>,
) -> Result<()> {
    let source = ops
        .source_scan_root(Some(&tree.source))?
        .context("the comparison names no registered source")?;
    let mut policy = crate::expression::Policy::compile(tree.where_expression.as_deref(), None)?;
    policy.now = tree.expression_now;
    let ignore = crate::scan::build_ignore(&tree.ignore)?;
    let selects = |entry: &Entry| -> Result<bool> {
        let mut name = entry.path.as_slice();
        if name.is_empty() && entry.kind != Kind::Dir {
            // Before the selection, which could leave it out.
            if tree.directory {
                let path = super::display(&tree.path);
                ensure!(
                    entry.kind != Kind::Symlink,
                    "{path} is a symlink; pass --follow to compare its directory"
                );
                bail!("expected a directory at {path}");
            }
            if crate::scan::selected_file_is_ignored(ignore.as_ref(), &tree.path) {
                return Ok(false);
            }
            name = crate::cli::native_basename(&tree.path).unwrap_or(name);
        }
        if !policy.selects(&crate::expression::file_from_entry(entry), name)? {
            return Ok(false);
        }
        // For a mapping the caller applies --where to each source before
        // conversion, so it can exclude a special file just as a walk can.
        ensure!(
            tree.mapped.is_some() || matches!(entry.kind, Kind::File | Kind::Dir | Kind::Symlink),
            "unsupported entry kind {:?} at {}",
            entry.kind,
            super::display(&entry.path)
        );
        Ok(true)
    };
    let select = |mut entries: Vec<Entry>| -> Result<Vec<Entry>> {
        // Nothing else would notice while the selection leaves out all.
        ensure!(!abandoned(), "comparison ended");
        // Often every entry passes. Keep them in place then.
        let mut failure = None;
        entries.retain(|entry| {
            if failure.is_some() {
                return false;
            }
            selects(entry).unwrap_or_else(|error| {
                failure = Some(error);
                false
            })
        });
        if let Some(error) = failure {
            return Err(error);
        }
        Ok(entries)
    };
    let visit = |sink: &mut dyn FnMut(Vec<Entry>) -> Result<()>| {
        if let Some(paths) = &tree.mapped {
            let (_, root) = crate::scan::read_selected_root(
                &source.root,
                &source.relative,
                source.expected_leaf.as_ref(),
            )?;
            ensure!(
                root.kind == Kind::Dir,
                "expected a directory at {}",
                super::display(&tree.path)
            );
            sink(vec![root])?;
            for batch in paths.0.chunks(crate::scan::BATCH) {
                ensure!(!abandoned(), "comparison ended");
                let entries = source.mapped_entries(batch)?;
                if !entries.is_empty() {
                    sink(entries)?;
                }
            }
            Ok(())
        } else {
            crate::scan::ordered::walk(source, &tree.ignore, sink).map(drop)
        }
    };
    let Some(algorithm) = tree.digest else {
        visit(&mut |entries| {
            let rows: Vec<_> = select(entries)?.into_iter().map(|e| (e, None)).collect();
            if rows.is_empty() {
                return Ok(());
            }
            sink(Reply::Rows(rows))
        })?;
        return sink(Reply::End);
    };

    let threads = std::thread::available_parallelism().map_or(1, |n| n.get().min(THREADS));
    let queue = Queue::default();
    let hash = || {
        // Keep at most one MiB per hashing thread, across batches on this walk.
        let mut scratch = None;
        while let Some((batch, files)) = queue.next() {
            let unwanted = || queue.closed.load(Relaxed) || abandoned();
            batch.record(files, unwanted, |path, size, check| {
                ops.scanned_file_hash(&tree.source, path, size, algorithm, &mut scratch, check)
            });
        }
    };
    let walk = |sink: &mut dyn FnMut(Vec<Entry>) -> Result<()>| {
        visit(&mut |entries| {
            ensure!(!queue.closed.load(Relaxed), "comparison ended");
            let entries = select(entries)?;
            if entries.is_empty() {
                return Ok(());
            }
            sink(entries)
        })
    };
    if let Some(on_request) = tree.on_request {
        let undecided = Undecided::new(on_request);
        return hash_on_request(
            &queue, threads, &hash, walk, &undecided, abandoned, wants, sink,
        );
    }
    std::thread::scope(|scope| {
        // Whichever way this returns, the hashing threads then stop at the
        // next part of a file, and the walk when it next sends a batch.
        let _closed = Closed(&queue);
        let (send, batches) = sync_channel(AHEAD);
        let (queue, hash) = (&queue, &hash);
        let walk = std::thread::Builder::new()
            .name("syq-compare-walk".into())
            .spawn_scoped(scope, move || {
                walk(&mut |entries| {
                    let batch = Arc::new(Batch::new(entries));
                    submit(scope, queue, &batch, threads, hash)?;
                    send.send(batch).map_err(|_| anyhow!("comparison ended"))
                })
            })
            .context("start comparison walk")?;
        for batch in batches {
            sink(Reply::Rows(batch.rows(abandoned)?))?;
        }
        walk.join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))?;
        sink(Reply::End)
    })
}

/// Have the files of `batch` hashed, on up to `threads` threads.
fn submit<'scope>(
    scope: &'scope std::thread::Scope<'scope, '_>,
    queue: &'scope Queue,
    batch: &Arc<Batch>,
    threads: usize,
    hash: &'scope (impl Fn() + Sync),
) -> Result<()> {
    for job in batch.jobs(threads) {
        if queue.submit(batch, job, threads) {
            let started = std::thread::Builder::new()
                .name("syq-compare-hash".into())
                .spawn_scoped(scope, hash);
            // Fewer threads still hash everything.
            if let Err(error) = started {
                if queue.lost_thread() == 0 {
                    return Err(error).context("start hashing thread");
                }
            }
        }
    }
    Ok(())
}

/// What the threads of `hash_on_request` tell the one that replies.
enum Event {
    /// What to pass on, and how much room for more that makes.
    Reply(Reply, usize),
    /// The reader has decided about rows.
    Decided,
    /// The reader has all that it asked for, and asks for no more.
    End,
    Failed(anyhow::Error),
}

/// Divide `entries` so that no piece takes more than `size` as rows, unless it is
/// just one.
fn pieces(entries: Vec<Entry>, size: usize) -> Vec<Vec<Entry>> {
    if entries.iter().map(room).sum::<usize>() <= size {
        return vec![entries];
    }
    let mut pieces: Vec<Vec<Entry>> = Vec::new();
    let mut left = 0;
    for entry in entries {
        let takes = room(&entry);
        match pieces.last_mut() {
            Some(piece) if takes <= left => piece.push(entry),
            _ => {
                pieces.push(vec![entry]);
                left = size;
            }
        }
        left = left.saturating_sub(takes);
    }
    pieces
}

/// Once a row has been sent, only this much is needed to hash it.
#[derive(Clone)]
struct FileToHash {
    path: Box<[u8]>,
    size: u64,
}

/// A row that the reader has yet to decide about.
enum Sent {
    /// Its digest came along, unasked, for contents of this size.
    Hashed(u64),
    // Keep the slots small for files sent with a digest and for non-files.
    File(Box<FileToHash>),
    Other,
}

/// The rows that the reader has yet to decide about, with their room, and what
/// those take that it has not received everything for.
struct Undecided {
    window: usize,
    rows: Mutex<VecDeque<(usize, Sent)>>,
    open: Mutex<usize>,
    fewer: Condvar,
    /// The contents that may still be hashed unasked.
    unasked: Mutex<u64>,
    /// The files that the reader was sent without a digest, and has neither
    /// decided against nor received it for.
    missing: AtomicUsize,
}

impl Undecided {
    fn new(OnRequest { window, unasked }: OnRequest) -> Self {
        Self {
            window: window.min(REMOTE_WINDOW),
            rows: Mutex::default(),
            open: Mutex::default(),
            fewer: Condvar::new(),
            unasked: Mutex::new(unasked),
            missing: AtomicUsize::new(0),
        }
    }
    /// Wait for room for rows of `entries`.
    fn reserve(&self, entries: &[Entry], ended: impl Fn() -> bool) -> Result<()> {
        let size = entries.iter().map(room).sum::<usize>();
        let mut open = self.open.lock().unwrap();
        while *open > 0 && *open + size > self.window {
            ensure!(!ended(), "comparison ended");
            open = self.fewer.wait_timeout(open, ATTENTION).unwrap().0;
        }
        *open += size;
        Ok(())
    }
    fn settle(&self, size: usize) {
        *self.open.lock().unwrap() -= size;
        self.fewer.notify_all();
    }
    /// The files among `entries`, by index, that may be hashed unasked.
    fn unasked(&self, entries: &[Entry]) -> Vec<usize> {
        let mut unasked = self.unasked.lock().unwrap();
        let mut takes = |(index, entry): (usize, &Entry)| {
            let left = unasked.checked_sub(entry.size.max(UNASKED_FILE));
            let left = left.filter(|_| entry.kind == Kind::File)?;
            *unasked = left;
            Some(index)
        };
        entries.iter().enumerate().filter_map(&mut takes).collect()
    }
    /// The reader is about to have `rows`.
    fn sent(&self, rows: &[Row]) {
        let mut missing = 0;
        let sent = |(entry, digest): &Row| {
            let sent = match (entry.kind, digest) {
                (Kind::File, Some(_)) => Sent::Hashed(entry.size),
                (Kind::File, None) => {
                    missing += 1;
                    Sent::File(Box::new(FileToHash {
                        path: entry.path.as_slice().into(),
                        size: entry.size,
                    }))
                }
                _ => Sent::Other,
            };
            (room(entry), sent)
        };
        let mut pending = self.rows.lock().unwrap();
        pending.extend(rows.iter().map(sent));
        self.missing.fetch_add(missing, Relaxed);
    }
    /// Take the next rows, and return the files among them that are still to be
    /// hashed. What was hashed already and is `wanted` was not in vain.
    fn decide(&self, wanted: Vec<bool>) -> Result<(Vec<FileToHash>, usize)> {
        let mut rows = self.rows.lock().unwrap();
        ensure!(wanted.len() <= rows.len(), "a row was asked for too early");
        let (mut files, mut size, mut skipped) = (Vec::new(), 0, 0);
        let (mut settled, mut used) = (0, 0);
        for ((room, sent), wanted) in rows.drain(..wanted.len()).zip(wanted) {
            match sent {
                Sent::File(entry) if wanted => {
                    size += room;
                    files.push(*entry);
                    continue;
                }
                Sent::File(_) => skipped += 1,
                Sent::Hashed(size) if wanted => used += size.max(UNASKED_FILE),
                Sent::Other if wanted => bail!("only files have digests"),
                _ => {}
            }
            settled += room;
        }
        drop(rows);
        self.missing.fetch_sub(skipped, Relaxed);
        *self.unasked.lock().unwrap() += used;
        self.settle(settled);
        Ok((files, size))
    }
}

/// Do a part of `hash_on_request` on its own thread, and pass its failure on.
fn part<'scope>(
    scope: &'scope std::thread::Scope<'scope, '_>,
    name: &str,
    queue: &'scope Queue,
    events: &Sender<Event>,
    work: impl FnOnce() -> Result<()> + Send + 'scope,
) -> Result<()> {
    let events = events.clone();
    std::thread::Builder::new()
        .name(name.into())
        .spawn_scoped(scope, move || {
            let done = catch_unwind(AssertUnwindSafe(work));
            let done = done.unwrap_or_else(|_| Err(anyhow!("comparison panicked")));
            if let Err(error) = done {
                let _ = events.send(Event::Failed(error));
                // Only then, so that this failure comes before those it causes.
                queue.closed.store(true, Relaxed);
            }
        })
        .context("start comparison thread")?;
    Ok(())
}

/// Pass on the rows of `walk`, with the digests of files that may be hashed
/// unasked, and then the digests of those that the reader asks for.
#[allow(clippy::too_many_arguments)]
fn hash_on_request(
    queue: &Queue,
    threads: usize,
    hash: &(impl Fn() + Sync),
    walk: impl FnOnce(&mut dyn FnMut(Vec<Entry>) -> Result<()>) -> Result<()> + Send,
    undecided: &Undecided,
    abandoned: &(dyn Fn() -> bool + Sync),
    wants: &mut Wants,
    sink: &mut dyn FnMut(Reply) -> Result<()>,
) -> Result<()> {
    let ended = move || queue.closed.load(Relaxed) || abandoned();
    std::thread::scope(|scope| {
        let _closed = Closed(queue);
        let (events, received) = channel();
        let reply = |events: &Sender<Event>, reply, settles| {
            let sent = events.send(Event::Reply(reply, settles));
            sent.map_err(|_| anyhow!("comparison ended"))
        };
        // In both channels, `None` says that there are no more. Without it, the
        // sending part has failed, and says so itself.
        let (list, listed) = channel::<Option<Arc<Batch>>>();
        part(scope, "syq-compare-walk", queue, &events, move || {
            walk(&mut |entries| {
                // Of entries with long paths, not even one batch may fit.
                for entries in pieces(entries, undecided.window / 4) {
                    undecided.reserve(&entries, ended)?;
                    let files = undecided.unasked(&entries);
                    let batch = Arc::new(Batch::unasked(entries, files));
                    submit(scope, queue, &batch, threads, hash)?;
                    let sent = list.send(Some(batch));
                    sent.map_err(|_| anyhow!("comparison ended"))?;
                }
                Ok(())
            })?;
            let _ = list.send(None);
            Ok(())
        })?;
        let rows = events.clone();
        part(scope, "syq-compare-rows", queue, &events, move || {
            while let Ok(batch) = listed.recv() {
                let batch = match batch {
                    Some(batch) => batch.rows(&ended)?,
                    None => Vec::new(),
                };
                undecided.sent(&batch);
                let last = batch.is_empty();
                reply(&rows, Reply::Rows(batch), 0)?;
                if last {
                    break;
                }
            }
            Ok(())
        })?;
        let (ask, asked) = channel();
        let decided = events.clone();
        part(scope, "syq-compare-asked", queue, &events, move || loop {
            // A reader that is gone is noticed when its last word is read.
            ensure!(!queue.closed.load(Relaxed), "comparison ended");
            match wants(ATTENTION)? {
                Wanted::Nothing => {}
                Wanted::Rows(wanted) => {
                    let (files, size) = undecided.decide(wanted)?;
                    let _ = decided.send(Event::Decided);
                    if files.is_empty() {
                        continue;
                    }
                    let batch = Arc::new(Batch::requested(files));
                    submit(scope, queue, &batch, threads, hash)?;
                    if ask.send(Some((batch, size))).is_err() {
                        // A file could not be hashed, which has been said.
                        return Ok(());
                    }
                }
                Wanted::End => {
                    let _ = ask.send(None);
                    return Ok(());
                }
            }
        })?;
        let digests = events.clone();
        part(scope, "syq-compare-digest", queue, &events, move || {
            while let Ok(batch) = asked.recv() {
                let Some((batch, size)) = batch else {
                    let _ = digests.send(Event::End);
                    break;
                };
                // Every requested file has a digest unless the batch failed.
                let hashed = batch
                    .digests(&ended)?
                    .into_iter()
                    .map(|digest| digest.expect("requested file was hashed"));
                reply(&digests, Reply::Digests(hashed.collect()), size)?;
            }
            Ok(())
        })?;
        // Once the reader has all rows and digests, it does not have to wait until
        // the last that it says about them is here. That is still read, though.
        let (mut listed, mut complete) = (false, false);
        loop {
            match received.recv_timeout(ATTENTION) {
                // A failure follows, and makes these useless.
                Ok(Event::Reply(..)) if queue.closed.load(Relaxed) => {}
                Ok(Event::Reply(reply, settles)) => {
                    let digests = match &reply {
                        Reply::Digests(digests) => digests.len(),
                        Reply::Rows(rows) => {
                            listed |= rows.is_empty();
                            0
                        }
                        Reply::End => 0,
                    };
                    sink(reply)?;
                    undecided.missing.fetch_sub(digests, Relaxed);
                    if settles > 0 {
                        undecided.settle(settles);
                    }
                }
                Ok(Event::Decided) => {}
                Ok(Event::End) if complete => return Ok(()),
                Ok(Event::End) => return sink(Reply::End),
                Ok(Event::Failed(error)) => return Err(error),
                Err(_) => ensure!(complete || !abandoned(), "comparison ended"),
            }
            if listed && !complete && undecided.missing.load(Relaxed) == 0 {
                sink(Reply::End)?;
                complete = true;
            }
        }
    })
}

#[derive(Clone)]
enum Inputs {
    Listed(Vec<Entry>),
    Requested(Vec<FileToHash>),
}

impl Inputs {
    fn file(&self, index: usize) -> (&[u8], u64) {
        match self {
            Self::Listed(entries) => (&entries[index].path, entries[index].size),
            Self::Requested(files) => (&files[index].path, files[index].size),
        }
    }
}

/// Entries of the walk, and the digests of their files so far.
struct Batch {
    inputs: Inputs,
    /// The entries to hash, by index.
    files: Vec<usize>,
    /// Nobody has asked for them, so one that cannot be hashed is no failure. It
    /// has no digest then, and fails if somebody does ask.
    unasked: bool,
    digests: Mutex<Digests>,
    recorded: Condvar,
    /// The earliest entry that failed. Nobody needs the digests after it.
    failed: AtomicUsize,
}

struct Digests {
    of: Vec<Option<ContentDigest>>,
    missing: usize,
    /// The failure of the earliest entry that has one.
    failed: Option<(usize, anyhow::Error)>,
}

impl Batch {
    /// A batch whose files are all to be hashed.
    fn new(entries: Vec<Entry>) -> Self {
        let files = entries.iter().enumerate();
        let files = files.filter(|(_, entry)| entry.kind == Kind::File);
        let files = files.map(|(index, _)| index).collect();
        Self::with(Inputs::Listed(entries), files, false)
    }

    /// One of which just these `files` are hashed, if they can be.
    fn unasked(entries: Vec<Entry>, files: Vec<usize>) -> Self {
        Self::with(Inputs::Listed(entries), files, true)
    }

    fn requested(files: Vec<FileToHash>) -> Self {
        let all = (0..files.len()).collect();
        Self::with(Inputs::Requested(files), all, false)
    }

    fn with(inputs: Inputs, files: Vec<usize>, unasked: bool) -> Self {
        let count = match &inputs {
            Inputs::Listed(entries) => entries.len(),
            Inputs::Requested(files) => files.len(),
        };
        Self {
            digests: Mutex::new(Digests {
                of: vec![None; count],
                missing: files.len(),
                failed: None,
            }),
            inputs,
            files,
            unasked,
            recorded: Condvar::new(),
            failed: AtomicUsize::new(usize::MAX),
        }
    }

    /// The batch's files, by index, in the groups that share a job. Large
    /// files come first, so that none is left to run alone at the end. A few
    /// small files still spread over all `threads`.
    fn jobs(&self, threads: usize) -> Vec<Vec<usize>> {
        let group = self.files.len().div_ceil(threads).clamp(1, SMALL_FILES);
        let mut jobs = Vec::new();
        let mut small = Vec::new();
        for &index in &self.files {
            if self.inputs.file(index).1 >= SMALL {
                jobs.push(vec![index]);
                continue;
            }
            small.push(index);
            if small.len() == group {
                jobs.push(std::mem::take(&mut small));
            }
        }
        if !small.is_empty() {
            jobs.push(small);
        }
        jobs.sort_by_key(|job| std::cmp::Reverse(self.inputs.file(job[0]).1));
        jobs
    }

    /// Hash the entries at `files` and keep their digests, unless they are
    /// `unwanted`. `hash` calls the check it is given between the parts of a
    /// file, and stops when that fails.
    fn record(
        &self,
        files: Vec<usize>,
        unwanted: impl Fn() -> bool,
        mut hash: impl FnMut(
            &[u8],
            u64,
            &mut dyn FnMut(&std::fs::File, u64) -> Result<()>,
        ) -> Result<ContentDigest>,
    ) {
        let digests: Vec<_> = files
            .into_iter()
            .map(|index| {
                let (path, size) = self.inputs.file(index);
                let wanted = || {
                    let wanted = index < self.failed.load(Relaxed) && !unwanted();
                    wanted.then_some(()).context("no longer wanted")
                };
                // The reader waits for every digest, so a panic is one too.
                let digest = catch_unwind(AssertUnwindSafe(|| {
                    wanted()?;
                    hash(path, size, &mut |_, read| {
                        // One that grows could go on for ever, and was not to be
                        // read any further than this.
                        ensure!(read <= size, "file changed while hashing");
                        wanted()
                    })
                }))
                .unwrap_or_else(|_| Err(anyhow!("hashing thread panicked")))
                .with_context(|| format!("hash {}", super::display(path)));
                let digest = match digest {
                    Ok(digest) => Ok(Some(digest)),
                    Err(_) if self.unasked => Ok(None),
                    Err(error) => {
                        self.failed.fetch_min(index, Relaxed);
                        Err(error)
                    }
                };
                (index, digest)
            })
            .collect();
        let mut held = self.digests.lock().unwrap();
        held.missing -= digests.len();
        for (index, digest) in digests {
            match digest {
                Ok(digest) => held.of[index] = digest,
                Err(error) => {
                    if held.failed.as_ref().is_none_or(|(first, _)| index < *first) {
                        held.failed = Some((index, error));
                    }
                }
            }
        }
        if held.missing == 0 {
            self.recorded.notify_all();
        }
    }

    /// Wait for the batch's digests.
    fn digests(&self, abandoned: &dyn Fn() -> bool) -> Result<Vec<Option<ContentDigest>>> {
        let mut held = self.digests.lock().unwrap();
        ensure!(!abandoned(), "comparison ended");
        while held.missing > 0 {
            ensure!(!abandoned(), "comparison ended");
            held = self.recorded.wait_timeout(held, ATTENTION).unwrap().0;
        }
        if let Some((_, error)) = held.failed.take() {
            return Err(error);
        }
        Ok(std::mem::take(&mut held.of))
    }

    fn rows(self: Arc<Self>, abandoned: &dyn Fn() -> bool) -> Result<Vec<Row>> {
        let digests = self.digests(abandoned)?;
        // A hashing thread can hold the batch for a moment after it records.
        let inputs =
            Arc::try_unwrap(self).map_or_else(|shared| shared.inputs.clone(), |batch| batch.inputs);
        let Inputs::Listed(entries) = inputs else {
            unreachable!("the reader already has the entries of a requested batch")
        };
        Ok(entries.into_iter().zip(digests).collect())
    }
}

type Job = (Arc<Batch>, Vec<usize>);

/// Jobs waiting for a hashing thread.
#[derive(Default)]
struct Queue {
    state: Mutex<QueueState>,
    ready: Condvar,
    closed: AtomicBool,
}

#[derive(Default)]
struct QueueState {
    jobs: VecDeque<Job>,
    threads: usize,
    idle: usize,
}

impl Queue {
    /// Queue a job. Returns whether the caller should start another thread:
    /// there may be up to `most`, and none is idle that has no job yet.
    fn submit(&self, batch: &Arc<Batch>, files: Vec<usize>, most: usize) -> bool {
        let mut state = self.state.lock().unwrap();
        state.jobs.push_back((batch.clone(), files));
        if state.threads < most && state.jobs.len() > state.idle {
            state.threads += 1;
            return true;
        }
        drop(state);
        self.ready.notify_one();
        false
    }

    /// Count out a thread that did not start. Returns how many are left.
    fn lost_thread(&self) -> usize {
        let mut state = self.state.lock().unwrap();
        state.threads -= 1;
        state.threads
    }

    /// The next job, or `None` once the queue is closed.
    fn next(&self) -> Option<Job> {
        let mut state = self.state.lock().unwrap();
        loop {
            if self.closed.load(Relaxed) {
                return None;
            }
            if let Some(job) = state.jobs.pop_front() {
                return Some(job);
            }
            state.idle += 1;
            state = self.ready.wait(state).unwrap();
            state.idle -= 1;
        }
    }
}

struct Closed<'a>(&'a Queue);

impl Drop for Closed<'_> {
    fn drop(&mut self) {
        // Under the lock, so that no thread misses it on its way to wait.
        let state = self.0.state.lock();
        self.0.closed.store(true, Relaxed);
        drop(state);
        self.0.ready.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsops::registered_source_worker;
    use std::fs;
    use std::path::Path;

    fn tree(source: &RegisteredPath, digest: Option<HashAlgorithm>) -> Tree {
        Tree {
            source: source.clone(),
            mapped: None,
            path: b"tree".to_vec(),
            directory: false,
            ignore: Vec::new(),
            where_expression: None,
            expression_now: 0,
            digest,
            on_request: None,
        }
    }

    fn ask_nothing(_: Duration) -> Result<Wanted> {
        Ok(Wanted::End)
    }

    fn rows(root: &Path, change: impl FnOnce(&mut Tree)) -> Result<Vec<Row>> {
        let (ops, sources, _session) = registered_source_worker(&[root]);
        let mut tree = tree(&sources[0], Some(HashAlgorithm::Blake3));
        change(&mut tree);
        let mut rows = Vec::new();
        read(&ops, &tree, &|| false, &mut ask_nothing, &mut |reply| {
            if let Reply::Rows(batch) = reply {
                rows.extend(batch);
            }
            Ok(())
        })?;
        Ok(rows)
    }

    /// Batches, jobs that share small files, and files hashed on several
    /// threads all finish out of order. The rows do not.
    #[test]
    fn digests_belong_to_their_entries_in_path_order() {
        let root = crate::test_support::tempdir().unwrap();
        let mut contents = std::collections::BTreeMap::new();
        for index in 0..2500usize {
            let size = match index {
                40 => 9 << 20,
                41..=60 => SMALL as usize + index,
                _ => index % 7,
            };
            let directory = format!("d{:02}", index % 3);
            fs::create_dir_all(root.path().join(&directory)).unwrap();
            let name = format!("{directory}/f{index:04}");
            let data = vec![index as u8; size];
            fs::write(root.path().join(&name), &data).unwrap();
            contents.insert(name.into_bytes(), data);
        }
        std::os::unix::fs::symlink("d00", root.path().join("link")).unwrap();
        for algorithm in [HashAlgorithm::Blake3, HashAlgorithm::Sha256] {
            let rows = rows(root.path(), |tree| tree.digest = Some(algorithm)).unwrap();
            assert!(rows.is_sorted_by(|(a, _), (b, _)| a.path < b.path));
            assert_eq!(rows.len(), contents.len() + 5);
            for (entry, digest) in rows {
                let data = contents.get(&entry.path);
                assert_eq!(data.is_some(), entry.kind == Kind::File);
                assert_eq!(digest, data.map(|data| algorithm.hash(data)));
            }
        }
        let unhashed = rows(root.path(), |tree| tree.digest = None).unwrap();
        assert!(unhashed.iter().all(|(_, digest)| digest.is_none()));
        assert_eq!(unhashed.len(), contents.len() + 5);
    }

    #[test]
    fn files_the_selection_leaves_out_are_not_read() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipping: root reads files without permission");
            return;
        }
        let root = crate::test_support::tempdir().unwrap();
        for name in ["a.txt", "b.key", "c.key", "d.txt"] {
            fs::write(root.path().join(name), name).unwrap();
        }
        for name in ["b.key", "c.key"] {
            let private = fs::Permissions::from_mode(0o000);
            fs::set_permissions(root.path().join(name), private).unwrap();
        }
        let selected = |change: &dyn Fn(&mut Tree)| {
            let rows = rows(root.path(), change).unwrap();
            let hashed = rows.into_iter().filter(|(_, digest)| digest.is_some());
            hashed.map(|(entry, _)| entry.path).collect::<Vec<_>>()
        };
        let texts = [b"a.txt".to_vec(), b"d.txt".to_vec()];
        assert_eq!(selected(&|tree| tree.ignore = vec!["*.key".into()]), texts);
        let expression = r#"src.extension = "txt""#;
        assert_eq!(
            selected(&|tree| tree.where_expression = Some(expression.into())),
            texts
        );
    }

    #[test]
    fn a_named_file_is_selected_by_its_name() {
        let root = crate::test_support::tempdir().unwrap();
        fs::write(root.path().join("data"), b"contents").unwrap();
        let named = |ignore: &str| {
            rows(&root.path().join("data"), |tree| {
                tree.path = b"some/where/report.txt".to_vec();
                tree.ignore = vec![ignore.into()];
            })
            .unwrap()
        };
        assert!(named("report.*").is_empty());
        let kept = named("data");
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].1, Some(HashAlgorithm::Blake3.hash(b"contents")));
    }

    #[test]
    fn a_panic_while_hashing_reaches_the_reader_as_an_error() {
        let root = crate::test_support::tempdir().unwrap();
        fs::write(root.path().join("a"), b"a").unwrap();
        fs::write(root.path().join("b"), b"b").unwrap();
        let entries = rows(root.path(), |_| ()).unwrap();
        let batch = Arc::new(Batch::new(entries.into_iter().map(|(e, _)| e).collect()));
        let jobs = batch.jobs(1);
        assert_eq!(jobs, [[1, 2]]);
        for job in jobs {
            batch.record(
                job,
                || false,
                |path, _, _| match path {
                    b"a" => Ok([0; 32]),
                    _ => panic!("test panic"),
                },
            );
        }
        let error = format!("{:#}", batch.rows(&|| false).unwrap_err());
        assert_eq!(error, "hash b: hashing thread panicked");
    }

    fn batch(root: &Path) -> Arc<Batch> {
        let entries = rows(root, |tree| tree.digest = None).unwrap();
        Arc::new(Batch::new(entries.into_iter().map(|(e, _)| e).collect()))
    }

    /// Whatever the order in which threads finish, an error names the first
    /// file that has one, and files after it are not read any more.
    #[test]
    fn the_earliest_failure_wins_and_ends_later_reads() {
        let root = crate::test_support::tempdir().unwrap();
        for index in 0..200 {
            fs::write(root.path().join(format!("f{index:03}")), b"data").unwrap();
        }
        let batch = batch(root.path());
        let mut jobs = batch.jobs(1);
        assert_eq!(jobs.len(), 200usize.div_ceil(SMALL_FILES));
        let read = std::sync::Mutex::new(Vec::new());
        let hash = |path: &[u8]| {
            read.lock().unwrap().push(path.to_vec());
            let failing = matches!(path, b"f040" | b"f130");
            if failing {
                anyhow::bail!("cannot read");
            }
            Ok([0; 32])
        };
        // The later failure first, then the earlier one, then the rest.
        let position = |jobs: &Vec<Vec<usize>>, file: usize| {
            jobs.iter()
                .position(|job| job.contains(&(file + 1)))
                .unwrap()
        };
        for file in [130, 40] {
            let job = jobs.remove(position(&jobs, file));
            batch.record(job, || false, |path, _, _| hash(path));
        }
        for job in jobs {
            batch.record(job, || false, |path, _, _| hash(path));
        }
        let error = format!("{:#}", batch.rows(&|| false).unwrap_err());
        assert_eq!(error, "hash f040: cannot read");
        let read = read.into_inner().unwrap();
        assert!(read.contains(&b"f000".to_vec()));
        for unread in [&b"f041"[..], b"f199"] {
            assert!(!read.contains(&unread.to_vec()));
        }
    }

    /// A file that grows while it is read is left soon after the size it was listed with.
    #[test]
    fn a_growing_file_is_not_read_to_its_end() {
        let root = crate::test_support::tempdir().unwrap();
        fs::write(root.path().join("log"), vec![0; 5 << 20]).unwrap();
        let entries = || {
            let rows = rows(root.path(), |tree| tree.digest = None).unwrap();
            rows.into_iter().map(|(entry, _)| entry).collect::<Vec<_>>()
        };
        let file = fs::File::open(root.path().join("log")).unwrap();
        for unasked in [false, true] {
            let batch = match unasked {
                false => Batch::new(entries()),
                true => Batch::unasked(entries(), vec![1]),
            };
            let batch = Arc::new(batch);
            let read = AtomicUsize::new(0);
            for job in batch.jobs(1) {
                let grows =
                    |_: &[u8], _: u64, check: &mut dyn FnMut(&fs::File, u64) -> Result<()>| {
                        for part in 0..100 {
                            read.store(part, Relaxed);
                            check(&file, (part as u64) << 20)?;
                        }
                        Ok([0; 32])
                    };
                batch.record(job, || false, grows);
            }
            assert_eq!(read.load(Relaxed), 6);
            let rows = batch.rows(&|| false);
            if unasked {
                assert!(rows.unwrap().iter().all(|(_, digest)| digest.is_none()));
            } else {
                let error = format!("{:#}", rows.unwrap_err());
                assert_eq!(error, "hash log: file changed while hashing");
            }
        }
    }

    #[test]
    fn large_files_are_hashed_first() {
        let root = crate::test_support::tempdir().unwrap();
        for (name, size) in [("a", 1), ("b", SMALL), ("c", 2), ("d", 3 * SMALL)] {
            fs::write(root.path().join(name), vec![0; size as usize]).unwrap();
        }
        let batch = batch(root.path());
        assert_eq!(batch.jobs(2), [vec![4], vec![2], vec![1, 3]]);
        assert_eq!(batch.jobs(16), [vec![4], vec![2], vec![3], vec![1]]);
    }

    /// The operand is checked before anything the selection could leave out.
    #[test]
    fn a_selection_does_not_hide_an_operand_that_is_no_directory() {
        let root = crate::test_support::tempdir().unwrap();
        fs::write(root.path().join("file"), b"data").unwrap();
        std::os::unix::fs::symlink(".", root.path().join("link")).unwrap();
        for (name, expected) in [
            ("file", "expected a directory at tree"),
            (
                "link",
                "tree is a symlink; pass --follow to compare its directory",
            ),
        ] {
            for ignore in [vec![], vec!["*".to_owned()]] {
                let error = rows(&root.path().join(name), |tree| {
                    tree.directory = true;
                    tree.ignore = ignore;
                })
                .unwrap_err();
                assert_eq!(error.to_string(), expected);
            }
        }
    }

    /// An entry that cannot be compared is refused before files are read.
    #[test]
    fn an_unsupported_entry_is_refused_unless_the_selection_leaves_it_out() {
        use std::os::unix::ffi::OsStrExt;
        let root = crate::test_support::tempdir().unwrap();
        let fifo = std::ffi::CString::new(root.path().join("a").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        fs::write(root.path().join("b"), b"data").unwrap();
        let error = rows(root.path(), |_| ()).unwrap_err();
        assert_eq!(error.to_string(), "unsupported entry kind Fifo at a");
        let kept = rows(root.path(), |tree| tree.ignore = vec!["a".into()]).unwrap();
        assert_eq!(kept.len(), 2);
    }

    /// The client of a remote read can go away while files are hashed.
    #[test]
    fn a_read_nobody_waits_for_ends() {
        let root = crate::test_support::tempdir().unwrap();
        for index in 0..3000 {
            fs::write(root.path().join(format!("f{index:04}")), b"data").unwrap();
        }
        let (ops, sources, _session) = registered_source_worker(&[root.path()]);
        let gone = AtomicBool::new(false);
        let error = read(
            &ops,
            &tree(&sources[0], Some(HashAlgorithm::Blake3)),
            &|| gone.load(Relaxed),
            &mut ask_nothing,
            &mut |_| {
                gone.store(true, Relaxed);
                Ok(())
            },
        )
        .unwrap_err();
        let error = format!("{error:#}");
        assert!(
            error == "comparison ended" || error.ends_with("no longer wanted"),
            "{error}"
        );
    }

    /// A reader that stops, as when its connection ends, stops the walk and
    /// the hashing threads too.
    #[test]
    fn an_error_from_the_sink_ends_the_read() {
        let root = crate::test_support::tempdir().unwrap();
        // More batches than the walk can send ahead.
        for index in 0..12_000 {
            fs::write(root.path().join(format!("f{index:05}")), b"").unwrap();
        }
        let (ops, sources, _session) = registered_source_worker(&[root.path()]);
        let mut batches = 0;
        let error = read(
            &ops,
            &tree(&sources[0], Some(HashAlgorithm::Blake3)),
            &|| false,
            &mut ask_nothing,
            &mut |_| {
                batches += 1;
                anyhow::bail!("reader stopped")
            },
        )
        .unwrap_err();
        assert_eq!((error.to_string().as_str(), batches), ("reader stopped", 1));
    }

    /// What a reader got.
    #[derive(Default)]
    struct Got {
        /// The most rows before it decided about any.
        most: usize,
        /// The digests that it asked for, and those that came along.
        asked: Vec<(Vec<u8>, ContentDigest)>,
        unasked: Vec<(Vec<u8>, ContentDigest)>,
    }

    /// A reader that needs the files whose names `wanted` picks. It decides whenever
    /// it has `patience` rows or all of them, the first time once no more come.
    fn on_request(
        root: &Path,
        on_request: OnRequest,
        patience: usize,
        wanted: impl Fn(&[u8]) -> bool + Send,
    ) -> Result<Got> {
        let (ops, sources, _session) = registered_source_worker(&[root]);
        let mut tree = tree(&sources[0], Some(HashAlgorithm::Sha256));
        tree.on_request = Some(on_request);
        let (tell, told) = channel::<Option<Row>>();
        let most = &AtomicUsize::new(0);
        let mut rows = VecDeque::new();
        let mut complete = false;
        let decided = &Mutex::new(VecDeque::new());
        // Both ends have to count alike.
        let ahead = &Mutex::new(super::super::filesystem::Ahead::default());
        let mut wants = move |wait| {
            if complete && rows.is_empty() {
                return Ok(Wanted::End);
            }
            match told.recv_timeout(wait) {
                Ok(Some(row)) => rows.push_back(row),
                Ok(None) => complete = true,
                Err(_) if rows.len() < patience => {}
                // No more come before some of these are decided.
                Err(_) => _ = most.fetch_max(rows.len(), Relaxed),
            }
            let seen = rows.len() >= patience && most.load(Relaxed) > 0;
            if !seen && !complete {
                return Ok(Wanted::Nothing);
            }
            let need = |(entry, digest): Row| {
                let need = entry.kind == Kind::File && wanted(&entry.path);
                if need && digest.is_none() {
                    decided.lock().unwrap().push_back(entry.path);
                }
                need
            };
            let wanted = rows.drain(..).map(need).collect::<Vec<_>>();
            ahead.lock().unwrap().decided(&wanted);
            Ok(Wanted::Rows(wanted))
        };
        let mut got = Got::default();
        read(&ops, &tree, &|| false, &mut wants, &mut |reply| {
            match reply {
                Reply::Rows(rows) if rows.is_empty() => tell.send(None)?,
                Reply::Rows(rows) => {
                    ahead.lock().unwrap().sent(&rows, on_request.window)?;
                    for (entry, digest) in rows {
                        let path = entry.path.clone();
                        got.unasked.extend(digest.map(|digest| (path, digest)));
                        tell.send(Some((entry, digest)))?;
                    }
                }
                Reply::Digests(digests) => {
                    ahead.lock().unwrap().hashed(digests.len())?;
                    for digest in digests {
                        let path = decided.lock().unwrap().pop_front().unwrap();
                        got.asked.push((path, digest));
                    }
                }
                Reply::End => {}
            }
            Ok(())
        })?;
        assert!(decided.lock().unwrap().is_empty());
        got.most = most.load(Relaxed);
        Ok(got)
    }

    const ASKED: OnRequest = OnRequest {
        window: LOCAL_WINDOW,
        unasked: 0,
    };

    /// 3000 files, of which each third cannot be read, a large one among the
    /// others, and a directory.
    fn numbered() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt;
        let root = crate::test_support::tempdir().unwrap();
        for index in 0..3000 {
            let path = root.path().join(format!("f{index:04}"));
            fs::write(&path, contents(index)).unwrap();
            if index % 3 == 0 {
                fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
            }
        }
        fs::create_dir(root.path().join("d")).unwrap();
        root
    }

    fn contents(index: usize) -> Vec<u8> {
        let size = if index == 10 { 9 << 20 } else { index % 5 };
        vec![index as u8; size]
    }

    fn number(path: &[u8]) -> usize {
        let digits = std::str::from_utf8(&path[1..]).unwrap();
        digits.parse().unwrap()
    }

    fn check(digests: &[(Vec<u8>, ContentDigest)]) {
        assert!(digests.is_sorted_by(|a, b| a.0 < b.0));
        for (path, digest) in digests {
            let index = number(path);
            let expected = HashAlgorithm::Sha256.hash(&contents(index));
            assert_eq!(*digest, expected, "{index}");
        }
    }

    #[test]
    fn requested_files_hold_their_room_until_the_digest_reply() {
        let root = crate::test_support::tempdir().unwrap();
        for name in ["asked", "already", "skipped"] {
            fs::write(root.path().join(name), name).unwrap();
        }
        fs::create_dir(root.path().join("directory")).unwrap();
        let mut entries = rows(root.path(), |tree| tree.digest = None).unwrap();
        let pending = Undecided::new(OnRequest {
            window: LOCAL_WINDOW,
            unasked: 0,
        });
        let mut wanted = Vec::new();
        let mut held = 0;
        for (entry, digest) in &mut entries {
            pending
                .reserve(std::slice::from_ref(entry), || false)
                .unwrap();
            if entry.path == b"already" {
                *digest = Some([0; 32]);
            }
            if entry.path == b"asked" {
                held = room(entry);
            }
            wanted.push(entry.path == b"asked" || digest.is_some());
        }
        pending.sent(&entries);
        assert_eq!(pending.missing.load(Relaxed), 2);
        let (files, size) = pending.decide(wanted).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path.as_ref(), b"asked");
        assert_eq!(files[0].size, 5);
        assert_eq!(pending.missing.load(Relaxed), 1);
        assert_eq!(*pending.unasked.lock().unwrap(), UNASKED_FILE);
        assert_eq!(size, held);
        assert_eq!(*pending.open.lock().unwrap(), size);
        pending.settle(size);
        assert_eq!(*pending.open.lock().unwrap(), 0);
        assert!(pending.decide(vec![true]).is_err());
    }

    /// Only what the reader asks for is read, and the digests come in the order
    /// in which it asked.
    #[test]
    fn a_reader_gets_the_digests_that_it_asks_for() {
        let root = numbered();
        for (window, patience) in [
            (LOCAL_WINDOW, 1),
            (LOCAL_WINDOW, 700),
            (LOCAL_WINDOW, usize::MAX),
            // Far less than a batch of the walk.
            (10_000, 1),
            (1, 1),
        ] {
            let wanted = |path: &[u8]| !number(path).is_multiple_of(3);
            let request = OnRequest { window, unasked: 0 };
            let read = on_request(root.path(), request, patience, wanted);
            if window == 1 {
                // Not even one entry fits, which no real window comes near.
                assert!(read.is_err());
                continue;
            }
            let got = read.unwrap();
            assert_eq!((got.asked.len(), got.unasked.len()), (2000, 0));
            check(&got.asked);
        }
        if unsafe { libc::geteuid() } != 0 {
            let error = on_request(root.path(), ASKED, 1, |path| number(path) >= 6);
            let error = format!("{:#}", error.err().unwrap());
            assert!(error.starts_with("hash f0006: "), "{error}");
        }
    }

    /// Digests come unasked, but not for more than may be read in vain. What the
    /// reader does need does not count.
    #[test]
    fn digests_come_unasked_while_they_are_of_use() {
        let root = numbered();
        let readable = |path: &[u8]| !number(path).is_multiple_of(3);
        let root_reads_all = unsafe { libc::geteuid() } == 0;
        // None is of use. Those that cannot be read are no failure.
        let unasked = 300 * UNASKED_FILE;
        let window = LOCAL_WINDOW;
        let request = OnRequest { window, unasked };
        let got = on_request(root.path(), request, 1, |_| false).unwrap();
        // The large file does not fit, so these are f0000 to f0300 without it.
        let hashed = if root_reads_all { 300 } else { 199 };
        assert_eq!((got.asked.len(), got.unasked.len()), (0, hashed));
        check(&got.unasked);
        assert!(got.unasked.iter().all(|(path, _)| number(path) != 10));
        // Up to 180 rows wait for an answer, and 1000 files are tried in vain. With
        // room for those, only the large file has to be asked for.
        let request = OnRequest {
            window: 180 * 230,
            unasked: 1300 * UNASKED_FILE,
        };
        let got = on_request(root.path(), request, 1, readable).unwrap();
        assert_eq!(got.asked.len(), 1);
        assert_eq!(number(&got.asked[0].0), 10);
        check(&got.asked);
        if !root_reads_all {
            assert_eq!(got.unasked.len(), 1999);
            check(&got.unasked);
            // One that cannot be read is a failure once it is needed.
            let error = on_request(root.path(), request, 1, |path| number(path) >= 6);
            let error = format!("{:#}", error.err().unwrap());
            assert!(error.starts_with("hash f0006: "), "{error}");
        }
    }

    /// If all digests came along, nothing waits for what the reader says. That is
    /// still read up to its end.
    #[test]
    fn a_tree_can_be_complete_before_its_reader_answers() {
        let root = crate::test_support::tempdir().unwrap();
        for index in 0..2500 {
            fs::write(root.path().join(format!("f{index:04}")), b"data").unwrap();
        }
        let (ops, sources, _session) = registered_source_worker(&[root.path()]);
        let mut tree = tree(&sources[0], Some(HashAlgorithm::Blake3));
        tree.on_request = Some(OnRequest {
            window: LOCAL_WINDOW,
            unasked: UNASKED,
        });
        let (complete, mut answers) = (&AtomicBool::new(false), 0);
        let mut wants = |wait| {
            if !complete.load(Relaxed) {
                std::thread::sleep(wait);
                answers += 1;
                ensure!(answers < 200, "still not complete");
                return Ok(Wanted::Nothing);
            }
            answers = answers.max(200) + 1;
            Ok(match answers {
                201 => Wanted::Rows(vec![false; 2501]),
                _ => Wanted::End,
            })
        };
        let (mut rows, mut ends) = (0, 0);
        read(&ops, &tree, &|| false, &mut wants, &mut |reply| {
            match reply {
                Reply::Rows(batch) => {
                    rows += batch.len();
                    let hashed =
                        |(entry, digest): &Row| digest.is_some() == (entry.kind == Kind::File);
                    assert!(batch.iter().all(hashed));
                }
                Reply::Digests(_) => panic!("nobody has asked for any"),
                Reply::End => {
                    ends += 1;
                    complete.store(true, Relaxed);
                }
            }
            Ok(())
        })
        .unwrap();
        assert_eq!((rows, ends, answers), (2501, 1, 202));
    }

    /// The walk stops while the reader decides nothing, and goes on after.
    #[test]
    fn a_walk_goes_only_so_far_ahead_of_the_reader() {
        let root = crate::test_support::tempdir().unwrap();
        // Such rows take 233 bytes each, so that 4 batches of 1000 fit.
        let (window, files) = (1 << 20, 12_500);
        for index in 0..files {
            if index % 1000 == 0 {
                fs::create_dir(root.path().join(format!("d{:03}", index / 1000))).unwrap();
            }
            let name = format!("d{:03}/f{:03}", index / 1000, index % 1000);
            fs::write(root.path().join(name), b"").unwrap();
        }
        let request = OnRequest { window, unasked: 0 };
        let got = on_request(root.path(), request, 4000, |_| true).unwrap();
        assert_eq!(got.asked.len(), files);
        assert_eq!(got.most, 4000);
        assert!(got.most <= window_rows(window));
    }

    /// A reader that ends before the walk does keeps nothing running.
    #[test]
    fn a_reader_that_asks_for_no_more_ends_the_read() {
        let root = crate::test_support::tempdir().unwrap();
        for index in 0..3000 {
            fs::write(root.path().join(format!("f{index:04}")), b"data").unwrap();
        }
        let (ops, sources, _session) = registered_source_worker(&[root.path()]);
        let mut tree = tree(&sources[0], Some(HashAlgorithm::Blake3));
        tree.on_request = Some(ASKED);
        read(&ops, &tree, &|| false, &mut ask_nothing, &mut |_| Ok(())).unwrap();
        let mut too_many = |_| Ok(Wanted::Rows(vec![true; 5000]));
        let error = read(&ops, &tree, &|| false, &mut too_many, &mut |_| Ok(())).unwrap_err();
        assert_eq!(error.to_string(), "a row was asked for too early");
    }
}
