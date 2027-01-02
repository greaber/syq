//! Parallel directory walk producing `Entry` batches in parent-before-child order.

pub(crate) mod ahead;
pub(crate) mod ordered;

use self::ahead::{Contents, Directory, Found, Order, Reader, Reading, Wide};
use crate::fsops::{join, require_source_leaf_identity, rooted_source_entry, SourceScanRoot};
#[cfg(test)]
use crate::process::CommandExt as _;
use crate::proto::{Entry, PathBytes, RegisteredPath, ScanRoot, ScanWarning, SourceLeafIdentity};
use crate::rooted::{RelativePath, Root, RootDirectoryEntry, RootMetadata};
use anyhow::{Context, Result};
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use std::collections::VecDeque;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TryRecvError};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub const BATCH: usize = 4096;
/// A local copy to memory-backed storage can end with only a few
/// MiB free for the scanner and workers together.
pub(crate) const SMALL_BATCH: usize = 128;

/// Maximum entries per scan batch or explicit-list chunk. Debug tests can
/// lower this via `SYQ_TEST_SCAN_BATCH_ENTRIES` to exercise multi-batch
/// pipelining without creating tens of thousands of files.
pub(crate) fn batch_entries() -> usize {
    #[cfg(debug_assertions)]
    if let Some(entries) = std::env::var("SYQ_TEST_SCAN_BATCH_ENTRIES")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|&entries| entries > 0)
    {
        return entries.min(BATCH);
    }
    BATCH
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Batching {
    #[default]
    Normal,
    /// Release directory storage but keep full batches for remote lookups.
    Remote,
    /// Keep a short pipeline so the scanner can still overlap lookups.
    Compact,
    /// Use a single directory walker, without the parallel stat pools.
    Minimal,
}

impl Batching {
    fn chunk(self) -> usize {
        let base = match self {
            Self::Normal | Self::Remote | Self::Compact => FIRST_BATCH,
            Self::Minimal => SMALL_BATCH,
        };
        base.min(self.batch())
    }
    fn batch(self) -> usize {
        let limit = match self {
            Self::Normal | Self::Remote => BATCH,
            Self::Compact => FIRST_BATCH,
            Self::Minimal => SMALL_BATCH,
        };
        limit.min(batch_entries())
    }
}

/// Give unused pages of the heap back to the system.
fn trim_heap() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: glibc releases unused pages from its own heaps.
    unsafe {
        libc::malloc_trim(0);
    }
}

pub(crate) const FIRST_BATCH: usize = 1000;
const FIRST_BATCH_MAX_DELAY: Duration = Duration::from_millis(50);
/// Complete batches a scan that shows them early (`Conn::scan_ahead`) holds
/// at once, the one its sink takes next included. The planner looks each
/// one's destination up as it is shown, and a control connection keeps this
/// many requests in flight (`conn::reply_queue`).
pub(crate) const AHEAD: usize = crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH;
/// A relay keeps at most this much estimated metadata for early lookups.
pub(crate) const RELAY_LOOKUP_BYTES: usize = AHEAD * 1024 * 1024;
/// Warnings and ignored paths such a scan holds with those batches before it
/// stops reading ahead, so that a scan producing mostly these, faster than
/// they are reported, holds no more of them than about a batch's worth.
const HELD_NOTES: usize = BATCH;
/// What a scan shows each batch it has complete while earlier ones wait.
pub(crate) type Upcoming<'a> = &'a mut dyn FnMut(&[Entry]);
/// Chunks a scan's producer queues for its consumer: about one batch, or
/// two when the consumer holds batches ahead, which it fills only from
/// chunks that have already arrived.
const fn queued_chunks(ahead: bool) -> usize {
    if ahead {
        2 * BATCH / FIRST_BATCH
    } else {
        BATCH / FIRST_BATCH
    }
}

/// Build a gitignore-style matcher from `lines` (the lines of a virtual .gitignore
/// anchored at the scan root). Returns None when there is nothing to match.
pub fn build_ignore(lines: &[String]) -> Result<Option<Gitignore>> {
    if lines.iter().all(|l| l.trim().is_empty()) {
        return Ok(None);
    }
    let mut b = GitignoreBuilder::new("");
    for l in lines {
        b.add_line(None, l)
            .map_err(|e| anyhow::anyhow!("bad ignore pattern {l:?}: {e}"))?;
    }
    Ok(Some(b.build()?))
}

/// Match the same pruned tree as a source walk, even when a peer omits or
/// reorders excluded ancestors. A negation cannot reopen a pruned parent.
pub(crate) fn path_is_ignored(matcher: &Gitignore, path: &[u8], is_dir: bool) -> bool {
    let path = Path::new(std::ffi::OsStr::from_bytes(path));
    !path.as_os_str().is_empty()
        && (matcher.matched(path, is_dir).is_ignore()
            || path.ancestors().skip(1).any(|ancestor| {
                !ancestor.as_os_str().is_empty() && matcher.matched(ancestor, true).is_ignore()
            }))
}

/// An explicitly selected non-directory is matched by its source basename,
/// independently of its parent path and destination placement.
pub(crate) fn selected_file_is_ignored(matcher: Option<&Gitignore>, path: &[u8]) -> bool {
    matcher.is_some_and(|m| {
        crate::cli::native_basename(path).is_some_and(|name| path_is_ignored(m, name, false))
    })
}

enum ScanEvent {
    Entry(Entry),
    Ignored(PathBytes),
    Warning(ScanWarning),
    /// There is more to come of this directory, which is a large one: so many names were
    /// not looked at yet, of which some can be left out. What is in any other follows
    /// without a break.
    More(PathBytes, usize),
    /// The scan is complete, and left out so many entries.
    End(u64),
}

type ScanChunk = Vec<ScanEvent>;

/// Whether this is the last chunk of a scan.
fn ends_scan(chunk: &ScanChunk) -> bool {
    matches!(chunk.last(), Some(ScanEvent::End(_)))
}

fn chunk_entries(chunk: &ScanChunk) -> impl Iterator<Item = &Entry> {
    chunk.iter().filter_map(|event| match event {
        ScanEvent::Entry(entry) => Some(entry),
        _ => None,
    })
}

// Concurrent directory updates can make enumeration return the same name twice.
// Look each name up once against the open directory, clearing cached hints on
// duplicates so `fstatat` fetches a fresh snapshot.
pub(crate) fn sorted_directory_entries(
    mut entries: Vec<RootDirectoryEntry>,
) -> Vec<RootDirectoryEntry> {
    entries.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    entries.dedup_by(|duplicate, kept| {
        if duplicate.name == kept.name {
            kept.clear_hints();
            true
        } else {
            false
        }
    });
    entries
}

/// Hold a destination scan, or with `source` a source scan, before it reads
/// the directory `relative` names, when tests ask for that directory.
#[cfg(debug_assertions)]
fn hold_descriptor_directory_for_test(relative: &[u8], source: bool) -> Result<()> {
    use std::os::unix::ffi::OsStrExt as _;

    let side = if source { "SOURCE" } else { "DESTINATION" };
    let Some(expected) = std::env::var_os(format!("SYQ_TEST_HOLD_{side}_SCAN_DIRECTORY")) else {
        return Ok(());
    };
    if expected.as_os_str().as_bytes() != relative {
        return Ok(());
    }
    crate::fsops::test_race_barrier(
        &format!("SYQ_TEST_{side}_SCAN_DIRECTORY_READY_FILE"),
        &format!("SYQ_TEST_{side}_SCAN_DIRECTORY_CONTINUE_FILE"),
        "directory scan",
    )
}

#[cfg(not(debug_assertions))]
fn hold_descriptor_directory_for_test(_relative: &[u8], _source: bool) -> Result<()> {
    Ok(())
}

/// How chunks get from a scan's producer to its consumer, which holds batches
/// `ahead` or not.
fn scan_channel(batches: Batching, ahead: bool) -> (SyncSender<ScanChunk>, Receiver<ScanChunk>) {
    mpsc::sync_channel(if batches != Batching::Normal && !ahead {
        1
    } else {
        queued_chunks(ahead)
    })
}

/// How many directories a scan takes at a time (`Rounds::together`).
pub(crate) const TOGETHER: usize = 8;

/// How many directories a scan takes, or parts of large ones, before it goes
/// on to the directories in them, and how many names make a part. The order
/// of entries follows from this. It decides which name of a file with several
/// comes first, and that is the one whose destination is checked and written.
#[derive(Clone, Copy)]
struct Rounds {
    together: usize,
    part: usize,
}

impl Rounds {
    const NORMAL: Self = Self {
        together: TOGETHER,
        part: FIRST_BATCH,
    };

    fn of(batches: Batching) -> Self {
        match batches {
            Batching::Minimal => Self {
                together: 1,
                part: SMALL_BATCH,
            },
            _ => Self::NORMAL,
        }
    }
}

/// Where a scan starts: directories beneath a base, as they were seen.
type Starts = Vec<(PathBytes, RootMetadata)>;

/// Scans of source or destination trees, one after another. Threads read ahead
/// across them.
struct Scan {
    reader: Reader,
    batches: Batching,
    together: usize,
    scans: Vec<Starts>,
}

/// What a scan has yet to do.
enum Work {
    /// A directory, and whether the reader knows that it is wanted.
    Directory(Arc<Directory>, bool),
    /// What is left of a large directory.
    Rest(Box<Wide>),
}

/// A scan says which directories it takes later once the reader does not know
/// that of the nearest `NEAR`, and then of `FAR`, so that threads have a while
/// to read them.
const NEAR: usize = 256;
const FAR: usize = FIRST_BATCH;

/// The events of a scan on their way to its consumer.
struct Events {
    tx: SyncSender<ScanChunk>,
    chunk: ScanChunk,
    size: usize,
}

/// The consumer of a scan has gone.
struct Gone;

impl Events {
    fn push(&mut self, event: ScanEvent) -> Result<(), Gone> {
        self.chunk.push(event);
        if self.chunk.len() < self.size {
            return Ok(());
        }
        self.send()
    }

    fn send(&mut self) -> Result<(), Gone> {
        if self.chunk.is_empty() {
            return Ok(());
        }
        let next = Vec::with_capacity(self.chunk.capacity());
        let chunk = std::mem::replace(&mut self.chunk, next);
        self.tx.send(chunk).map_err(|_| Gone)
    }

    /// Push what a directory holds in byte order, ignored paths included, and
    /// give the directories in it to `below`.
    fn push_listed(
        &mut self,
        entries: Vec<Vec<Found>>,
        left_out: Vec<PathBytes>,
        mut below: impl FnMut(Arc<Directory>),
    ) -> Result<(), Gone> {
        let mut left_out = left_out.into_iter().peekable();
        entries.into_iter().flatten().try_for_each(|found| {
            let path = match &found {
                Ok((entry, ..)) => &entry.path,
                Err((path, _)) => path,
            };
            while let Some(ignored) = left_out.next_if(|ignored| ignored < path) {
                self.push(ScanEvent::Ignored(ignored))?;
            }
            self.push(match found {
                Ok((entry, directory, ..)) => {
                    directory.into_iter().for_each(&mut below);
                    ScanEvent::Entry(entry)
                }
                Err((path, error)) => ScanEvent::Warning(ScanWarning {
                    message: format!(
                        "scan: cannot stat {}: {error:#}",
                        String::from_utf8_lossy(&path)
                    ),
                    path: Some(path),
                    error: crate::fsops::wire_error(&error.context("cannot stat")),
                }),
            })
        })?;
        left_out.try_for_each(|ignored| self.push(ScanEvent::Ignored(ignored)))
    }
}

impl Scan {
    /// Start the walks on a thread of their own.
    fn start(self, tx: SyncSender<ScanChunk>) -> std::io::Result<JoinHandle<()>> {
        std::thread::Builder::new()
            .name("syq-descriptor-scan-producer".into())
            .spawn(move || {
                let size = self.batches.chunk();
                let _ = self.walk(&mut Events {
                    tx,
                    chunk: Vec::with_capacity(size),
                    size,
                });
            })
    }

    fn walk(mut self, events: &mut Events) -> Result<(), Gone> {
        let mut start = |(path, seen): (PathBytes, _)| self.reader.start(&path, seen);
        let scans: Vec<Vec<_>> = std::mem::take(&mut self.scans)
            .into_iter()
            .map(|starts| starts.into_iter().map(&mut start).collect())
            .collect();
        for starts in scans {
            let ignored = self.walk_from(starts, events)?;
            events.push(ScanEvent::End(ignored))?;
            events.send()?;
        }
        Ok(())
    }

    /// Send what each directory holds, before what the directories in it do.
    /// This returns how many entries it left out.
    fn walk_from(&mut self, starts: Vec<Arc<Directory>>, events: &mut Events) -> Result<u64, Gone> {
        let reader = &mut self.reader;
        let mut ignored_count = 0;
        let starts = starts.into_iter().rev();
        let mut pending: Vec<_> = starts.map(|start| Work::Directory(start, true)).collect();
        while !pending.is_empty() {
            let mut next = pending.split_off(pending.len().saturating_sub(self.together));
            next.reverse();
            let (mut soon, mut later) = (Vec::new(), Vec::new());
            for work in &mut next {
                match work {
                    Work::Directory(directory, _) => soon.push(directory.clone()),
                    Work::Rest(wide) if self.batches == Batching::Normal => {
                        reader.begin_part(wide);
                    }
                    Work::Rest(_) => {}
                }
            }
            // Until the rest of a large directory is done, more of what is in
            // it comes first. Threads go by name, so they would also read what
            // an earlier part holds before what is in the last of these.
            let rest_first = soon.len() < next.len();
            let one_part = soon.windows(2).all(|pair| pair[0].precedes(&pair[1]));
            let unknown = |work: &Work| matches!(work, Work::Directory(_, false));
            if !rest_first && one_part && pending.iter().rev().take(NEAR).any(unknown) {
                let mut last = &soon[soon.len() - 1];
                for work in pending.iter_mut().rev().take(FAR) {
                    let (directory, known) = match work {
                        Work::Directory(next, known) if last.precedes(next) => (&*next, known),
                        _ => break,
                    };
                    if !std::mem::replace(known, true) {
                        later.push(directory.clone());
                    }
                    last = directory;
                }
            }
            if self.batches != Batching::Normal {
                // Hold no more than there is room for.
                soon.append(&mut later);
                std::mem::swap(&mut soon, &mut later);
            }
            reader.expect(soon, later, rest_first);
            let (mut below, mut rest) = (Vec::new(), Vec::new());
            for work in next {
                let (directory, mut contents, mut wide) = match work {
                    Work::Directory(directory, _) => {
                        let contents = reader.take(&directory);
                        (directory, Some(contents), None)
                    }
                    Work::Rest(mut wide) => {
                        let contents = reader.take_part(&mut wide);
                        (wide.directory().clone(), contents, Some(wide))
                    }
                };
                if let Some(Contents::Wide(found)) = contents {
                    contents = reader.take_part(wide.insert(found));
                }
                match contents {
                    Some(Contents::Listed {
                        entries,
                        ignored,
                        left_out,
                    }) => {
                        ignored_count += ignored;
                        // Those in a part wait for their turn (`expect`).
                        let known = wide.is_none() && !rest_first;
                        events.push_listed(entries, left_out, |directory| {
                            below.push(Work::Directory(directory, known));
                        })?;
                    }
                    Some(Contents::Failed(error)) => {
                        let path = reader.path(&directory);
                        events.push(ScanEvent::Warning(ScanWarning {
                            message: format!("scan: {}: {error:#}", String::from_utf8_lossy(&path)),
                            path: Some(path),
                            error: crate::fsops::wire_error(&error),
                        }))?;
                    }
                    Some(Contents::Wide(_)) | None => {}
                }
                if let Some(wide) = wide.filter(|wide| !wide.is_done()) {
                    events.push(ScanEvent::More(reader.path(&directory), wide.left()))?;
                    rest.push(Work::Rest(wide));
                }
            }
            // What is left of large directories comes first, so that few of
            // their names wait at once.
            pending.extend(below.into_iter().rev());
            pending.extend(rest.into_iter().rev());
        }
        Ok(ignored_count)
    }
}

/// What a scan produced, in order, that its consumer has not been given yet.
enum Held {
    Batch(Vec<Entry>),
    Ignored(Vec<PathBytes>),
    Warning(ScanWarning),
}

impl Held {
    /// What it counts towards `HELD_NOTES`.
    fn notes(&self) -> usize {
        match self {
            Held::Batch(_) => 0,
            Held::Ignored(paths) => paths.len(),
            Held::Warning(_) => 1,
        }
    }
}

/// Add a chunk's events to `held` in order, with the batch it completes, if
/// any, last: shown to `upcoming` first. Returns whether it completed one.
fn hold_chunk(
    chunk: ScanChunk,
    limit: usize,
    batch: &mut Vec<Entry>,
    ignored_batch: &mut Vec<PathBytes>,
    (held, held_notes): (&mut VecDeque<Held>, &mut usize),
    upcoming: Option<Upcoming<'_>>,
) -> bool {
    let mut hold = |note: Held| {
        *held_notes += note.notes();
        held.push_back(note);
    };
    for event in chunk {
        match event {
            ScanEvent::Entry(entry) => batch.push(entry),
            ScanEvent::Ignored(path) => {
                ignored_batch.push(path);
                if ignored_batch.len() >= limit {
                    hold(Held::Ignored(std::mem::take(ignored_batch)));
                }
            }
            ScanEvent::Warning(message) => hold(Held::Warning(message)),
            ScanEvent::More(..) => {}
            ScanEvent::End(_) => unreachable!("`Incoming` takes the end of a scan"),
        }
    }
    if batch.len() < limit {
        return false;
    }
    if let Some(upcoming) = upcoming {
        upcoming(batch);
    }
    held.push_back(Held::Batch(std::mem::replace(
        batch,
        Vec::with_capacity(limit),
    )));
    true
}

/// The chunks of one scan. It is disconnected once that has ended.
struct Incoming<'a> {
    rx: &'a Receiver<ScanChunk>,
    /// Those that `Scans::peek` took already, which come first.
    peeked: &'a mut VecDeque<ScanChunk>,
    /// How many entries the scan left out, once it has ended.
    ended: Option<u64>,
}

impl Incoming<'_> {
    fn note(&mut self, mut chunk: ScanChunk) -> ScanChunk {
        if let Some(ScanEvent::End(ignored)) = chunk.last() {
            self.ended = Some(*ignored);
            chunk.pop();
        }
        chunk
    }

    fn next(&mut self) -> Option<ScanChunk> {
        if self.ended.is_some() {
            return None;
        }
        let peeked = self.peeked.pop_front();
        peeked
            .or_else(|| self.rx.recv().ok())
            .map(|chunk| self.note(chunk))
    }

    /// The next chunk if it has arrived, without waiting for it.
    fn arrived(&mut self) -> Result<ScanChunk, TryRecvError> {
        // Tests hold every batch the limit allows, however fast the scan is.
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_SCAN_AHEAD_WAIT").is_some() {
            return self.next().ok_or(TryRecvError::Disconnected);
        }
        if self.ended.is_some() {
            return Err(TryRecvError::Disconnected);
        }
        let peeked = self.peeked.pop_front();
        peeked
            .map_or_else(|| self.rx.try_recv(), Ok)
            .map(|chunk| self.note(chunk))
    }

    /// The next chunk for a first batch that already holds `FIRST_BATCH`
    /// entries, if it arrives within `remaining`.
    fn within(&mut self, remaining: Duration) -> Result<ScanChunk, RecvTimeoutError> {
        // Tests fill the first batch however slow the scan is, so that batches
        // split at the same entries on every machine.
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_SCAN_AHEAD_WAIT").is_some() {
            return self.next().ok_or(RecvTimeoutError::Disconnected);
        }
        if self.ended.is_some() {
            return Err(RecvTimeoutError::Disconnected);
        }
        let peeked = self.peeked.pop_front();
        peeked
            .map_or_else(|| self.rx.recv_timeout(remaining), Ok)
            .map(|chunk| self.note(chunk))
    }
}

/// Give the scan's events to `sink`, `ignored` and `warn` in order. With
/// `upcoming`, batches after the first are also shown to it as soon as they
/// are complete: up to `AHEAD` are held, filled only from chunks that have
/// already arrived, so no batch waits for a later one to be scanned, and
/// only while fewer than `HELD_NOTES` warnings and ignored paths are held
/// with them. The last, partial batch is shown too; the caller gives it to
/// `sink`. This returns how many entries the scan left out, or `None` if it
/// did not end.
#[allow(clippy::too_many_arguments)]
fn receive_scan(
    (rx, peeked): (&Receiver<ScanChunk>, &mut VecDeque<ScanChunk>),
    limit: usize,
    scan_started: Instant,
    batch: &mut Vec<Entry>,
    ignored_batch: &mut Vec<PathBytes>,
    sink: &mut dyn FnMut(Vec<Entry>) -> Result<()>,
    mut upcoming: Option<Upcoming<'_>>,
    ignored: &mut dyn FnMut(Vec<PathBytes>) -> Result<()>,
    warn: &mut dyn FnMut(ScanWarning),
) -> Result<Option<u64>> {
    let mut incoming = Incoming {
        rx,
        peeked,
        ended: None,
    };
    let mut first_batch = true;
    let mut held = VecDeque::new();
    let mut held_batches = 0;
    let mut held_notes = 0;
    let mut finished = false;
    loop {
        if let Some(upcoming) = &mut upcoming {
            while !first_batch && !finished && held_batches < AHEAD && held_notes < HELD_NOTES {
                match incoming.arrived() {
                    Ok(chunk) => {
                        held_batches += usize::from(hold_chunk(
                            chunk,
                            limit,
                            batch,
                            ignored_batch,
                            (&mut held, &mut held_notes),
                            Some(&mut **upcoming),
                        ));
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        finished = true;
                        if !batch.is_empty() {
                            upcoming(batch);
                        }
                    }
                }
            }
        }
        let next = held.pop_front();
        held_notes -= next.as_ref().map_or(0, Held::notes);
        match next {
            Some(Held::Batch(entries)) => {
                held_batches -= 1;
                sink(entries)?;
                first_batch = false;
                continue;
            }
            Some(Held::Ignored(paths)) => {
                ignored(paths)?;
                continue;
            }
            Some(Held::Warning(message)) => {
                warn(message);
                continue;
            }
            None if finished => break,
            None => {}
        }
        let chunk = if first_batch && batch.len() >= FIRST_BATCH.min(limit) {
            let remaining = FIRST_BATCH_MAX_DELAY.saturating_sub(scan_started.elapsed());
            match incoming.within(remaining) {
                Ok(chunk) => Some(chunk),
                Err(RecvTimeoutError::Timeout) => {
                    held.push_back(Held::Batch(std::mem::replace(
                        batch,
                        Vec::with_capacity(limit),
                    )));
                    held_batches += 1;
                    continue;
                }
                Err(RecvTimeoutError::Disconnected) => None,
            }
        } else {
            incoming.next()
        };
        // The first batch is never shown early: its sink runs before any
        // other batch is read.
        let upcoming: Option<Upcoming<'_>> = match &mut upcoming {
            Some(upcoming) if !first_batch => Some(&mut **upcoming),
            _ => None,
        };
        let Some(chunk) = chunk else {
            if let Some(upcoming) = upcoming.filter(|_| !batch.is_empty()) {
                upcoming(batch);
            }
            break;
        };
        held_batches += usize::from(hold_chunk(
            chunk,
            limit,
            batch,
            ignored_batch,
            (&mut held, &mut held_notes),
            upcoming,
        ));
    }
    Ok(incoming.ended)
}

/// Scans that are under way, to be received one after another.
pub(crate) struct Scans {
    /// `None` once the producer is to stop.
    rx: Option<Receiver<ScanChunk>>,
    producer: Option<JoinHandle<()>>,
    batches: Batching,
    /// Chunks taken by `peek` and not received yet.
    peeked: VecDeque<ScanChunk>,
    /// It may turn out that nobody needs these scans. Then nobody waits for
    /// the listing that the producer is reading, which can take long.
    in_advance: bool,
}

/// What is known of a scan before it is received (`Conn::peek_scans`).
#[derive(Debug, PartialEq)]
pub(crate) enum Peeked<T> {
    /// All that it finds.
    All(T),
    /// It is still under way.
    NotYet,
    /// It finds more than was asked about, or has failed.
    No,
}

/// A part of what a scan finds, before it is received (`Conn::peek_scan_part`).
pub(crate) enum PeekedPart<'a> {
    /// These come next. Whether that was all.
    Shown(Vec<Shown<'a>>, bool),
    /// It is still under way.
    NotYet,
    /// The scan has failed, or there is none.
    No,
}

#[derive(Clone)]
pub(crate) enum Shown<'a> {
    Entry(&'a Entry),
    /// The scan comes back to this directory, before it shows what is in others. So many
    /// names were not looked at yet, of which some can be left out. Of any other, it has
    /// shown all once it shows something that is not in it.
    More(&'a [u8], usize),
}

/// What a scan leaves out, and whether it is to give the paths.
pub(crate) type LeftOut<'a> = (&'a [String], bool);

impl Scans {
    /// Start `scans`, each beneath its own one of `bases` or all beneath the
    /// only one, of a source or not. The consumer may hold batches `ahead`.
    fn start(
        bases: Vec<(Arc<Root>, PathBytes)>,
        scans: Vec<Starts>,
        source: bool,
        (ignore, report_ignored): LeftOut<'_>,
        (batches, rounds): (Batching, Rounds),
        ahead: bool,
    ) -> Result<Self> {
        // The device of a base is known if a scan starts there and not beneath.
        let device = |index: usize| {
            let (path, seen) = scans.get(index)?.first()?;
            path.is_empty().then_some(seen.dev)
        };
        let bases = bases.into_iter().enumerate();
        let bases = bases.map(|(index, (root, base))| (root, base, device(index)));
        let reading = Reading {
            bases: bases.collect(),
            ignore: build_ignore(ignore)?.map(Arc::new),
            report_ignored,
            link_targets: true,
            depth: None,
            selects: None,
            order: Order::Nested,
            hold: Some(source),
        };
        let scan = Scan {
            reader: Reader::for_scan(reading, batches, rounds.part),
            batches,
            together: rounds.together,
            scans,
        };
        let (tx, rx) = scan_channel(batches, ahead);
        Ok(Self {
            producer: Some(scan.start(tx).context("start descriptor scan producer")?),
            rx: Some(rx),
            batches,
            peeked: VecDeque::new(),
            in_advance: false,
        })
    }

    /// Wait until the next `count` scans have ended, but not past `until`, nor
    /// once they have found more than `most` entries. What they found is received
    /// as if this had not been called.
    fn peek(&mut self, count: usize, most: usize, until: Instant) -> Peeked<()> {
        // Tests see what a scan finds however slow it is.
        #[cfg(debug_assertions)]
        let until = if std::env::var_os("SYQ_TEST_SCAN_AHEAD_WAIT").is_some() {
            until + Duration::from_secs(60)
        } else {
            until
        };
        let mut entries = self.peeked.iter().flat_map(chunk_entries).count();
        let mut ended = self.peeked.iter().filter(|chunk| ends_scan(chunk)).count();
        while ended < count {
            let remaining = until.saturating_duration_since(Instant::now());
            let Some(rx) = self.rx.as_ref().filter(|_| entries <= most) else {
                return Peeked::No;
            };
            match rx.recv_timeout(remaining) {
                Ok(chunk) => {
                    entries += chunk_entries(&chunk).count();
                    ended += usize::from(ends_scan(&chunk));
                    self.peeked.push_back(chunk);
                }
                Err(RecvTimeoutError::Timeout) => return Peeked::NotYet,
                Err(RecvTimeoutError::Disconnected) => return Peeked::No,
            }
        }
        if entries <= most {
            Peeked::All(())
        } else {
            Peeked::No
        }
    }

    /// The chunk with this number of the next scan.
    fn peek_part(&mut self, number: usize, until: Instant) -> PeekedPart<'_> {
        while self.peeked.len() <= number {
            let remaining = until.saturating_duration_since(Instant::now());
            match self.rx.as_ref().map(|rx| rx.recv_timeout(remaining)) {
                Some(Ok(chunk)) => self.peeked.push_back(chunk),
                Some(Err(RecvTimeoutError::Timeout)) => return PeekedPart::NotYet,
                Some(Err(RecvTimeoutError::Disconnected)) | None => return PeekedPart::No,
            }
        }
        let chunk = &self.peeked[number];
        let shown = chunk.iter().filter_map(|event| match event {
            ScanEvent::Entry(entry) => Some(Shown::Entry(entry)),
            ScanEvent::More(directory, left) => Some(Shown::More(directory, *left)),
            _ => None,
        });
        PeekedPart::Shown(shown.collect(), ends_scan(chunk))
    }

    /// What each of the scans has found that have ended.
    fn peeked_scans(&self) -> impl Iterator<Item = Vec<&Entry>> {
        let mut chunks = self.peeked.iter();
        let ended = self.peeked.iter().filter(|chunk| ends_scan(chunk)).count();
        (0..ended).map(move |_| {
            let mut entries = Vec::new();
            for chunk in chunks.by_ref() {
                entries.extend(chunk_entries(chunk));
                if ends_scan(chunk) {
                    break;
                }
            }
            entries
        })
    }

    /// Give what the next scan finds in order, after the entry of its `root`.
    /// This returns how many entries it left out.
    fn receive(
        &mut self,
        root: Option<Entry>,
        sink: &mut dyn FnMut(Vec<Entry>) -> Result<()>,
        upcoming: Option<Upcoming<'_>>,
        ignored: &mut dyn FnMut(Vec<PathBytes>) -> Result<()>,
        warn: &mut dyn FnMut(ScanWarning),
    ) -> Result<u64> {
        self.in_advance = false;
        let limit = self.batches.batch();
        let mut batch = Vec::with_capacity(if self.batches == Batching::Minimal {
            (SMALL_BATCH + 1).min(limit + 1)
        } else {
            FIRST_BATCH.min(limit)
        });
        batch.extend(root);
        let mut ignored_batch = Vec::new();
        let left_out = receive_scan(
            (
                self.rx.as_ref().expect("the producer has not been stopped"),
                &mut self.peeked,
            ),
            limit,
            Instant::now(),
            &mut batch,
            &mut ignored_batch,
            sink,
            upcoming,
            ignored,
            warn,
        )?;
        let left_out = left_out.context("scan producer panicked")?;
        if !batch.is_empty() {
            sink(batch)?;
        }
        if !ignored_batch.is_empty() {
            ignored(ignored_batch)?;
        }
        Ok(left_out)
    }
}

impl Drop for Scans {
    fn drop(&mut self) {
        // It stops once nobody takes what it sends.
        self.rx = None;
        if let Some(producer) = self.producer.take().filter(|_| !self.in_advance) {
            let _ = producer.join();
        }
    }
}

/// Roots that are scanned one after the other, sources or directories of the
/// destination, looked up together. What the directories among them hold is
/// scanned in one go, so that threads read ahead from one to the next.
pub(crate) struct NamedRoots {
    /// Those not taken yet, in order.
    roots: VecDeque<(ScanRoot, Result<Entry>)>,
    scans: Option<Scans>,
    ignore: Vec<String>,
    report_ignored: bool,
}

impl NamedRoots {
    pub fn look_up(
        roots: Vec<(ScanRoot, SourceScanRoot)>,
        (ignore, report_ignored): LeftOut<'_>,
        batches: Batching,
        in_advance: bool,
    ) -> Result<Self> {
        let found = crate::fsops::look_up_each(&roots, |(_, scan)| {
            read_selected_root(&scan.root, &scan.relative, scan.expected_leaf.as_ref())
        });
        let sources = roots.iter().all(|((_, source), _)| source.is_some());
        let mut entries = VecDeque::with_capacity(roots.len());
        let (mut bases, mut scans) = (Vec::new(), Vec::new());
        for ((root, scan), found) in roots.into_iter().zip(found) {
            entries.push_back((
                root,
                found.map(|(seen, entry)| {
                    if entry.kind == crate::proto::Kind::Dir {
                        bases.push((scan.root, scan.relative));
                        scans.push(vec![(Vec::new(), seen)]);
                    }
                    entry
                }),
            ));
        }
        let scans = (!scans.is_empty()).then(|| {
            let rounds = (batches, Rounds::of(batches));
            let left_out = (ignore, report_ignored);
            // One in advance is received as `scan_descriptor_ahead` would be.
            Scans::start(bases, scans, sources, left_out, rounds, in_advance)
        });
        let mut scans = scans.transpose()?;
        if let Some(scans) = &mut scans {
            scans.in_advance = in_advance;
        }
        Ok(Self {
            roots: entries,
            scans,
            ignore: ignore.to_vec(),
            report_ignored,
        })
    }

    /// Whether the scan of this root with these patterns is next.
    pub fn is_next(
        &self,
        root: &[u8],
        source: Option<&RegisteredPath>,
        (ignore, report_ignored): LeftOut<'_>,
    ) -> bool {
        self.ignore == ignore
            && self.report_ignored == report_ignored
            && self.roots.front().is_some_and(|((path, registered), _)| {
                path == root && registered.as_ref() == source
            })
    }

    /// Each root and all that it holds, if that is no more than `most` entries
    /// together. This waits for them until `until`. `scan_next` gives them
    /// nonetheless.
    pub fn peek(&mut self, most: usize, until: Instant) -> Peeked<Vec<Vec<&Entry>>> {
        let is_directory = |root: &Entry| root.kind == crate::proto::Kind::Dir;
        let roots = self.roots.iter().map(|(_, root)| root.as_ref().ok());
        let Some(roots) = roots.collect::<Option<Vec<_>>>() else {
            return Peeked::No;
        };
        let Some(most) = most.checked_sub(roots.len()) else {
            return Peeked::No;
        };
        let directories = roots.iter().filter(|root| is_directory(root)).count();
        let mut held = None;
        if let Some(scans) = &mut self.scans {
            match scans.peek(directories, most, until) {
                Peeked::All(()) => held = Some(scans.peeked_scans()),
                Peeked::NotYet => return Peeked::NotYet,
                Peeked::No => return Peeked::No,
            }
        }
        let with_held = |root| {
            let held = held.as_mut().filter(|_| is_directory(root));
            let held = held.and_then(Iterator::next).unwrap_or_default();
            std::iter::once(root).chain(held).collect()
        };
        Peeked::All(roots.into_iter().map(with_held).collect())
    }

    /// A part of what the only root holds, which is itself the first one. Nothing that
    /// was peeked at is let go of until it is received.
    pub fn peek_part(&mut self, number: usize, until: Instant) -> PeekedPart<'_> {
        let ([(_, Ok(root))], []) = self.roots.as_slices() else {
            return PeekedPart::No;
        };
        match (number.checked_sub(1), &mut self.scans) {
            (None, scans) => PeekedPart::Shown(vec![Shown::Entry(root)], scans.is_none()),
            (Some(number), Some(scans)) => scans.peek_part(number, until),
            (Some(_), None) => PeekedPart::No,
        }
    }

    /// Whether all of these are still to be scanned, in this order.
    pub fn is_of(&self, roots: &[ScanRoot], (ignore, report_ignored): LeftOut<'_>) -> bool {
        self.ignore == ignore
            && self.report_ignored == report_ignored
            && self.roots.iter().map(|(root, _)| root).eq(roots)
    }

    /// Receive batches of this kind from now on.
    pub fn set_batches(&mut self, batches: Batching) {
        if let Some(scans) = &mut self.scans {
            scans.batches = batches;
        }
    }

    /// Give what the next root holds.
    pub fn scan_next(
        &mut self,
        sink: &mut dyn FnMut(Vec<Entry>) -> Result<()>,
        upcoming: Option<Upcoming<'_>>,
        ignored: &mut dyn FnMut(Vec<PathBytes>) -> Result<()>,
        warn: &mut dyn FnMut(ScanWarning),
    ) -> Result<u64> {
        let (_, entry) = self.roots.pop_front().context("no root is left")?;
        let entry = entry?;
        match &mut self.scans {
            Some(scans) if entry.kind == crate::proto::Kind::Dir => {
                scans.receive(Some(entry), sink, upcoming, ignored, warn)
            }
            _ => sink(vec![entry]).map(|()| 0),
        }
    }
}

/// Read a selected scan root's metadata and entry, checked against its pinned
/// identity before and after.
pub(crate) fn read_selected_root(
    root: &Root,
    scan_root: &[u8],
    expected: Option<&SourceLeafIdentity>,
) -> Result<(RootMetadata, Entry)> {
    let scan_relative = RelativePath::new(scan_root)?;
    let metadata = root.metadata(&scan_relative)?;
    if let Some(expected) = expected {
        require_source_leaf_identity(expected, metadata)?;
    }
    let root_entry = rooted_source_entry(root, &scan_relative, Vec::new(), metadata, expected)?;
    if let Some(expected) = expected {
        require_source_leaf_identity(expected, root.metadata(&scan_relative)?)?;
    }
    Ok((metadata, root_entry))
}

/// Walk a subtree beneath an already-adopted endpoint authority root. The
/// request supplies only a strict path relative to that root; no pathname is
/// reconstructed and descendant symlinks are reported rather than traversed.
#[allow(clippy::too_many_arguments)]
pub(crate) fn scan_descriptor(
    root: Arc<Root>,
    scan_root: &[u8],
    expected_root: Option<SourceLeafIdentity>,
    follow_root: bool,
    hold_destination_for_test: bool,
    ignore: &[String],
    report_ignored: bool,
    sink: &mut dyn FnMut(Vec<Entry>) -> Result<()>,
    ignored: &mut dyn FnMut(Vec<PathBytes>) -> Result<()>,
    warn: &mut dyn FnMut(ScanWarning),
) -> Result<u64> {
    scan_descriptor_ahead(
        root,
        scan_root,
        expected_root,
        follow_root,
        hold_destination_for_test,
        ignore,
        report_ignored,
        sink,
        Batching::Normal,
        None,
        ignored,
        warn,
    )
}

/// `scan_descriptor`, which with `upcoming` also shows it the batches after
/// the first as soon as they are complete (`receive_scan`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn scan_descriptor_ahead(
    root: Arc<Root>,
    scan_root: &[u8],
    expected_root: Option<SourceLeafIdentity>,
    follow_root: bool,
    hold_destination_for_test: bool,
    ignore: &[String],
    report_ignored: bool,
    sink: &mut dyn FnMut(Vec<Entry>) -> Result<()>,
    batches: Batching,
    upcoming: Option<Upcoming<'_>>,
    ignored: &mut dyn FnMut(Vec<PathBytes>) -> Result<()>,
    warn: &mut dyn FnMut(ScanWarning),
) -> Result<u64> {
    if follow_root {
        anyhow::bail!("a descriptor-rooted scan never follows a root symlink");
    }
    let (metadata, root_entry) = read_selected_root(&root, scan_root, expected_root.as_ref())?;
    if root_entry.kind != crate::proto::Kind::Dir {
        sink(vec![root_entry])?;
        return Ok(0);
    }

    let mut scans = Scans::start(
        vec![(root, scan_root.to_vec())],
        vec![vec![(Vec::new(), metadata)]],
        !hold_destination_for_test,
        (ignore, report_ignored),
        (batches, Rounds::of(batches)),
        upcoming.is_some(),
    )?;
    scans.receive(Some(root_entry), sink, upcoming, ignored, warn)
}

/// Look up `items`, together if there are at least `minimum`, in order. Each
/// lookup holds a descriptor, so together they can need more than there are.
/// Those that found none are repeated one by one.
fn look_up_together<'a, T: Sync, R: Send + 'a>(
    minimum: usize,
    items: &'a [T],
    look_up: impl Fn(&T) -> Result<R> + Sync + 'a,
) -> impl Iterator<Item = Result<R>> + 'a {
    let found = crate::fsops::look_up_from(minimum, items, &look_up);
    found.into_iter().zip(items).map(move |(found, item)| {
        found.or_else(|error| {
            if crate::resources::exhausted(&error) {
                look_up(item)
            } else {
                Err(error)
            }
        })
    })
}

/// Walk disjoint selections together, returning paths relative to their common base.
pub(crate) fn scan_descriptor_selected(
    root: Arc<Root>,
    scan_root: &[u8],
    selections: &[PathBytes],
    sink: &mut dyn FnMut(Vec<Entry>) -> Result<()>,
    batches: Batching,
    upcoming: Option<Upcoming<'_>>,
    warn: &mut dyn FnMut(ScanWarning),
) -> Result<()> {
    let minimum = if batches == Batching::Normal {
        crate::fsops::parallel_minimum(root.on_network_file_system())
    } else {
        // Threads would take memory that is short.
        usize::MAX
    };
    let found = look_up_together(minimum, selections, |relative| {
        root.metadata(&RelativePath::new(&join(scan_root, relative))?)
    });
    let mut directories = Vec::with_capacity(selections.len());
    for (relative, metadata) in selections.iter().zip(found) {
        let metadata = metadata?;
        if metadata.is_dir() {
            directories.push((relative.clone(), metadata));
        }
    }
    // Listed directories come in one order however short memory is.
    let mut scans = Scans::start(
        vec![(root, scan_root.to_vec())],
        vec![directories],
        true,
        (&[], false),
        (batches, Rounds::NORMAL),
        upcoming.is_some(),
    )?;
    scans.receive(None, sink, upcoming, &mut |_| Ok(()), warn)?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::fs::{self, File};
    use std::os::unix::ffi::OsStringExt;
    use std::process::Command;

    #[test]
    fn duplicate_directory_names_leave_each_distinct_name_to_be_scanned() {
        let entries = [b"b", b"a", b"b", b"c", b"a"].map(|name| {
            RootDirectoryEntry::from_name(name.to_vec(), Some(crate::sys::MODE_REGULAR))
        });
        let sorted = sorted_directory_entries(entries.into());
        assert_eq!(
            sorted
                .iter()
                .map(|entry| entry.name.clone())
                .collect::<Vec<_>>(),
            [b"a", b"b", b"c"].map(|name| name.to_vec())
        );
        // Duplicates clear cached hints so `fstatat` fetches a fresh snapshot.
        assert_eq!(sorted[0].file_type, None);
        assert_eq!(sorted[1].file_type, None);
        assert_eq!(sorted[2].file_type, Some(crate::sys::MODE_REGULAR));
    }

    pub(crate) fn entry() -> Entry {
        Entry {
            path: Vec::new(),
            kind: crate::proto::Kind::File,
            size: 1,
            mtime: 0,
            mtime_nsec: 0,
            mode: 0o644,
            uid: 0,
            gid: 0,
            rdev: 0,
            dev: 0,
            ino: 0,
            ctime: 0,
            atime: Default::default(),
            inode_metadata: None,
            nlink: 1,
            ctime_nsec: 0,
            link: None,
        }
    }

    fn descriptor_entries(root: Arc<Root>) -> (Vec<Entry>, Vec<PathBytes>, Vec<String>) {
        let mut entries = Vec::new();
        let mut ignored = Vec::new();
        let mut warnings = Vec::new();
        scan_descriptor(
            root,
            b"",
            None,
            false,
            false,
            &[],
            true,
            &mut |batch| {
                entries.extend(batch);
                Ok(())
            },
            &mut |batch| {
                ignored.extend(batch);
                Ok(())
            },
            &mut |warning| warnings.push(warning.to_string()),
        )
        .unwrap();
        (entries, ignored, warnings)
    }

    /// Warnings show the text they always have, while carrying the path,
    /// relative to the scanned root, as bytes for callers to match.
    #[test]
    fn scan_warnings_keep_their_text_and_carry_relative_paths() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let temp = crate::test_support::tempdir().unwrap();
        let tree = temp.path().join("tree");
        fs::create_dir_all(tree.join("unlisted")).unwrap();
        fs::create_dir_all(tree.join("unsearchable")).unwrap();
        fs::write(tree.join("unsearchable/f"), b"f").unwrap();
        let set_mode = |path: &str, mode| {
            fs::set_permissions(tree.join(path), fs::Permissions::from_mode(mode)).unwrap()
        };
        set_mode("unlisted", 0o300);
        set_mode("unsearchable", 0o600);
        let root = Arc::new(Root::from_directory(File::open(&tree).unwrap()).unwrap());
        let mut described = Vec::new();
        scan_descriptor(
            root,
            b"",
            None,
            false,
            false,
            &[],
            false,
            &mut |_| Ok(()),
            &mut |_| Ok(()),
            &mut |warning| described.push(warning),
        )
        .unwrap();
        set_mode("unlisted", 0o755);
        set_mode("unsearchable", 0o755);
        let find = |warnings: &[ScanWarning], path: &[u8]| {
            warnings
                .iter()
                .find(|warning| warning.path.as_deref() == Some(path))
                .unwrap_or_else(|| panic!("{warnings:?}"))
                .clone()
        };
        for path in ["unlisted", "unsearchable"] {
            let warning = find(&described, path.as_bytes());
            assert_eq!(warning.message, format!("scan: {path}: {}", warning.error));
        }
    }

    #[test]
    fn descriptor_scan_stays_with_replaced_root_and_does_not_follow_symlinks() {
        let temp = crate::test_support::tempdir().unwrap();
        let selected = temp.path().join("selected");
        let moved = temp.path().join("moved");
        let outside = temp.path().join("outside");
        fs::create_dir_all(selected.join("directory")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(selected.join("directory/child"), b"child").unwrap();
        fs::write(outside.join("secret"), b"secret").unwrap();
        // Exercise a raw byte name where the filesystem allows one.
        let non_utf8 = std::ffi::OsString::from_vec(
            if crate::test_support::filesystem_accepts_non_utf8_names() {
                vec![b'n', 0xff]
            } else {
                b"n-plain".to_vec()
            },
        );
        fs::write(selected.join(&non_utf8), b"raw").unwrap();
        let root = Arc::new(Root::from_directory(File::open(&selected).unwrap()).unwrap());

        fs::rename(&selected, &moved).unwrap();
        std::os::unix::fs::symlink(&outside, &selected).unwrap();
        std::os::unix::fs::symlink(&outside, moved.join("escape")).unwrap();

        let (first, ignored, warnings) = descriptor_entries(root.clone());
        let (second, _, second_warnings) = descriptor_entries(root);
        let paths: Vec<_> = first.iter().map(|entry| entry.path.clone()).collect();
        assert!(paths.contains(&Vec::new()));
        assert!(paths.contains(&b"directory".to_vec()));
        assert!(paths.contains(&b"directory/child".to_vec()));
        assert!(paths.contains(&b"escape".to_vec()));
        assert!(paths.contains(&non_utf8.as_bytes().to_vec()));
        assert!(!paths.contains(&b"escape/secret".to_vec()));
        let directory = paths.iter().position(|path| path == b"directory").unwrap();
        let child = paths
            .iter()
            .position(|path| path == b"directory/child")
            .unwrap();
        assert!(directory < child, "directories must precede descendants");
        assert_eq!(
            second.iter().map(|entry| &entry.path).collect::<Vec<_>>(),
            first.iter().map(|entry| &entry.path).collect::<Vec<_>>(),
            "independent scans must each start directory streams at offset zero"
        );
        assert!(ignored.is_empty());
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(second_warnings.is_empty(), "{second_warnings:?}");
    }

    #[test]
    fn descriptor_scan_handles_deep_and_wide_trees_with_low_fd_limit() {
        const CHILD_ENV: &str = "SYQ_TEST_DESCRIPTOR_SCAN_LOW_FD_CHILD";
        const TEST_NAME: &str =
            "scan::tests::descriptor_scan_handles_deep_and_wide_trees_with_low_fd_limit";

        if std::env::var_os(CHILD_ENV).is_none() {
            let status = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST_NAME, "--nocapture"])
                .env(CHILD_ENV, "1")
                .status_guarded()
                .unwrap();
            assert!(status.success(), "low-FD descriptor scan subprocess failed");
            return;
        }

        let temp = crate::test_support::tempdir().unwrap();
        let mut deep = temp.path().to_path_buf();
        for index in 0..80 {
            deep.push(format!("d{index:02}"));
        }
        fs::create_dir_all(&deep).unwrap();
        fs::write(deep.join("leaf"), b"leaf").unwrap();
        for index in 0..256 {
            let directory = temp.path().join(format!("wide-{index:03}"));
            fs::create_dir(&directory).unwrap();
            fs::write(directory.join("leaf"), b"leaf").unwrap();
        }
        let root = Arc::new(Root::from_directory(File::open(temp.path()).unwrap()).unwrap());

        let mut limits = crate::fsops::nofile_limits().unwrap();
        assert!(limits.rlim_max >= 64, "hard descriptor limit is below 64");
        limits.rlim_cur = 64;
        crate::fsops::set_nofile_limits(&limits).unwrap();

        let (entries, ignored, warnings) = descriptor_entries(root);
        assert!(
            entries
                .iter()
                .any(|entry| entry.path.ends_with(b"d79/leaf")),
            "deep leaf was not scanned"
        );
        assert_eq!(
            entries
                .iter()
                .filter(|entry| entry.path.ends_with(b"/leaf"))
                .count(),
            257
        );
        assert!(ignored.is_empty());
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn lookups_that_find_no_descriptor_together_are_repeated() {
        let io = |code| anyhow::Error::from(std::io::Error::from_raw_os_error(code));
        let tries: Vec<_> = (0..100)
            .map(|_| std::sync::atomic::AtomicUsize::new(0))
            .collect();
        let items: Vec<usize> = (0..tries.len()).collect();
        for minimum in [1, usize::MAX] {
            let found = look_up_together(minimum, &items, |&item| {
                let tried = tries[item].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                match item % 4 {
                    1 if tried % 2 == 0 => Err(io(libc::EMFILE)),
                    2 => Err(io(libc::EMFILE)),
                    3 => Err(io(libc::ENOENT)),
                    _ => Ok(item),
                }
            });
            for (item, found) in found.enumerate() {
                assert_eq!(found.ok(), (item % 4 < 2).then_some(item));
            }
        }
        for (item, tries) in tries.into_iter().enumerate() {
            assert_eq!(tries.into_inner(), 2 * [1, 2, 2, 1][item % 4]);
        }
    }

    /// The lookups of listed directories hold a descriptor each. When there
    /// are fewer than threads to look them up, the list is still scanned.
    #[test]
    fn listed_directories_are_scanned_with_few_descriptors() {
        const CHILD_ENV: &str = "SYQ_TEST_LISTED_SCAN_LOW_FD_CHILD";
        const TEST_NAME: &str = "scan::tests::listed_directories_are_scanned_with_few_descriptors";
        if std::env::var_os(CHILD_ENV).is_none() {
            let status = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST_NAME, "--nocapture"])
                .env(CHILD_ENV, "1")
                .status_guarded()
                .unwrap();
            assert!(status.success(), "low descriptor subprocess failed");
            return;
        }
        let temp = crate::test_support::tempdir().unwrap();
        let listed: Vec<_> = (0..2000)
            .map(|index| format!("in/{index:04}").into_bytes())
            .collect();
        for path in &listed {
            let path = temp.path().join(std::str::from_utf8(path).unwrap());
            fs::create_dir_all(path.join("below")).unwrap();
        }
        let root = Arc::new(Root::open(temp.path()).unwrap());
        root.assume_network_file_system_for_test();
        let mut limits = crate::fsops::nofile_limits().unwrap();
        limits.rlim_cur = 128;
        crate::fsops::set_nofile_limits(&limits).unwrap();
        // The pool of lookups starts before its threads find nothing to open.
        crate::fsops::look_up_from(1, &[(); 64], |_| std::thread::yield_now());
        let mut others = Vec::new();
        while let Ok(other) = File::open("/dev/null") {
            others.push(other);
        }
        others.truncate(others.len() - 6);
        let mut found = Vec::new();
        let scanned = scan_descriptor_selected(
            root,
            b"",
            &listed,
            &mut |batch| {
                found.extend(batch.into_iter().map(|entry| entry.path));
                Ok(())
            },
            Batching::Normal,
            None,
            &mut |warning| panic!("{warning}"),
        );
        drop(others);
        scanned.unwrap();
        let expected = listed.iter().map(|path| [path, &b"/below"[..]].concat());
        assert_eq!(found, expected.collect::<Vec<_>>());
    }

    #[test]
    fn small_local_scan_bounds_batches_and_reports_the_same_files() {
        let temp = crate::test_support::tempdir().unwrap();
        let mut expected = vec![Vec::new()];
        let mut excluded = Vec::new();
        for n in 0..(2 * SMALL_BATCH + 1) {
            for (suffix, names) in [("keep", &mut expected), ("tmp", &mut excluded)] {
                let name = format!("{n:04}.{suffix}");
                fs::write(temp.path().join(&name), b"").unwrap();
                names.push(name.into_bytes());
            }
        }
        let root = Arc::new(Root::open(temp.path()).unwrap());
        for compact in [Batching::Normal, Batching::Compact, Batching::Minimal] {
            let mut observed = Vec::new();
            let mut ignored = Vec::new();
            let mut batches = 0;
            let count = scan_descriptor_ahead(
                root.clone(),
                b"",
                None,
                false,
                false,
                &["*.tmp".into()],
                true,
                &mut |entries| {
                    if compact == Batching::Minimal {
                        assert!(entries.len() < 2 * SMALL_BATCH);
                    }
                    batches += 1;
                    observed.extend(entries.into_iter().map(|e| e.path));
                    Ok(())
                },
                compact,
                None,
                &mut |paths| {
                    ignored.extend(paths);
                    Ok(())
                },
                &mut |warning| panic!("{warning}"),
            )
            .unwrap();
            assert_eq!(observed, expected);
            assert_eq!(ignored, excluded);
            assert_eq!(count as usize, excluded.len());
            if compact == Batching::Minimal {
                assert!(batches > 1);
            }
        }
    }

    #[test]
    fn ignored_counts_include_pruned_directories_without_requesting_paths() {
        let temp = crate::test_support::tempdir().unwrap();
        // Many rounds with only excluded entries exercise the empty-round
        // optimization, including when no ignored-path events are requested.
        for index in 0..80 {
            let directory = temp.path().join(format!("d{index:02}"));
            fs::create_dir_all(directory.join("skip/hidden")).unwrap();
            fs::write(directory.join("skip/hidden/file"), b"hidden").unwrap();
            fs::write(directory.join("file.tmp"), b"excluded").unwrap();
        }
        let root = Arc::new(Root::open(temp.path()).unwrap());
        let rules = ["skip/".into(), "*.tmp".into()];
        for report_ignored in [false, true] {
            let mut paths = Vec::new();
            let mut ignored_paths = Vec::new();
            let count = scan_descriptor(
                root.clone(),
                b"",
                None,
                false,
                false,
                &rules,
                report_ignored,
                &mut |batch: Vec<Entry>| {
                    paths.extend(batch.into_iter().map(|entry| entry.path));
                    Ok(())
                },
                &mut |batch| {
                    ignored_paths.extend(batch);
                    Ok(())
                },
                &mut |warning| panic!("{warning}"),
            )
            .unwrap();
            assert_eq!(count, 160, "paths={report_ignored}");
            assert_eq!(paths.len(), 81);
            assert_eq!(ignored_paths.len(), if report_ignored { 160 } else { 0 });
        }
    }

    /// What a scan has found can be looked at before it is received, which
    /// changes nothing about that.
    #[test]
    fn a_scan_that_was_looked_into_is_received_as_a_whole() {
        let tree = crate::test_support::tempdir().unwrap();
        let at = |name: &str| tree.path().join(name);
        std::fs::create_dir_all(at("a/b")).unwrap();
        for file in ["one", "left-out", "a/two", "a/b/three"] {
            std::fs::write(at(file), b"").unwrap();
        }
        let ignore = ["left-out".to_owned()];
        let far = Duration::from_secs(60);
        for (most, known) in [(6, true), (5, false)] {
            let root = std::fs::File::open(tree.path()).unwrap();
            let root = SourceScanRoot {
                root: Arc::new(Root::from_directory(root).unwrap()),
                relative: Vec::new(),
                expected_leaf: None,
            };
            let named = vec![((b"tree".to_vec(), None), root)];
            let mut scans =
                NamedRoots::look_up(named, (&ignore, false), Batching::Normal, true).unwrap();
            let paths = |entries: &mut dyn Iterator<Item = &Entry>| {
                let paths = entries.map(|entry| String::from_utf8(entry.path.clone()).unwrap());
                paths.collect::<Vec<_>>()
            };
            // Each further look adds to what is known.
            let peeked = (0..2).map(|_| match scans.peek(most, Instant::now() + far) {
                Peeked::All(roots) => Some(paths(&mut roots.into_iter().flatten())),
                Peeked::No => None,
                Peeked::NotYet => panic!("the scan did not end"),
            });
            let peeked: Vec<_> = peeked.collect();
            let mut received = Vec::new();
            let mut sink = |batch: Vec<Entry>| {
                received.extend(paths(&mut batch.iter()));
                Ok(())
            };
            let left_out = scans
                .scan_next(&mut sink, None, &mut |_| Ok(()), &mut |warning| {
                    panic!("{warning}")
                })
                .unwrap();
            assert_eq!(left_out, 1);
            assert_eq!(received, ["", "a", "one", "a/b", "a/two", "a/b/three"]);
            let expected = known.then(|| received.clone());
            assert_eq!(peeked, [expected.clone(), expected]);
        }
    }

    /// Of every directory that the scan does not announce more of, it has shown all
    /// when it goes on with another one.
    #[test]
    fn a_scan_tells_which_directories_it_comes_back_to() {
        let tree = crate::test_support::tempdir().unwrap();
        let fill = |path: &str, files: usize, ignored: usize| {
            std::fs::create_dir_all(tree.path().join(path)).unwrap();
            for index in 0..files {
                let end = if index < ignored { ".tmp" } else { "" };
                let name = tree.path().join(format!("{path}/{index:05}{end}"));
                std::fs::write(name, b"").unwrap();
            }
        };
        fill("few", 3, 0);
        fill("large", 9 * FIRST_BATCH, 0);
        fill("large/00000-in", 2, 0);
        // Of its parts, some are small, and the last can be empty.
        fill("sparse", 9 * FIRST_BATCH, 9 * FIRST_BATCH - 1);
        fill("whole", 2 * FIRST_BATCH, 0);
        for batches in [Batching::Normal, Batching::Remote] {
            let root = std::fs::File::open(tree.path()).unwrap();
            let root = SourceScanRoot {
                root: Arc::new(Root::from_directory(root).unwrap()),
                relative: Vec::new(),
                expected_leaf: None,
            };
            let named = vec![((b"tree".to_vec(), None), root)];
            let ignore = ["*.tmp".to_owned()];
            let mut scans = NamedRoots::look_up(named, (&ignore, false), batches, true).unwrap();
            let (mut current, mut came_back) = (Vec::new(), 0);
            let mut complete = std::collections::HashSet::new();
            let mut more = std::collections::HashSet::new();
            let mut shown = std::collections::HashMap::<PathBytes, usize>::new();
            for part in 0.. {
                let until = Instant::now() + Duration::from_secs(60);
                let PeekedPart::Shown(events, is_last) = scans.peek_part(part, until) else {
                    panic!("the scan did not go on");
                };
                for event in events {
                    match event {
                        Shown::More(directory, left) => {
                            assert!(left < 9 * FIRST_BATCH);
                            more.insert(directory.to_vec());
                        }
                        Shown::Entry(entry) if entry.path.is_empty() => {}
                        Shown::Entry(entry) => {
                            let slash = entry.path.iter().rposition(|byte| *byte == b'/');
                            let parent = entry.path[..slash.unwrap_or(0)].to_vec();
                            *shown.entry(parent.clone()).or_default() += 1;
                            if parent != current {
                                if !more.contains(&current) {
                                    complete.insert(std::mem::take(&mut current));
                                }
                                current = parent;
                                came_back += usize::from(more.remove(&current));
                            }
                            assert!(!complete.contains(&current), "{current:?} came back");
                        }
                    }
                }
                if is_last {
                    break;
                }
            }
            let count = |path: &str| shown.get(path.as_bytes()).copied();
            assert_eq!(count("large"), Some(9 * FIRST_BATCH + 1));
            assert_eq!((count("sparse"), count("few")), (Some(1), Some(3)));
            assert!(complete.contains(&b"whole"[..]) || current == b"whole");
            assert!(came_back > 1, "{came_back}");
        }
    }

    #[test]
    fn several_scans_are_looked_into_together() {
        let tree = crate::test_support::tempdir().unwrap();
        std::fs::create_dir_all(tree.path().join("a/b")).unwrap();
        std::fs::create_dir(tree.path().join("empty")).unwrap();
        for file in ["one", "a/two", "a/b/three"] {
            std::fs::write(tree.path().join(file), b"").unwrap();
        }
        let expected = [
            ("empty", &[""][..]),
            ("one", &[""]),
            ("a", &["", "b", "two", "b/three"]),
            ("a/two", &[""]),
            ("a/b", &["", "three"]),
        ];
        let all: usize = expected.iter().map(|(_, found)| found.len()).sum();
        let root = std::fs::File::open(tree.path()).unwrap();
        let root = Arc::new(Root::from_directory(root).unwrap());
        for most in [all, all - 1, 4, 0] {
            let named = expected.map(|(name, _)| {
                let scan = SourceScanRoot {
                    root: root.clone(),
                    relative: name.as_bytes().to_vec(),
                    expected_leaf: None,
                };
                ((name.as_bytes().to_vec(), None), scan)
            });
            let roots = named.each_ref().map(|(root, _)| root.clone());
            let named = named.into_iter().collect();
            let mut scans =
                NamedRoots::look_up(named, (&[], false), Batching::Normal, true).unwrap();
            let paths = |entries: &[&Entry]| -> Vec<String> {
                let path = |entry: &&Entry| String::from_utf8(entry.path.clone()).unwrap();
                entries.iter().map(path).collect()
            };
            let until = Instant::now() + Duration::from_secs(60);
            match scans.peek(most, until) {
                Peeked::All(found) => {
                    let found: Vec<_> = found.iter().map(|entries| paths(entries)).collect();
                    assert_eq!(found, expected.map(|(_, found)| found));
                    assert_eq!(most, all);
                }
                Peeked::No => assert!(most < all),
                Peeked::NotYet => panic!("the scans did not end"),
            }
            assert!(scans.is_of(&roots, (&[], false)));
            assert!(!scans.is_of(&roots[1..], (&[], false)));
            assert!(!scans.is_of(&roots, (&["two".to_owned()], false)));
            for (_, expected) in &expected {
                let mut received = Vec::new();
                let mut sink = |batch: Vec<Entry>| {
                    received.extend(paths(&batch.iter().collect::<Vec<_>>()));
                    Ok(())
                };
                let mut warn = |warning| panic!("{warning}");
                scans
                    .scan_next(&mut sink, None, &mut |_| Ok(()), &mut warn)
                    .unwrap();
                assert_eq!(received, *expected);
            }
        }
    }

    #[test]
    fn ignored_entries_preserve_sorted_order_with_and_without_type_hints() {
        let temp = crate::test_support::tempdir().unwrap();
        fs::write(temp.path().join("a.keep"), b"a").unwrap();
        fs::write(temp.path().join("b.tmp"), b"b").unwrap();
        fs::create_dir(temp.path().join("c_skip")).unwrap();
        fs::write(temp.path().join("d.keep"), b"d").unwrap();
        fs::write(temp.path().join("e.tmp"), b"e").unwrap();
        // A regular file matching a directory-only pattern must not be ignored.
        fs::write(temp.path().join("onlydir"), b"file").unwrap();
        // A symlink to a directory must also NOT match a directory-only pattern.
        std::os::unix::fs::symlink(temp.path().join("c_skip"), temp.path().join("linkdir"))
            .unwrap();
        let matcher = build_ignore(&[
            "*.tmp".into(),
            "c_skip/".into(),
            "onlydir/".into(),
            "linkdir/".into(),
        ])
        .unwrap();
        let reader = Reader::for_scan(
            Reading {
                bases: vec![(Arc::new(Root::open(temp.path()).unwrap()), Vec::new(), None)],
                ignore: matcher.map(Arc::new),
                report_ignored: true,
                link_targets: true,
                depth: None,
                selects: None,
                order: Order::Nested,
                hold: None,
            },
            Batching::Minimal,
            SMALL_BATCH,
        );
        // Mix known type hints with `None` (`DT_UNKNOWN` fallback) and verify identical output.
        let hinted = vec![
            RootDirectoryEntry::from_name(b"a.keep".to_vec(), Some(crate::sys::MODE_REGULAR)),
            RootDirectoryEntry::from_name(b"b.tmp".to_vec(), Some(crate::sys::MODE_REGULAR)),
            RootDirectoryEntry::from_name(b"c_skip".to_vec(), Some(crate::sys::MODE_DIRECTORY)),
            RootDirectoryEntry::from_name(b"d.keep".to_vec(), None),
            RootDirectoryEntry::from_name(b"e.tmp".to_vec(), None),
            RootDirectoryEntry::from_name(b"linkdir".to_vec(), Some(crate::sys::MODE_SYMLINK)),
            RootDirectoryEntry::from_name(b"onlydir".to_vec(), Some(crate::sys::MODE_REGULAR)),
        ];
        let unknown: Vec<_> = hinted
            .iter()
            .map(|e| RootDirectoryEntry::from_name(e.name.clone(), None))
            .collect();
        // One found to be ignored only after others that sort behind it.
        let mut late = hinted.clone();
        late[1].file_type = None;
        let run = |entries: Vec<RootDirectoryEntry>| {
            let Contents::Listed {
                entries,
                ignored,
                left_out,
            } = reader.take_names(entries)
            else {
                panic!("the directory is small");
            };
            let mut events = Events {
                tx: mpsc::sync_channel(1).0,
                chunk: Vec::new(),
                size: usize::MAX,
            };
            let mut children = Vec::new();
            let pushed = events.push_listed(entries, left_out, |child| children.push(child));
            assert!(pushed.is_ok() && children.is_empty());
            let labels: Vec<_> = events
                .chunk
                .into_iter()
                .map(|event| match event {
                    ScanEvent::Entry(e) => (true, e.path),
                    ScanEvent::Ignored(p) => (false, p),
                    ScanEvent::Warning(w) => panic!("unexpected warning: {w}"),
                    ScanEvent::More(..) | ScanEvent::End(_) => panic!("the scan goes on"),
                })
                .collect();
            (ignored, labels)
        };
        let expected = (
            3u64,
            vec![
                (true, b"a.keep".to_vec()),
                (false, b"b.tmp".to_vec()),
                (false, b"c_skip".to_vec()),
                (true, b"d.keep".to_vec()),
                (false, b"e.tmp".to_vec()),
                (true, b"linkdir".to_vec()),
                (true, b"onlydir".to_vec()),
            ],
        );
        assert_eq!(run(hinted), expected);
        assert_eq!(run(unknown), expected);
        assert_eq!(run(late), expected);
    }

    #[test]
    fn descriptor_scan_parallel_directories_keep_parents_and_prune_ignored_trees() {
        let temp = crate::test_support::tempdir().unwrap();
        for index in 0..24 {
            let directory = temp.path().join(format!("d{index:02}"));
            fs::create_dir_all(directory.join("keep/deeper")).unwrap();
            fs::create_dir_all(directory.join("skip/hidden")).unwrap();
            fs::write(directory.join("keep/deeper/file"), b"payload").unwrap();
            fs::write(directory.join("skip/hidden/file"), b"excluded").unwrap();
        }
        let root = Arc::new(Root::from_directory(File::open(temp.path()).unwrap()).unwrap());
        let mut scans = Vec::new();
        for _ in 0..2 {
            let mut paths = Vec::new();
            let mut ignored = Vec::new();
            let mut warnings = Vec::new();
            scan_descriptor(
                root.clone(),
                b"",
                None,
                false,
                false,
                &["skip/".into()],
                true,
                &mut |batch| {
                    paths.extend(batch.into_iter().map(|entry| entry.path));
                    Ok(())
                },
                &mut |batch| {
                    ignored.extend(batch);
                    Ok(())
                },
                &mut |warning| warnings.push(warning),
            )
            .unwrap();
            assert!(warnings.is_empty(), "{warnings:?}");
            assert_eq!(ignored.len(), 24);
            let mut seen = std::collections::HashSet::new();
            for path in &paths {
                if !path.is_empty() {
                    let parent = path
                        .iter()
                        .rposition(|byte| *byte == b'/')
                        .map_or(&b""[..], |slash| &path[..slash]);
                    assert!(
                        seen.contains(parent),
                        "child appeared before parent: {path:?}"
                    );
                }
                assert!(seen.insert(path.clone()), "duplicate entry: {path:?}");
            }
            assert_eq!(paths.len(), 1 + 24 * 4);
            assert!(!paths
                .iter()
                .any(|path| path.windows(4).any(|part| part == b"skip")));
            scans.push((paths, ignored));
        }
        assert_eq!(scans[0], scans[1]);
    }

    /// What a scan gives: whether each path is kept or ignored, in order. It
    /// takes `together` directories, or `part` names of a large one, before it
    /// goes on to those in them, with what is left of large ones first.
    fn events_in_order(root: &Path, together: usize, part: usize) -> Vec<(bool, String)> {
        let list = |path: &str| {
            let entries = fs::read_dir(root.join(path)).unwrap();
            let mut names: Vec<_> = entries
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        };
        let mut events = vec![(true, String::new())];
        let mut pending = vec![(String::new(), list(""))];
        while !pending.is_empty() {
            let next = pending.split_off(pending.len().saturating_sub(together));
            let (mut below, mut rest) = (Vec::new(), Vec::new());
            for (path, mut names) in next.into_iter().rev() {
                let left = names.split_off(part.min(names.len()));
                for name in names {
                    let name = [path.as_str(), &name].join("/");
                    let name = name.trim_start_matches('/').to_owned();
                    let kept = !name.ends_with(".tmp");
                    if kept && root.join(&name).is_dir() {
                        below.push((name.clone(), list(&name)));
                    }
                    events.push((kept, name));
                }
                if !left.is_empty() {
                    rest.push((path, left));
                }
            }
            pending.extend(below.into_iter().rev());
            pending.extend(rest.into_iter().rev());
        }
        events
    }

    /// The order of entries stays the same however directories are read. It
    /// decides which name of a file with several is checked and written.
    #[test]
    fn scans_give_entries_in_the_same_order_however_they_read_directories() {
        let temp = crate::test_support::tempdir().unwrap();
        let create = |path: &str, files: usize, ignored: usize| {
            fs::create_dir_all(temp.path().join(path)).unwrap();
            for index in 0..files {
                let name = if index < ignored { ".tmp" } else { "" };
                let name = format!("{path}/{index:04}{name}");
                fs::write(temp.path().join(name), b"").unwrap();
            }
        };
        // The first is large only with what is ignored in it.
        create("a", FIRST_BATCH + 1, FIRST_BATCH);
        create("b", 3 * FIRST_BATCH + 5, FIRST_BATCH / 2);
        create("c", 2 * FIRST_BATCH, 0);
        for index in 0..30 {
            create(&format!("b/{:04}-in/deep/er", 97 * index), index, index / 3);
            create(&format!("d/e{index}/f"), SMALL_BATCH - 15 + index, 3);
            create(&format!("e{index}"), index % 4, 1);
        }
        let root = Arc::new(Root::open(temp.path()).unwrap());
        for (batches, together, part) in [
            (Batching::Normal, 8, FIRST_BATCH),
            (Batching::Remote, 8, FIRST_BATCH),
            (Batching::Compact, 8, FIRST_BATCH),
            (Batching::Minimal, 1, SMALL_BATCH),
        ] {
            let expected = events_in_order(temp.path(), together, part);
            let events = std::cell::RefCell::new(Vec::new());
            let push = |kept: bool, path: PathBytes| {
                let path = String::from_utf8(path).unwrap();
                events.borrow_mut().push((kept, path));
            };
            let ignored = scan_descriptor_ahead(
                root.clone(),
                b"",
                None,
                false,
                false,
                &["*.tmp".into()],
                true,
                &mut |batch| {
                    batch.into_iter().for_each(|entry| push(true, entry.path));
                    Ok(())
                },
                batches,
                None,
                &mut |paths| {
                    paths.into_iter().for_each(|path| push(false, path));
                    Ok(())
                },
                &mut |warning| panic!("{warning}"),
            );
            // Entries and ignored paths are handed on in batches of their own.
            let found = events.into_inner();
            for kept in [true, false] {
                let of = |events: &[(bool, String)]| -> Vec<String> {
                    let events = events.iter().filter(|event| event.0 == kept);
                    events.map(|event| event.1.clone()).collect()
                };
                assert_eq!(of(&found), of(&expected));
            }
            let left_out = expected.iter().filter(|event| !event.0).count();
            assert_eq!(ignored.unwrap(), left_out as u64);
        }
    }

    /// Named sources give what a scan of each by itself does, also what the
    /// patterns left out.
    #[test]
    fn named_sources_are_scanned_like_each_by_itself() {
        let temp = crate::test_support::tempdir().unwrap();
        let create = |path: String| {
            let path = temp.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, b"").unwrap();
        };
        for index in 0..FIRST_BATCH + 20 {
            create(format!("large/{index:04}"));
        }
        for index in 0..30 {
            create(format!("large/{:04}-in/file", 40 * index));
            for name in ["first", "last"] {
                create(format!("{name}/{index}/in/{name}"));
                create(format!("{name}/{index}/left.tmp"));
            }
        }
        create("file".into());
        create("gone".into());
        std::os::unix::fs::symlink("file", temp.path().join("link")).unwrap();
        let names = ["first", "large", "file", "gone", "link", "last"];
        let paths = names.map(|name| temp.path().join(name));
        let paths: Vec<&Path> = paths.iter().map(|path| path.as_path()).collect();
        let (ops, sources, _session) = crate::fsops::registered_source_worker(&paths);
        fs::remove_file(temp.path().join("gone")).unwrap();
        type Sink<'a> = &'a mut dyn FnMut(Vec<Entry>) -> Result<()>;
        type Ignored<'a> = &'a mut dyn FnMut(Vec<PathBytes>) -> Result<()>;
        let root = |source: &RegisteredPath| ops.source_scan_root(Some(source)).unwrap().unwrap();
        let queue = || {
            let named =
                |source: &RegisteredPath| ((Vec::new(), Some(source.clone())), root(source));
            sources.iter().map(named).collect::<Vec<_>>()
        };
        let modes = [
            Batching::Normal,
            Batching::Remote,
            Batching::Compact,
            Batching::Minimal,
        ];
        for (batches, ignore, report) in modes.into_iter().flat_map(|batches| {
            let patterns = [Vec::new(), vec!["*.tmp".to_owned()]];
            let cases = patterns.map(|ignore| [(ignore.clone(), false), (ignore, true)]);
            let cases = cases.into_iter().flatten();
            cases.map(move |(ignore, report)| (batches, ignore, report))
        }) {
            let left_out = (&*ignore, report);
            let mut named = NamedRoots::look_up(queue(), left_out, batches, false).unwrap();
            for (name, source) in names.iter().zip(&sources) {
                assert!(named.is_next(b"", Some(source), left_out));
                assert!(!named.is_next(b"other", Some(source), left_out));
                assert!(!named.is_next(b"", None, left_out));
                assert!(!named.is_next(b"", Some(source), (&ignore, !report)));
                assert!(!named.is_next(b"", Some(source), (&["other".to_owned()], report)));
                let run = |scan: &mut dyn FnMut(Sink<'_>, Ignored<'_>) -> Result<u64>| {
                    let (mut paths, mut ignored) = (Vec::new(), Vec::new());
                    let mut sink = |batch: Vec<Entry>| {
                        paths.extend(batch.into_iter().map(|entry| (entry.path, entry.link)));
                        Ok(())
                    };
                    let left_out = scan(&mut sink, &mut |left| {
                        ignored.extend(left);
                        Ok(())
                    });
                    let left_out = left_out.map_err(|error| format!("{error:#}"));
                    (paths, left_out, ignored)
                };
                let mut warn = |warning: ScanWarning| panic!("{warning}");
                let found =
                    run(&mut |sink, ignored| named.scan_next(sink, None, ignored, &mut warn));
                let alone = run(&mut |sink, ignored| {
                    let root = root(source);
                    scan_descriptor_ahead(
                        root.root,
                        &root.relative,
                        root.expected_leaf,
                        false,
                        false,
                        &ignore,
                        report,
                        sink,
                        batches,
                        None,
                        ignored,
                        &mut warn,
                    )
                });
                assert_eq!(found, alone, "{name}");
                assert_eq!(found.1.is_err(), *name == "gone");
                let some = !ignore.is_empty() && name.ends_with("st");
                assert_eq!(found.1 == Ok(30), some);
                assert_eq!(found.2.len(), 30 * usize::from(some && report));
            }
            let next = |source| named.is_next(b"", Some(source), left_out);
            assert!(!sources.iter().any(next));
        }
        // Whoever gives up on them does not wait for all to be read.
        drop(NamedRoots::look_up(queue(), (&[], false), Batching::Normal, false).unwrap());
    }

    #[test]
    fn descriptor_scan_empty_rounds_keep_later_payload_and_parent_order() {
        let temp = crate::test_support::tempdir().unwrap();
        for index in 0..192 {
            fs::create_dir(temp.path().join(format!("d{index:03}"))).unwrap();
        }
        fs::write(temp.path().join("d063/file"), b"first").unwrap();
        fs::create_dir(temp.path().join("d129/nested")).unwrap();
        fs::write(temp.path().join("d129/nested/file"), b"second").unwrap();
        let root = Arc::new(Root::from_directory(File::open(temp.path()).unwrap()).unwrap());
        let mut previous = None;
        for _ in 0..2 {
            let (entries, ignored, warnings) = descriptor_entries(root.clone());
            assert!(ignored.is_empty());
            assert!(warnings.is_empty(), "{warnings:?}");
            let paths: Vec<_> = entries.into_iter().map(|entry| entry.path).collect();
            assert_eq!(paths.len(), 196);
            assert!(paths.contains(&b"d063/file".to_vec()));
            assert!(paths.contains(&b"d129/nested/file".to_vec()));
            let mut seen = std::collections::HashSet::new();
            for path in &paths {
                if !path.is_empty() {
                    let end = path.iter().rposition(|&b| b == b'/').unwrap_or(0);
                    assert!(seen.contains(&path[..end]));
                }
                assert!(seen.insert(path.clone()));
            }
            if let Some(previous) = previous {
                assert_eq!(paths, previous);
            }
            previous = Some(paths);
        }
    }

    #[test]
    fn descriptor_scan_joins_parallel_producers_when_consumer_stops() {
        let temp = crate::test_support::tempdir().unwrap();
        for index in 0..12 {
            let directory = temp.path().join(format!("d{index:02}"));
            fs::create_dir(&directory).unwrap();
            for file in 0..1200 {
                fs::write(directory.join(format!("f{file:04}")), b"").unwrap();
            }
        }
        let root = Arc::new(Root::from_directory(File::open(temp.path()).unwrap()).unwrap());
        let (tx, rx) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            let result = scan_descriptor(
                root,
                b"",
                None,
                false,
                false,
                &[],
                false,
                &mut |_| anyhow::bail!("stop scan"),
                &mut |_| Ok(()),
                &mut |_| {},
            );
            tx.send(result.map_err(|error| error.to_string())).unwrap();
        });
        let result = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("scan producers did not stop after consumer error");
        assert_eq!(result.unwrap_err(), "stop scan");
        thread.join().unwrap();
    }

    #[test]
    fn concurrent_descriptor_scans_finish_with_backpressured_directory_results() {
        let temp = crate::test_support::tempdir().unwrap();
        for index in 0..16 {
            let directory = temp.path().join(format!("d{index:02}"));
            fs::create_dir(&directory).unwrap();
            for file in 0..1100 {
                fs::write(directory.join(format!("f{file:04}")), b"").unwrap();
            }
        }
        let root = Arc::new(Root::from_directory(File::open(temp.path()).unwrap()).unwrap());
        let (tx, rx) = mpsc::channel();
        let mut threads = Vec::new();
        for _ in 0..3 {
            let root = root.clone();
            let tx = tx.clone();
            threads.push(std::thread::spawn(move || {
                let mut count = 0;
                let mut warnings = Vec::new();
                let result = scan_descriptor(
                    root,
                    b"",
                    None,
                    false,
                    false,
                    &[],
                    false,
                    &mut |batch| {
                        count += batch.len();
                        std::thread::sleep(Duration::from_millis(2));
                        Ok(())
                    },
                    &mut |_| Ok(()),
                    &mut |warning| warnings.push(warning),
                );
                tx.send((result.map_err(|error| error.to_string()), count, warnings))
                    .unwrap();
            }));
        }
        drop(tx);
        for _ in 0..3 {
            let (result, count, warnings) = rx
                .recv_timeout(Duration::from_secs(20))
                .expect("parallel scans stalled under backpressure");
            result.unwrap();
            assert_eq!(count, 1 + 16 * 1101);
            assert!(warnings.is_empty(), "{warnings:?}");
        }
        for thread in threads {
            thread.join().unwrap();
        }
    }

    #[test]
    fn first_batch_deadline_flushes_while_producer_is_stalled() {
        let (tx, rx) = mpsc::sync_channel(BATCH);
        let (release_tx, release_rx) = mpsc::channel();
        let producer = std::thread::spawn(move || {
            tx.send(
                (1..FIRST_BATCH)
                    .map(|_| ScanEvent::Entry(entry()))
                    .collect(),
            )
            .unwrap();
            release_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("ready first batch was not flushed while producer stalled");
        });
        let mut batch = vec![entry()];
        let mut ignored_batch = Vec::new();
        let mut sizes = Vec::new();
        receive_scan(
            (&rx, &mut VecDeque::new()),
            BATCH,
            Instant::now(),
            &mut batch,
            &mut ignored_batch,
            &mut |entries| {
                sizes.push(entries.len());
                release_tx.send(()).unwrap();
                Ok(())
            },
            None,
            &mut |_| Ok(()),
            &mut |_| {},
        )
        .unwrap();
        producer.join().unwrap();
        assert_eq!(sizes, [FIRST_BATCH]);
        assert!(batch.is_empty());
        assert!(ignored_batch.is_empty());
    }

    #[test]
    fn fast_small_scan_reaches_eof_as_one_planning_batch() {
        let (tx, rx) = mpsc::sync_channel(BATCH / FIRST_BATCH);
        tx.send(
            (1..FIRST_BATCH)
                .map(|_| ScanEvent::Entry(entry()))
                .collect(),
        )
        .unwrap();
        tx.send(
            (FIRST_BATCH..2000)
                .map(|_| ScanEvent::Entry(entry()))
                .collect(),
        )
        .unwrap();
        drop(tx);

        let mut batch = vec![entry()];
        let mut ignored_batch = Vec::new();
        let mut sizes = Vec::new();
        receive_scan(
            (&rx, &mut VecDeque::new()),
            BATCH,
            Instant::now(),
            &mut batch,
            &mut ignored_batch,
            &mut |entries| {
                sizes.push(entries.len());
                Ok(())
            },
            None,
            &mut |_| Ok(()),
            &mut |_| {},
        )
        .unwrap();

        assert!(sizes.is_empty(), "fast EOF should not flush at 1,000");
        assert_eq!(batch.len(), 2000);
    }

    /// A chunk of `entries` entries, the first of them followed by a warning
    /// named `warning`.
    fn chunk(entries: usize, warning: &str) -> ScanChunk {
        let mut chunk = vec![
            ScanEvent::Entry(entry()),
            ScanEvent::Warning(ScanWarning {
                message: warning.into(),
                path: None,
                error: "".into(),
            }),
        ];
        chunk.extend((1..entries).map(|_| ScanEvent::Entry(entry())));
        chunk
    }

    /// With every chunk already there, batches after the first are shown as
    /// soon as they are complete, `AHEAD` at most being held, and are then
    /// given to the sink in the same order with the warnings in their places.
    #[test]
    fn later_batches_are_shown_while_earlier_ones_wait_and_arrive_in_order() {
        const BATCHES: usize = 7;
        let (tx, rx) = mpsc::sync_channel(BATCHES + 1);
        for index in 0..BATCHES {
            tx.send(chunk(BATCH, &format!("w{index}"))).unwrap();
        }
        // The last batch is partial.
        tx.send(chunk(10, "last")).unwrap();
        drop(tx);

        let events = std::cell::RefCell::new(Vec::new());
        let waiting = std::cell::Cell::new(0usize);
        let most = std::cell::Cell::new(0usize);
        let mut batch = Vec::new();
        let mut ignored_batch = Vec::new();
        receive_scan(
            (&rx, &mut VecDeque::new()),
            BATCH,
            Instant::now(),
            &mut batch,
            &mut ignored_batch,
            &mut |entries| {
                waiting.set(waiting.get().saturating_sub(1));
                events.borrow_mut().push(format!("take {}", entries.len()));
                Ok(())
            },
            Some(&mut |entries: &[Entry]| {
                waiting.set(waiting.get() + 1);
                most.set(most.get().max(waiting.get()));
                events.borrow_mut().push(format!("show {}", entries.len()));
            }),
            &mut |_| Ok(()),
            &mut |warning| events.borrow_mut().push(warning.message),
        )
        .unwrap();

        // The first batch is never shown: it is taken before any other is
        // read. The partial last one is shown, and left for the caller.
        let full = format!("{BATCH}");
        let expected: Vec<String> = [
            "w0", "take", // the first batch, by itself
            "show", "show", "show", "show", // batches 1 to 4 fill the limit
            "w1", "take", "show", // each batch taken makes room for one
            "w2", "take", "show", "w3", "take", "show 10", "w4", "take", "w5", "take", "w6",
            "take", "last",
        ]
        .iter()
        .map(|event| match *event {
            "take" | "show" => format!("{event} {full}"),
            other => other.to_string(),
        })
        .collect();
        assert_eq!(*events.borrow(), expected);
        assert_eq!(most.get(), AHEAD);
        assert_eq!(batch.len(), 10);
    }

    /// A scan that produces warnings faster than they are reported, and no
    /// further batch, holds a bounded number of them: it reports what it
    /// holds before it reads more.
    #[test]
    fn warnings_without_batches_are_not_read_ahead_without_bound() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        const CHUNKS: usize = 40;
        const QUEUED: usize = 2;
        let (tx, rx) = mpsc::sync_channel(QUEUED);
        let sent = Arc::new(AtomicUsize::new(0));
        let produced = sent.clone();
        let producer = std::thread::spawn(move || {
            tx.send(chunk(BATCH, "first")).unwrap();
            for _ in 0..CHUNKS {
                let warnings = (0..FIRST_BATCH)
                    .map(|_| {
                        ScanEvent::Warning(ScanWarning {
                            message: "later".into(),
                            path: None,
                            error: "".into(),
                        })
                    })
                    .collect();
                tx.send(warnings).unwrap();
                produced.fetch_add(FIRST_BATCH, Ordering::SeqCst);
            }
        });
        let mut reported = 0;
        let mut most_unreported = 0;
        let mut batch = Vec::new();
        let mut ignored_batch = Vec::new();
        receive_scan(
            (&rx, &mut VecDeque::new()),
            BATCH,
            Instant::now(),
            &mut batch,
            &mut ignored_batch,
            &mut |_| Ok(()),
            Some(&mut |_: &[Entry]| {}),
            &mut |_| Ok(()),
            &mut |warning| {
                if warning.message != "later" {
                    return;
                }
                // Slow at first, so that the producer gets ahead.
                if reported < 20 {
                    std::thread::sleep(Duration::from_millis(2));
                }
                reported += 1;
                most_unreported =
                    most_unreported.max(sent.load(Ordering::SeqCst).saturating_sub(reported));
            },
        )
        .unwrap();
        producer.join().unwrap();
        assert_eq!(reported, CHUNKS * FIRST_BATCH);
        // Held, plus the chunk that crossed the limit, plus what the
        // channel and the producer's own hand hold.
        let bound = HELD_NOTES + (QUEUED + 2) * FIRST_BATCH;
        assert!(
            most_unreported <= bound,
            "{most_unreported} warnings were read ahead of their report (bound {bound})"
        );
    }

    /// A batch is not held back for the ones after it: with the producer
    /// stalled, the only complete batch goes to the sink.
    #[test]
    fn a_complete_batch_does_not_wait_for_the_next_to_be_scanned() {
        let (tx, rx) = mpsc::sync_channel(4);
        let (release_tx, release_rx) = mpsc::channel();
        let producer = std::thread::spawn(move || {
            tx.send(chunk(BATCH, "first")).unwrap();
            tx.send(chunk(BATCH, "second")).unwrap();
            release_rx
                .recv_timeout(Duration::from_secs(10))
                .expect("the second batch waited for a third");
        });
        let mut taken = 0;
        let mut shown = 0;
        let mut batch = Vec::new();
        let mut ignored_batch = Vec::new();
        receive_scan(
            (&rx, &mut VecDeque::new()),
            BATCH,
            Instant::now(),
            &mut batch,
            &mut ignored_batch,
            &mut |_| {
                taken += 1;
                if taken == 2 {
                    release_tx.send(()).unwrap();
                }
                Ok(())
            },
            Some(&mut |_: &[Entry]| shown += 1),
            &mut |_| Ok(()),
            &mut |_| {},
        )
        .unwrap();
        producer.join().unwrap();
        assert_eq!((taken, shown), (2, 1));
    }

    #[test]
    fn batch_entries_defaults_to_production_batch_size() {
        assert_eq!(batch_entries(), BATCH);
        assert_eq!(Batching::Normal.batch(), BATCH);
        assert_eq!(Batching::Normal.chunk(), FIRST_BATCH);
    }
}
