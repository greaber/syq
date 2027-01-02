//! Work queue with largest-first file scheduling and range work-stealing.

use crate::proto::{Entry, Kind, Meta, MetadataOutcome, PathBytes, RegisteredPath};
use std::borrow::{Borrow, BorrowMut};
use std::cmp::Reverse;
use std::collections::{BTreeSet, BinaryHeap, HashMap, HashSet, VecDeque};
use std::ops::{Deref, DerefMut, Index, IndexMut};
use std::sync::atomic::{
    AtomicBool, AtomicU64, AtomicUsize,
    Ordering::{Acquire, Relaxed, Release},
};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

mod paths;
pub use paths::{JobPathSpellings, JobPaths, JobRoots};

pub(crate) use syq_tune::TuningWork;

#[derive(Clone, Debug)]
pub struct FileJob<D = Option<Entry>, S = FileJobData> {
    pub data: S,
    pub dst_entry: D,
}

impl<D, S: Borrow<FileJobData>> Deref for FileJob<D, S> {
    type Target = FileJobData;
    fn deref(&self) -> &Self::Target {
        self.data.borrow()
    }
}

impl<D, S: BorrowMut<FileJobData>> DerefMut for FileJob<D, S> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.data.borrow_mut()
    }
}

/// What a queued job keeps of its source file's scanned `Entry`: the fields
/// the copy of a regular file reads. A job is kept for every queued file,
/// and the rest are half of an `Entry`: its path, which `FileJobData::paths`
/// spells, and the link target, device number and access time that only
/// other kinds of entry, or the endpoint that scans, use. Only regular
/// files are queued, by planning and by a worker that copies one again.
#[derive(Clone, Debug)]
pub struct SourceFile {
    pub kind: Kind,
    pub size: u64,
    pub mtime: i64,
    pub mtime_nsec: u32,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// Device and inode, for detecting src==dst (same file / hardlink / alias).
    pub dev: u64,
    pub ino: u64,
    pub nlink: u64,
    pub ctime: i64,
    pub ctime_nsec: u32,
    pub inode_metadata: Option<Box<crate::inode_metadata::InodeMetadata>>,
}

impl SourceFile {
    pub(crate) fn fingerprint(&self) -> crate::proto::FileFingerprint {
        crate::proto::FileFingerprint {
            dev: self.dev,
            ino: self.ino,
            len: self.size,
            ctime: self.ctime,
            ctime_nsec: self.ctime_nsec,
        }
    }
}

impl From<Entry> for SourceFile {
    fn from(entry: Entry) -> Self {
        Self {
            kind: entry.kind,
            size: entry.size,
            mtime: entry.mtime,
            mtime_nsec: entry.mtime_nsec,
            mode: entry.mode,
            uid: entry.uid,
            gid: entry.gid,
            dev: entry.dev,
            ino: entry.ino,
            nlink: entry.nlink,
            ctime: entry.ctime,
            ctime_nsec: entry.ctime_nsec,
            inode_metadata: entry.inode_metadata,
        }
    }
}

/// A file as a scan found it: its `Entry`, or what a queued job keeps of
/// one, the `SourceFile` of its source or the `Destination` it replaces.
/// What decides a file's metadata, whether its source changed, how its
/// change is itemized and whether its source may be removed reads any of
/// them, without a copy of another made for it.
pub trait ScannedFile {
    fn kind(&self) -> Kind;
    fn size(&self) -> u64;
    fn mode(&self) -> u32;
    fn uid(&self) -> u32;
    fn gid(&self) -> u32;
    /// Modification time, in seconds and nanoseconds.
    fn mtime(&self) -> (i64, u32);
    /// Device, inode and change time.
    fn identity(&self) -> (u64, u64, i64, u32);
    /// How many names it has.
    fn nlink(&self) -> u64;
    /// A symlink's target.
    fn link(&self) -> Option<&[u8]>;
    /// A device's number.
    fn rdev(&self) -> u64;
    fn inode_metadata(&self) -> Option<&crate::inode_metadata::InodeMetadata>;
    fn meta(&self) -> Meta;
}

impl ScannedFile for Entry {
    fn kind(&self) -> Kind {
        self.kind
    }
    fn size(&self) -> u64 {
        self.size
    }
    fn mode(&self) -> u32 {
        self.mode
    }
    fn uid(&self) -> u32 {
        self.uid
    }
    fn gid(&self) -> u32 {
        self.gid
    }
    fn mtime(&self) -> (i64, u32) {
        (self.mtime, self.mtime_nsec)
    }
    fn identity(&self) -> (u64, u64, i64, u32) {
        (self.dev, self.ino, self.ctime, self.ctime_nsec)
    }
    fn nlink(&self) -> u64 {
        self.nlink
    }
    fn link(&self) -> Option<&[u8]> {
        self.link.as_deref()
    }
    fn rdev(&self) -> u64 {
        self.rdev
    }
    fn inode_metadata(&self) -> Option<&crate::inode_metadata::InodeMetadata> {
        self.inode_metadata.as_deref()
    }
    fn meta(&self) -> Meta {
        Entry::meta(self)
    }
}

impl ScannedFile for SourceFile {
    fn kind(&self) -> Kind {
        self.kind
    }
    fn size(&self) -> u64 {
        self.size
    }
    fn mode(&self) -> u32 {
        self.mode
    }
    fn uid(&self) -> u32 {
        self.uid
    }
    fn gid(&self) -> u32 {
        self.gid
    }
    fn mtime(&self) -> (i64, u32) {
        (self.mtime, self.mtime_nsec)
    }
    fn identity(&self) -> (u64, u64, i64, u32) {
        (self.dev, self.ino, self.ctime, self.ctime_nsec)
    }
    fn nlink(&self) -> u64 {
        self.nlink
    }
    // A regular file has neither.
    fn link(&self) -> Option<&[u8]> {
        None
    }
    fn rdev(&self) -> u64 {
        0
    }
    fn inode_metadata(&self) -> Option<&crate::inode_metadata::InodeMetadata> {
        self.inode_metadata.as_deref()
    }
    fn meta(&self) -> Meta {
        Meta {
            mode: self.mode,
            uid: self.uid,
            gid: self.gid,
            mtime: self.mtime,
            mtime_nsec: self.mtime_nsec,
            inode_metadata: self.inode_metadata.clone(),
        }
    }
}

impl SourceFile {
    /// The entry this was made from, as far as it is kept.
    pub fn to_entry(&self) -> Entry {
        Entry {
            path: PathBytes::new(),
            kind: self.kind,
            size: self.size,
            mtime: self.mtime,
            mtime_nsec: self.mtime_nsec,
            mode: self.mode,
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            dev: self.dev,
            ino: self.ino,
            nlink: self.nlink,
            ctime: self.ctime,
            ctime_nsec: self.ctime_nsec,
            link: None,
            atime: Default::default(),
            inode_metadata: self.inode_metadata.clone(),
        }
    }
}

/// What a queued job keeps of the entry found at its destination: all that
/// can be read of it. Left out are its path, which the job's `paths` spell,
/// and the access time the scanning endpoint reads for itself. The rest is
/// what a job keeps of a regular file (`SourceFile`), which nearly every
/// destination a file replaces is, and beside it the link target and
/// device number of a destination that has either.
#[derive(Clone, Debug)]
pub struct Destination {
    file: SourceFile,
    other: Option<Box<(Option<PathBytes>, u64)>>,
}

impl From<Entry> for Destination {
    fn from(mut entry: Entry) -> Self {
        let other = (entry.link.is_some() || entry.rdev != 0)
            .then(|| Box::new((entry.link.take(), entry.rdev)));
        Self {
            file: entry.into(),
            other,
        }
    }
}

impl ScannedFile for Destination {
    fn kind(&self) -> Kind {
        self.file.kind
    }
    fn size(&self) -> u64 {
        self.file.size
    }
    fn mode(&self) -> u32 {
        self.file.mode
    }
    fn uid(&self) -> u32 {
        self.file.uid
    }
    fn gid(&self) -> u32 {
        self.file.gid
    }
    fn mtime(&self) -> (i64, u32) {
        self.file.mtime()
    }
    fn identity(&self) -> (u64, u64, i64, u32) {
        self.file.identity()
    }
    fn nlink(&self) -> u64 {
        self.file.nlink
    }
    fn link(&self) -> Option<&[u8]> {
        self.other.as_ref().and_then(|other| other.0.as_deref())
    }
    fn rdev(&self) -> u64 {
        self.other.as_ref().map_or(0, |other| other.1)
    }
    fn inode_metadata(&self) -> Option<&crate::inode_metadata::InodeMetadata> {
        self.file.inode_metadata.as_deref()
    }
    fn meta(&self) -> Meta {
        self.file.meta()
    }
}

/// Which copy of the destination to compare against in bounded windows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RangeComparison {
    Off,
    Staged,
    Final,
}

impl RangeComparison {
    pub fn from_basis(final_basis: bool) -> Self {
        if final_basis {
            Self::Final
        } else {
            Self::Staged
        }
    }
}

#[derive(Clone, Debug)]
pub struct FileJobData {
    pub comparison: RangeComparison,
    /// The destination is known to differ from this source: a small one was
    /// compared with it, or a hard-link representative's source changed
    /// after its size and time were found to match. The copy writes it
    /// whole instead of comparing it again.
    pub compared: bool,
    /// Compare this file individually to resume an earlier partial or to
    /// write an in-place edit too large for the grouped reply.
    pub compare_per_file: bool,
    /// No earlier copy can have left a partial of this file, as the directory it
    /// goes into was not there, or was empty, when this copy began.
    pub no_partials: bool,
    /// The existing destination must be replaced even if its contents
    /// match: the receiver will not change its metadata in place
    /// (`fsops::vouch`). It is copied as a changed file is, with the old
    /// file at most a donor of blocks the source's hashes confirm.
    pub replace: bool,
    /// How many times a grouped patch of this file found its destination no
    /// longer met the patch's target condition, and the file was compared
    /// again.
    pub recompared: u16,
    /// The file's source and destination paths (`FileJobData::src` and
    /// the other accessors).
    pub paths: JobPaths,
    /// The source file as the scan found it.
    pub entry: SourceFile,
    /// Placement-root condition enforced by the receiver at publication.
    pub target_condition: crate::proto::TargetCondition,
    /// `target_condition` comes from the existing-file policy
    /// (`--if-exists=keep`, `--only-existing`): a destination the receiver
    /// finds does not meet it is kept and this file skipped, as one the
    /// scan found would have been (`Worker::kept_by_policy`). A placement's
    /// condition (`--as-new`) fails the file instead.
    pub policy_condition: bool,
    pub attempt: u32,
    /// Written directly to the final path (no partial + rename).
    pub inplace: bool,
    /// An earlier attempt wrote this file at its final name, but the
    /// source changed before the receiver could finish its metadata.
    pub wrote_in_place: bool,
    /// The receiver could not clone this small file (`NotCloned::ThisFile`),
    /// so the copy reads and sends it.
    pub not_cloned: bool,
    /// Under `--in-place=update`, why this existing file is replaced
    /// rather than updated in place, for the copy's summary.
    pub in_place_refusal: Option<crate::proto::ReplaceReason>,
    /// What the plan's scan found at `dst`, which the receiver chooses the
    /// file's mode from without looking. A retry over this copy's own output
    /// keeps it, so the output gets the mode the first attempt gave it.
    pub scanned: crate::proto::ScannedDestination,
}

impl FileJobData {
    pub fn src(&self) -> PathBytes {
        self.paths.src()
    }

    /// Descriptor-session authority corresponding to `src`. Source workers,
    /// and Linux destination workers using CopyLocal, claim its root during
    /// authenticated initialization and use it for content opens.
    pub fn source(&self) -> RegisteredPath {
        self.paths.source()
    }

    pub fn dst(&self) -> PathBytes {
        self.paths.dst()
    }

    /// The path as messages show it.
    pub fn rel(&self) -> &str {
        self.paths.rel()
    }

    /// Destination-root-relative path, used in machine-readable results.
    pub fn rel_bytes(&self) -> &[u8] {
        self.paths.rel_bytes()
    }

    /// --mapping: the entry's source path relative to the source base, kept
    /// so `--results` records round-trip as retry mapping entries.
    pub fn src_rel(&self) -> Option<&[u8]> {
        self.paths.src_rel()
    }

    /// Change some of the job's paths.
    #[cfg(test)]
    pub fn edit_paths(&mut self, edit: impl FnOnce(&mut JobPathSpellings)) {
        let mut spellings = self.paths.spellings();
        edit(&mut spellings);
        self.paths = JobPaths::new(&mut JobRoots::default(), spellings);
    }
}

/// Bytes of each job of a chunk in place on the destination (transferred
/// or matched). Every version of a job counts into the same counter, so a
/// worker holding an earlier version still records its progress.
type Progress = Arc<[AtomicU64]>;

/// Published slots never change. OnceLock permits appending jobs to a partial
/// chunk while workers hold earlier slots, without unsafe aliasing or chunk COW.
#[derive(Debug)]
pub struct JobChunk {
    slots: Vec<OnceLock<FileJobData>>,
    progress: Progress,
}

/// A job changed since it was planned. Retry versions are sparse and own
/// their data independently of the original chunk, sharing only its progress.
#[derive(Clone, Debug)]
pub struct RetryVersion {
    data: FileJobData,
    progress: Progress,
    slot: usize,
}

// Snapshots retain a chunk or a private retry version, preserving worker
// views while metadata changes.
#[derive(Clone, Debug)]
pub enum SnapshotData {
    Shared(Arc<RetryVersion>),
    Chunk { chunk: Arc<JobChunk>, slot: usize },
}

impl SnapshotData {
    /// A job outside the scheduler's chunks, for tests of worker code.
    #[cfg(test)]
    pub fn detached(data: FileJobData) -> Self {
        Self::Shared(Arc::new(RetryVersion {
            data,
            progress: Arc::new([AtomicU64::new(0)]),
            slot: 0,
        }))
    }

    /// Bytes of this file in place on the destination (transferred or matched).
    pub fn done(&self) -> &AtomicU64 {
        match self {
            Self::Shared(retry) => &retry.progress[retry.slot],
            Self::Chunk { chunk, slot } => &chunk.progress[*slot],
        }
    }
}

impl Borrow<FileJobData> for SnapshotData {
    fn borrow(&self) -> &FileJobData {
        match self {
            Self::Shared(retry) => &retry.data,
            Self::Chunk { chunk, slot } => chunk.slots[*slot].get().unwrap(),
        }
    }
}

pub type WorkerJob = FileJob<Option<Arc<Destination>>, SnapshotData>;

impl<D> FileJob<D, SnapshotData> {
    /// Bytes of this file in place on the destination (transferred or matched).
    pub fn done(&self) -> &AtomicU64 {
        self.data.done()
    }
}

const JOBS_PER_CHUNK: usize = 1024;

#[derive(Default)]
pub struct Jobs {
    /// Keep the full plan size for SSH scheduling after releasing jobs.
    retired_files: usize,
    retired_bytes: u64,
    chunks: Vec<Arc<JobChunk>>,
    destinations: Vec<Option<Arc<Destination>>>,
    retries: HashMap<usize, Arc<RetryVersion>>,
    /// How many of the first `named` jobs were planned to replace each
    /// multiply linked destination file, by device and inode. Counted only
    /// when first asked, then extended over the jobs planned since.
    destination_names: HashMap<(u64, u64), u32>,
    named: usize,
    /// One bit for each job a worker has asked the destination to prepare
    /// (`first_preparation`).
    prepared: Vec<u64>,
    /// How many attempts at a job have left nothing beside its destination, if that
    /// is known (`only_compared`, `only_in_place`).
    left_nothing: HashMap<usize, u32>,
    /// One bit for each job whose first preparation found partials earlier
    /// copies left for it (`found_earlier_partials`).
    earlier_partials: Vec<u64>,
    /// One bit for each destination checked in a group that needs
    /// whole-file repair on the first attempt.
    failed_digests: Vec<u64>,
    /// One bit for each job that has no snapshot file to link
    /// (`looked_up_snapshot`).
    snapshots_looked_up: Vec<u64>,
    /// One bit for each job whose snapshot file changed before its link
    /// (`snapshot_changed`).
    snapshots_changed: Vec<u64>,
    /// One bit for each job of which a snapshot has an older version
    /// (`found_older_snapshot`).
    snapshots_older: Vec<u64>,
}

/// Set the bit for job `idx`, and return whether it was clear.
fn mark(bits: &mut Vec<u64>, idx: usize) -> bool {
    let (word, bit) = (idx / 64, 1u64 << (idx % 64));
    if word >= bits.len() {
        bits.resize(word + 1, 0);
    }
    let clear = bits[word] & bit == 0;
    bits[word] |= bit;
    clear
}

fn is_marked(bits: &[u64], idx: usize) -> bool {
    bits.get(idx / 64)
        .is_some_and(|word| word & (1u64 << (idx % 64)) != 0)
}

/// The device and inode of a destination file other names may share.
fn linked_identity(entry: &Destination) -> Option<(u64, u64)> {
    let file = &entry.file;
    (file.kind == Kind::File && file.nlink > 1).then_some((file.dev, file.ino))
}

/// A borrowed current version also identifies the owner needed by snapshots.
enum CurrentJob<'a> {
    Retry(&'a Arc<RetryVersion>),
    Chunk(&'a Arc<JobChunk>, usize),
}

impl<'a> CurrentJob<'a> {
    fn data(self) -> &'a FileJobData {
        match self {
            Self::Retry(retry) => &retry.data,
            Self::Chunk(chunk, slot) => chunk.slots[slot].get().unwrap(),
        }
    }

    fn snapshot(self) -> SnapshotData {
        match self {
            Self::Retry(retry) => SnapshotData::Shared(retry.clone()),
            Self::Chunk(chunk, slot) => SnapshotData::Chunk {
                chunk: chunk.clone(),
                slot,
            },
        }
    }
}

impl Jobs {
    fn locate(idx: usize) -> (usize, usize) {
        (idx / JOBS_PER_CHUNK, idx % JOBS_PER_CHUNK)
    }

    fn current(&self, idx: usize) -> CurrentJob<'_> {
        match self.retries.get(&idx) {
            Some(retry) => CurrentJob::Retry(retry),
            None => {
                let (chunk, slot) = Self::locate(idx);
                CurrentJob::Chunk(&self.chunks[chunk], slot)
            }
        }
    }

    fn push(&mut self, job: FileJob) {
        let (chunk, slot) = Self::locate(self.destinations.len());
        if slot == 0 {
            self.chunks.push(Arc::new(JobChunk {
                slots: (0..JOBS_PER_CHUNK).map(|_| OnceLock::new()).collect(),
                progress: (0..JOBS_PER_CHUNK).map(|_| AtomicU64::new(0)).collect(),
            }));
        }
        self.chunks[chunk].slots[slot]
            .set(job.data)
            .expect("job slot published twice");
        self.destinations
            .push(job.dst_entry.map(|entry| Arc::new(entry.into())));
    }

    fn get_mut(&mut self, idx: usize) -> &mut FileJobData {
        // Only a changed job acquires a private allocation. Existing worker
        // snapshots retain their previous version, including across retries.
        let (chunk, slot) = Self::locate(idx);
        let chunk = &self.chunks[chunk];
        &mut Arc::make_mut(self.retries.entry(idx).or_insert_with(|| {
            Arc::new(RetryVersion {
                data: chunk.slots[slot].get().unwrap().clone(),
                progress: chunk.progress.clone(),
                slot,
            })
        }))
        .data
    }

    pub fn len(&self) -> usize {
        self.destinations.len()
    }

    /// Bytes of job `idx` in place on the destination (transferred or matched).
    pub fn done(&self, idx: usize) -> &AtomicU64 {
        let (chunk, slot) = Self::locate(idx);
        &self.chunks[chunk].progress[slot]
    }

    /// Record that job `idx` is being prepared at the destination, and
    /// whether this is its first preparation. A preparation repeated after
    /// a dropped connection or a source change can find the partial file an
    /// earlier one made.
    pub fn first_preparation(&mut self, idx: usize) -> bool {
        mark(&mut self.prepared, idx)
    }

    /// An attempt at job `idx` ends with its comparison, if it has prepared nothing
    /// before.
    pub fn only_compared(&mut self, idx: usize) {
        if !is_marked(&self.prepared, idx) {
            *self.left_nothing.entry(idx).or_default() += 1;
        }
    }

    /// Job `idx` can only have written to its destination itself so far, and now
    /// replaces that. The next preparation is the first one for a file beside it.
    pub fn only_in_place(&mut self, idx: usize) {
        let attempt = self[idx].attempt;
        if attempt > 0 {
            self.left_nothing.insert(idx, attempt);
        }
        if let Some(word) = self.prepared.get_mut(idx / 64) {
            *word &= !(1u64 << (idx % 64));
        }
    }

    /// Whether an attempt at job `idx` before this one can have left something beside
    /// the destination.
    pub fn may_have_staged(&self, idx: usize, attempt: u32) -> bool {
        attempt > self.left_nothing.get(&idx).copied().unwrap_or(0)
    }

    /// Record that job `idx`'s first preparation found partials earlier
    /// copies left for it.
    pub fn found_earlier_partials(&mut self, idx: usize) {
        mark(&mut self.earlier_partials, idx);
    }

    /// Whether job `idx`'s first preparation found partials earlier copies
    /// left for it.
    pub fn has_earlier_partials(&self, idx: usize) -> bool {
        is_marked(&self.earlier_partials, idx)
    }

    pub fn failed_digest(&mut self, idx: usize) {
        mark(&mut self.failed_digests, idx);
    }

    /// A grouped check saves the per-file check for this attempt only.
    /// If the source changes, the next attempt checks for itself.
    pub fn needs_digest_repair(&self, idx: usize) -> bool {
        is_marked(&self.failed_digests, idx) && self[idx].attempt == 0
    }

    /// Record that job `idx` has no snapshot file to link: none matched, or
    /// the one chosen could not be linked. The file is then copied, also
    /// after a lost connection. Only a source that changes meanwhile is
    /// looked up again.
    pub fn looked_up_snapshot(&mut self, idx: usize) {
        mark(&mut self.snapshots_looked_up, idx);
    }

    pub fn has_looked_up_snapshot(&self, idx: usize) -> bool {
        is_marked(&self.snapshots_looked_up, idx)
    }

    /// The snapshot file held for job `idx` changed before it was linked.
    /// Whichever worker looks again compares the contents then.
    pub fn snapshot_changed(&mut self, idx: usize) {
        mark(&mut self.snapshots_changed, idx);
    }

    /// An earlier snapshot has a file of job `idx`'s name, which was not linked
    /// but can give the copy its blocks.
    pub fn found_older_snapshot(&mut self, idx: usize) {
        mark(&mut self.snapshots_older, idx);
    }

    pub fn has_older_snapshot(&self, idx: usize) -> bool {
        is_marked(&self.snapshots_older, idx)
    }

    pub fn has_changed_snapshot(&self, idx: usize) -> bool {
        is_marked(&self.snapshots_changed, idx)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn iter(&self) -> impl Iterator<Item = &FileJobData> {
        (0..self.len()).map(|idx| &self[idx])
    }

    pub fn snapshot(&self, idx: usize) -> WorkerJob {
        FileJob {
            data: self.current(idx).snapshot(),
            dst_entry: self.destinations[idx].clone(),
        }
    }

    pub fn destination(&self, idx: usize) -> Option<&Destination> {
        self.destinations[idx].as_deref()
    }

    pub fn set_destination(&mut self, idx: usize, entry: Entry) {
        // A name still counts toward the file it was planned to replace.
        if self.destinations[idx]
            .as_deref()
            .and_then(linked_identity)
            .is_some()
        {
            self.name_destinations(idx + 1);
        }
        self.destinations[idx] = Some(Arc::new(entry.into()));
    }

    /// What an earlier attempt at job `idx` had written is gone again.
    pub fn forget_destination(&mut self, idx: usize) {
        self.destinations[idx] = None;
    }

    /// How many jobs of this copy were planned to replace the file planned
    /// as `idx`'s destination, `idx` among them.
    pub fn destination_names(&mut self, idx: usize) -> u32 {
        self.name_destinations(self.len());
        self.destinations[idx]
            .as_deref()
            .and_then(linked_identity)
            .and_then(|identity| self.destination_names.get(&identity).copied())
            .unwrap_or(1)
    }

    /// Count the destinations of the jobs before `end` not yet counted.
    fn name_destinations(&mut self, end: usize) {
        if end <= self.named {
            return;
        }
        for entry in self.destinations[self.named..end].iter().flatten() {
            if let Some(identity) = linked_identity(entry) {
                *self.destination_names.entry(identity).or_default() += 1;
            }
        }
        self.named = end;
    }

    pub fn multiple_files(&self) -> bool {
        self.retired_files != 0 || self.len() > 1
    }

    pub fn planned_size(&self) -> (usize, u64) {
        let bytes = self.iter().fold(self.retired_bytes, |total, job| {
            total.saturating_add(job.entry.size)
        });
        (self.retired_files.saturating_add(self.len()), bytes)
    }

    /// Keep the counts used to bound retries for multiply linked targets.
    /// No representative or worker may still refer to the old indices.
    fn recycle(&mut self) {
        self.name_destinations(self.len());
        let (retired_files, retired_bytes) = self.planned_size();
        *self = Self {
            retired_files,
            retired_bytes,
            destination_names: std::mem::take(&mut self.destination_names),
            ..Self::default()
        };
    }

    fn release(&mut self) {
        *self = Self::default();
    }
}

impl Index<usize> for Jobs {
    type Output = FileJobData;
    fn index(&self, idx: usize) -> &Self::Output {
        self.current(idx).data()
    }
}

impl IndexMut<usize> for Jobs {
    fn index_mut(&mut self, idx: usize) -> &mut Self::Output {
        self.get_mut(idx)
    }
}

pub struct RangeState {
    pub idx: usize,
    /// Next offset to claim for reading. Only ever moves forward.
    pub pos: u64,
    /// Exclusive end; a stealer may move it down (never below `pos`).
    pub end: u64,
    /// Ordinary requests can expose smaller suffixes after observing slow
    /// service. Comparison windows retain the scheduler's hash alignment.
    pub split: Option<RangeSplit>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RangeSplit {
    pub block: u64,
    pub minimum: u64,
}

pub type RangeHandle = Arc<Mutex<RangeState>>;

struct FastGroup {
    files: std::ops::Range<usize>,
    bytes: u64,
}

pub struct FastBatchState {
    files: Vec<(u64, usize)>,
    groups: VecDeque<FastGroup>,
    owned: Vec<bool>,
}

impl FastBatchState {
    /// Claim immediately before issuing the source request. Once claimed, a
    /// group cannot be stolen, even while its read or write is outstanding.
    pub fn claim(&mut self, max_files: usize, max_bytes: u64) -> Option<std::ops::Range<usize>> {
        let group = self.groups.front_mut()?;
        let start = group.files.start;
        let mut end = start;
        let mut bytes = 0u64;
        // One whole file must make progress even if it exceeds the time
        // estimate. Unclaimed siblings remain visible and stealable.
        while end < group.files.end {
            let size = self.files[end].0;
            if end > start && (end - start >= max_files || bytes.saturating_add(size) > max_bytes) {
                break;
            }
            bytes += size;
            end += 1;
        }
        group.bytes -= bytes;
        group.files.start = end;
        if group.files.is_empty() {
            self.groups.pop_front();
        }
        Some(start..end)
    }
}

pub type FastBatchHandle = Arc<Mutex<FastBatchState>>;

pub enum Item {
    File(usize),
    Range(RangeHandle),
    Finish {
        idx: usize,
        /// A matched file already has its metadata. Keep the outcome
        /// across retries of its source check.
        matched: Option<MetadataOutcome>,
    },
    /// A streamed patch the worker that compared its file left for any
    /// worker to stream.
    Patch(Box<SharedPatch>),
    Exit,
}

/// A patch of a file of which more differs than one patch carries, whose
/// comparison is done: its data is streamed from the source by whichever
/// worker takes it (`transfer::small_compare`).
pub struct SharedPatch {
    pub idx: usize,
    /// The file as it was compared.
    pub job: WorkerJob,
    /// The patch, without data, and the new and reused bytes it publishes.
    pub patch: crate::proto::SmallPatch,
    pub sent: u64,
    pub reused: u64,
    /// The comparison batch that compared the file
    /// (`Request::PatchBegin::compared_in`), unique in this process.
    pub compared_in: u64,
}

/// Cancellation status and an optional immediately issuable same-file range.
pub enum RangeWork {
    Cancelled,
    Ready(Option<RangeHandle>),
}

/// A queued range: its file, offsets, and the split policy it had when it
/// was in flight, so that the worker claiming it starts from it.
type QueuedRange = (usize, u64, u64, Option<RangeSplit>);

/// Keep one global maximum per file. The file index supports both largest-first
/// scheduling and short same-file claims without storing every range twice.
#[derive(Default)]
struct RangeQueue {
    largest: BTreeSet<(u64, usize, u64)>,
    by_file: HashMap<usize, BTreeSet<(u64, u64)>>,
    /// Split policies of queued ranges that had one, by file and offset.
    splits: HashMap<(usize, u64), RangeSplit>,
    len: usize,
    bytes: u64,
}

impl RangeQueue {
    fn push(&mut self, (idx, off, end): (usize, u64, u64), split: Option<RangeSplit>) {
        self.extend(idx, &[(off, end)]);
        if let Some(split) = split {
            self.splits.insert((idx, off), split);
        }
    }

    /// Publish a file's newly compared ranges with one global maximum update.
    /// Preserve the existing offset order for both large and short claims.
    fn extend(&mut self, idx: usize, ranges: &[(u64, u64)]) {
        if ranges.is_empty() {
            return;
        }
        let file = self.by_file.entry(idx).or_default();
        let previous = file.last().copied();
        for &(off, end) in ranges {
            assert!(file.insert((end - off, off)));
            self.bytes += end - off;
        }
        let maximum = file.last().copied();
        if previous != maximum {
            if let Some((len, off)) = previous {
                assert!(self.largest.remove(&(len, idx, off)));
            }
            let (len, off) = maximum.expect("inserted ranges");
            assert!(self.largest.insert((len, idx, off)));
        }
        self.len += ranges.len();
    }

    fn remove(&mut self, len: u64, idx: usize, off: u64) -> QueuedRange {
        let file = self.by_file.get_mut(&idx).expect("queued file");
        let was_maximum = file.last() == Some(&(len, off));
        assert!(file.remove(&(len, off)));
        if was_maximum {
            assert!(self.largest.remove(&(len, idx, off)));
            if let Some(&(next_len, next_off)) = file.last() {
                assert!(self.largest.insert((next_len, idx, next_off)));
            }
        }
        if file.is_empty() {
            self.by_file.remove(&idx);
        }
        self.len -= 1;
        self.bytes -= len;
        (idx, off, off + len, self.splits.remove(&(idx, off)))
    }

    fn pop(&mut self) -> Option<QueuedRange> {
        let &(len, idx, off) = self.largest.last()?;
        Some(self.remove(len, idx, off))
    }

    fn pop_for(&mut self, idx: usize) -> Option<QueuedRange> {
        let &(len, off) = self.by_file.get(&idx)?.last()?;
        Some(self.remove(len, idx, off))
    }

    fn take_short(&mut self, idx: usize, max_size: u64) -> Option<QueuedRange> {
        let &(len, off) = self.by_file.get(&idx)?.first()?;
        (len <= max_size).then(|| self.remove(len, idx, off))
    }

    fn len(&self) -> usize {
        self.len
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[cfg(test)]
    fn iter(&self) -> impl Iterator<Item = (usize, u64, u64)> + '_ {
        self.by_file
            .iter()
            .flat_map(|(&idx, ranges)| ranges.iter().map(move |&(len, off)| (idx, off, off + len)))
    }

    #[cfg(test)]
    fn contains(&self, &(idx, off, end): &(usize, u64, u64)) -> bool {
        self.by_file
            .get(&idx)
            .is_some_and(|ranges| ranges.contains(&(end - off, off)))
    }
}

/// Tie-break equal-sized files by spreading out their planning indices.
/// Scans usually group neighboring files by directory; taking those neighbors
/// together makes workers contend on the same directory's create/rename locks.
/// Bit reversal interleaves distant parts of that order without extra queue
/// storage or changing the jobs' stable indices. File size remains primary.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct FileOrder(usize);

impl FileOrder {
    fn new(idx: usize) -> Self {
        Self(idx.reverse_bits())
    }

    fn index(self) -> usize {
        self.0.reverse_bits()
    }
}

/// A file in the queue of its directory: the largest first, unless it is to
/// be taken in planning order (`Sched::keep_small_files_in_order`).
#[derive(Clone, Copy, Eq, PartialEq)]
struct Queued {
    /// With `IN_ORDER`, which no size reaches.
    size: u64,
    idx: usize,
}

impl Queued {
    const IN_ORDER: u64 = 1 << 63;

    fn size(&self) -> u64 {
        self.size & !Self::IN_ORDER
    }

    fn item(&self) -> (u64, Reverse<FileOrder>) {
        (self.size(), Reverse(FileOrder::new(self.idx)))
    }
}

impl Ord for Queued {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        let priority = |it: &Self| match it.size & Self::IN_ORDER {
            0 => (it.size, Reverse(it.idx.reverse_bits())),
            _ => (0, Reverse(it.idx)),
        };
        priority(self).cmp(&priority(other))
    }
}

impl PartialOrd for Queued {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// The place of a directory in the queue: workers take files from the one
/// with the greatest rank, and among equals from the one with the largest
/// file.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct Place {
    rank: u64,
    head: (u64, Reverse<FileOrder>),
}

impl Place {
    /// Files too large for a batch go before all others.
    const LARGE: u64 = u64::MAX;

    /// Small files go by how few workers their directory has, and then by how
    /// many files it has left, as the one with the most takes longest.
    fn small(workers: usize, left: usize) -> u64 {
        let fewest = (1 << 31) - workers as u64;
        fewest << 32 | (left as u64).min(u64::from(u32::MAX))
    }
}

/// How workers share the directories of a destination where every change
/// waits a round trip (`Sched::spread_over_directories`). Changes to one
/// directory are made one after another, so workers beyond those that keep
/// it busy only stand in line, while other directories have none.
struct Spread {
    /// The largest file that is copied in a batch.
    batched: u64,
    /// The workers that copy batches, by the file that each took first.
    inside: HashMap<usize, Inside>,
    /// How many have entered a directory so far.
    entries: u64,
    /// Time that requests took, without that in line for their directories,
    /// the part of it for which they held one, and their files. Older ones
    /// count less. Nothing is known while nothing was held.
    busy: Duration,
    held: Duration,
    files: f64,
    /// Directories can still come for the workers that wait.
    planning: bool,
    /// The workers for one directory, from all this.
    most: usize,
    /// The files that a worker takes at a time, where it can by itself keep
    /// a directory busy for most of the time.
    batch: Option<usize>,
}

/// A worker that copies a batch of files of a directory.
struct Inside {
    directory: usize,
    /// Which entry this is. A worker can hand its file back and still be
    /// inside when the next one takes it, which is then the one that counts.
    entry: u64,
    /// It took only a few files, and soon comes back for more.
    small: bool,
}

impl Spread {
    /// A batch of small files holds its directory for about this long, so
    /// that other workers soon get their turn there.
    const BATCH: Duration = Duration::from_millis(16);
    /// The workers for one directory while nothing is known but that the
    /// source is read in no time.
    const AT_FIRST: usize = 8;
    /// With so many workers for a directory, the receiver can stage the files
    /// of new requests apart (`fsops::small_batch`).
    const APART: usize = 4;

    fn workers_in(&self, directory: usize) -> usize {
        let inside = self.inside.values();
        inside
            .filter(|inside| inside.directory == directory)
            .count()
    }

    fn note(&mut self, files: usize, busy: Duration, held: Duration) {
        self.busy = self.busy * 7 / 8 + busy;
        self.held = self.held * 7 / 8 + held;
        self.files = self.files * 0.875 + files as f64;
        self.count();
    }

    /// While a worker reads, writes and closes files, others can hold its
    /// directory. While directories still come, leave the workers that
    /// overlap only a little for those. Afterwards they have nothing better to
    /// do: let in several at first, or any number if they may wait for the
    /// source, and more than would do if all took turns perfectly once that
    /// number is known.
    fn count(&mut self) {
        let (busy, held) = (self.busy.as_secs_f64(), self.held.as_secs_f64());
        // Holding a directory is part of the time, but clocks can say less.
        let needed = if self.held.is_zero() {
            f64::INFINITY
        } else {
            (busy / held).max(1.0)
        };
        self.most = if self.planning {
            needed as usize
        } else if self.files == 0.0 {
            if self.held.is_zero() {
                usize::MAX
            } else {
                Self::AT_FIRST
            }
        } else {
            (3.0 * needed).ceil() as usize
        };
        let batch = Self::BATCH.as_secs_f64() * self.files / held;
        self.batch = (needed < 1.5).then_some((batch as usize).clamp(8, 64));
    }

    /// The files of a request to `directory`. If the receiver stages those
    /// `apart`, it creates a directory for each request, which pays for more
    /// of them. It may as long as enough workers fill the same directory.
    fn batch_in(&self, directory: usize, apart: bool) -> Option<usize> {
        if apart && self.workers_in(directory) >= Self::APART {
            return Some(self.batch.unwrap_or(16).max(16));
        }
        self.batch
    }
}

/// Keep largest-first selection between directories, while allowing a small
/// file batch to consume siblings from its first file's directory. Each file
/// appears in one heap; only directory heads are in the global ordered set.
#[derive(Default)]
struct FileQueue {
    places: BTreeSet<(Place, usize)>,
    directories: HashMap<PathBytes, usize>,
    groups: Vec<BinaryHeap<Queued>>,
    /// How many files each directory has had.
    registered: Vec<u32>,
    group_of: Vec<usize>,
    /// Files up to this size are taken in planning order within a directory.
    in_order: Option<u64>,
    spread: Option<Spread>,
    count: usize,
    bytes: u64,
}

impl FileQueue {
    fn register(&mut self, idx: usize, destination: &[u8]) {
        let end = destination.iter().rposition(|&b| b == b'/').unwrap_or(0);
        let parent = &destination[..end];
        let group = match self.directories.get(parent) {
            Some(&group) => group,
            None => {
                let group = self.groups.len();
                self.groups.push(BinaryHeap::new());
                self.registered.push(0);
                self.directories.insert(parent.to_vec(), group);
                group
            }
        };
        self.group_of.resize(self.group_of.len().max(idx + 1), 0);
        self.group_of[idx] = group;
        self.change(group, |queue| queue.registered[group] += 1);
    }

    fn place(&self, group: usize) -> Option<Place> {
        let files = &self.groups[group];
        let first = files.peek()?;
        let head = if first.size & Queued::IN_ORDER == 0 {
            first.item()
        } else {
            // The scattered indices of other files spread workers evenly over
            // directories. For these, take equal parts of every directory.
            let all = u64::from(self.registered[group]).max(1);
            let taken = all.saturating_sub(files.len() as u64);
            let part = (taken << 32) / all;
            let scattered = (group as u32).reverse_bits();
            let order = FileOrder((part << 32) as usize | scattered as usize);
            (0, Reverse(order))
        };
        // Without a `Spread` all are equal.
        let rank = self.spread.as_ref().map_or(0, |spread| {
            if head.0 > spread.batched {
                Place::LARGE
            } else {
                Place::small(spread.workers_in(group), files.len())
            }
        });
        Some(Place { rank, head })
    }

    /// Change what decides the place of one directory in the queue.
    fn change<T>(&mut self, group: usize, change: impl FnOnce(&mut Self) -> T) -> T {
        let before = self.place(group);
        let changed = change(self);
        let after = self.place(group);
        // Most siblings do not change their directory's global priority.
        if before != after {
            if let Some(before) = before {
                self.places.remove(&(before, group));
            }
            if let Some(after) = after {
                self.places.insert((after, group));
            }
        }
        changed
    }

    fn push(&mut self, item: (u64, Reverse<FileOrder>)) {
        let group = self.group_of[item.1 .0.index()];
        let in_order = self.in_order.is_some_and(|limit| item.0 <= limit);
        let queued = Queued {
            size: item.0 | if in_order { Queued::IN_ORDER } else { 0 },
            idx: item.1 .0.index(),
        };
        self.change(group, |queue| queue.groups[group].push(queued));
        self.bytes += item.0;
        self.count += 1;
    }

    fn pop_group(&mut self, group: usize) -> Option<(u64, Reverse<FileOrder>)> {
        let item = self
            .change(group, |queue| queue.groups[group].pop())?
            .item();
        self.bytes -= item.0;
        self.count -= 1;
        Some(item)
    }

    /// Count a worker that took `idx` in its directory, if the file can be
    /// copied in a batch.
    fn enter(&mut self, idx: usize, size: u64) {
        let directory = self.group_of[idx];
        let counts = |spread: &Spread| size <= spread.batched;
        if self.spread.as_ref().is_some_and(counts) {
            self.change(directory, |queue| {
                let spread = queue.spread.as_mut().expect("checked above");
                spread.entries += 1;
                let inside = Inside {
                    directory,
                    entry: spread.entries,
                    small: false,
                };
                spread.inside.insert(idx, inside);
            });
        }
    }

    /// The worker that took `idx` left its directory, unless another has
    /// taken the file since `entry`.
    fn leave(&mut self, idx: usize, entry: Option<u64>) {
        let inside = self.spread.as_ref().and_then(|s| s.inside.get(&idx));
        let Some(directory) = inside
            .filter(|inside| entry.is_none_or(|entry| entry == inside.entry))
            .map(|inside| inside.directory)
        else {
            return;
        };
        self.change(directory, |queue| {
            let spread = queue.spread.as_mut().expect("checked above");
            spread.inside.remove(&idx);
        });
    }

    /// Whether the directory `group` has all the workers it can use.
    fn is_full(&self, group: usize) -> bool {
        let full = |spread: &Spread| spread.workers_in(group) >= spread.most;
        self.spread.as_ref().is_some_and(full)
    }

    /// The directory to take files from next, unless every one that has any
    /// is full.
    fn next_group(&self) -> Option<usize> {
        let &(_, group) = self.places.last()?;
        (self.next_is_large() || !self.is_full(group)).then_some(group)
    }

    fn next_is_large(&self) -> bool {
        (self.places.last()).is_some_and(|(place, _)| place.rank == Place::LARGE)
    }

    fn pop(&mut self) -> Option<(u64, Reverse<FileOrder>)> {
        self.pop_group(self.next_group()?)
    }

    fn peek(&self) -> Option<&(u64, Reverse<FileOrder>)> {
        self.places.last().map(|(place, _)| &place.head)
    }

    fn len(&self) -> usize {
        self.count
    }
    fn is_empty(&self) -> bool {
        self.count == 0
    }

    #[cfg(test)]
    fn push_test(&mut self, item: (u64, Reverse<FileOrder>)) {
        self.register(item.1 .0.index(), b"fixture");
        self.push(item);
    }
}

pub struct DonorReservation(Arc<Sched>, (u64, u64));

impl Drop for DonorReservation {
    fn drop(&mut self) {
        self.0.inner.lock().unwrap().snapshot_donors.remove(&self.1);
        self.0.donor_cv.notify_all();
    }
}

/// Keeps the copy unfinished until a publication's source recheck and
/// finalization finish or requeue. A `large` file also stays visible to
/// mixed-tree large-work tracking.
pub struct PublicationGuard {
    sched: Arc<Sched>,
    large: bool,
}

/// A worker that can hold claims (`Sched::works`), except while it is parked.
pub struct Works {
    sched: Arc<Sched>,
    parked: bool,
}

impl Works {
    pub fn park(&mut self) {
        self.parked = true;
        self.stop(self.sched.inner.lock().unwrap());
    }

    pub fn unpark(&mut self) {
        self.sched.inner.lock().unwrap().working += 1;
        self.parked = false;
    }

    fn stop(&self, mut inner: MutexGuard<'_, Inner>) {
        inner.working -= 1;
        if !inner.is_stuck() {
            return;
        }
        if inner.waiting_workers > 0 {
            // Let one of them notice it.
            self.sched.cv.notify_one();
        } else {
            self.sched.give_up(inner);
        }
    }
}

impl Drop for Works {
    fn drop(&mut self) {
        // A worker that panics ends the copy. Until it has, it counts, so that nobody takes
        // the copy for a stuck one.
        if self.parked || std::thread::panicking() {
            return;
        }
        if let Ok(inner) = self.sched.inner.lock() {
            self.stop(inner);
        }
    }
}

/// Work that was never finished, by kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeftOver {
    /// What no worker had taken.
    pub queued: usize,
    pub files: usize,
    pub ranges: usize,
    pub publications: usize,
    pub patches: usize,
    /// How many workers waited for it.
    pub workers: usize,
}

impl LeftOver {
    fn is_claimed(&self) -> bool {
        self.files + self.ranges + self.publications + self.patches > 0
    }
}

impl Drop for PublicationGuard {
    fn drop(&mut self) {
        let g = self.sched.inner.lock();
        let mut g = g.unwrap_or_else(PoisonError::into_inner);
        g.publishing -= 1;
        if self.large {
            g.large_publishing -= 1;
            self.sched.note_if_small_only(&mut g);
        }
        if g.finished() {
            self.sched.tune_cv.notify_one();
        }
        if g.connecting > 0 {
            self.sched.file_work_cv.notify_all();
        }
        self.sched.wake_takers(g, 0);
    }
}

/// When workers that wait for planning to find file work may connect.
enum EarlyConnection {
    /// As soon as there is some.
    Open,
    /// After `patience`, or once there is more than these files and bytes.
    Hold {
        patience: Duration,
        files: usize,
        bytes: u64,
    },
    /// The whole plan goes over the control connection.
    Control,
}

impl EarlyConnection {
    /// Let workers connect if a held plan has no room for this much more.
    /// Returns whether it did.
    fn outgrown_by(&mut self, more_files: usize, more_bytes: u64) -> bool {
        let outgrown = matches!(self, Self::Hold { files, bytes, .. }
            if more_files > *files || more_bytes > *bytes);
        if outgrown {
            *self = Self::Open;
        }
        outgrown
    }
}

struct Inner {
    snapshot_donors: HashSet<(u64, u64)>,
    /// Workers that could hold a claim, unless they wait in `take` (`works`).
    working: usize,
    /// Workers that can still use a job index between queue operations.
    users: usize,
    files: FileQueue,
    ranges: RangeQueue,
    finishes: Vec<(usize, Option<MetadataOutcome>)>,
    /// Claimed publications remain live until completed or returned to the queue.
    finishing: usize,
    /// Files being put in place, after which they are done or queued again.
    publishing: usize,
    /// Workers that wait for that before they connect.
    connecting: usize,
    /// Ordinary publications of files larger than `small_file_limit` in flight.
    large_publishing: usize,
    /// Streamed patches left for any worker, and those claimed and not yet
    /// settled. Each keeps its file unfinished.
    patches: VecDeque<Box<SharedPatch>>,
    patching: usize,
    inflight: Vec<RangeHandle>,
    /// Count small refill pieces as at most this many initial workers.
    /// Remaining bytes and measured slow requests can still justify growth.
    upload_workers: Option<usize>,
    /// One unsplittable file. A partial can still expose several ranges.
    defer_spare_until_ranges: bool,
    outstanding: HashMap<usize, u32>,
    /// Active range sets belonging to files larger than `small_file_limit`.
    large_ranges: HashSet<usize>,
    failed: HashSet<usize>,
    /// Jobs whose source has changed so that a range of it could not be read, and that
    /// error (`source_ended`).
    ended: HashMap<usize, anyhow::Error>,
    probing: usize,
    /// Active probes of files larger than `small_file_limit`.
    large_probing: HashSet<usize>,
    /// Workers asleep in `next`, including notified peers until they reacquire the lock.
    waiting_workers: usize,
    /// How many times a worker has begun waiting in `next`.
    #[cfg(test)]
    waits: usize,
    /// Files owned by the pipelined small-file path. Unlike ordinary probes,
    /// these will not expose ranges another worker can steal.
    fast_probing: usize,
    /// Workers currently processing one pipelined small-file batch.
    fast_batches: usize,
    fast_groups: Vec<FastBatchHandle>,
    /// Planning has found work for a regular file: a queued job, or, for an
    /// empty destination, a selected source file before destination
    /// namespace checks and directory creation make it runnable.
    file_work_anticipated: bool,
    early_connection: EarlyConnection,
    scan_done: bool,
    /// When a mixed copy was first seen with no remaining large-file work.
    small_only_since: Option<Instant>,
    /// Slow-read window for a mixed copy once all larger files have completed.
    /// Kept under `Inner` so a requeued large file can reset it atomically.
    mixed_slow_reads: Option<syq_tune::SlowReads>,
    /// The tuner has not looked since slow reads were recorded.
    unseen_slow_reads: bool,
    /// Source-wide preflights passed; more validated jobs may still arrive.
    work_released: bool,
    /// Files were queued a few at a time as their directories were created:
    /// the files a worker's small-file batch holds at least
    /// (`trickling_files`).
    trickle_batch: Option<usize>,
    /// Bursts of planned files being queued (`file_burst`): their files wake
    /// no worker until the burst ends.
    bursts: usize,
    /// Files queued inside a burst since workers were last woken for the
    /// queue: no wakeup was issued for them.
    unannounced_files: usize,
    /// Wakeups for other work that woken workers spent on unannounced files,
    /// which take priority over it (`take`). Whatever wakes workers for the
    /// burst's files issues them again, so the other work is not left with
    /// no worker coming for it.
    spent_wakeups: usize,
    abort: bool,
}

impl Inner {
    /// How many of `n` workers could take queued files at once, if those are
    /// small and their directories limit it.
    fn room(&self, n: usize) -> Option<usize> {
        let queue = &self.files;
        let spread = (queue.spread.as_ref()).filter(|_| !queue.next_is_large())?;
        let mut room = 0;
        for &(_, directory) in queue.places.iter().rev() {
            if room >= n {
                break;
            }
            room += spread.most.min(queue.groups[directory].len());
        }
        Some(room)
    }

    fn claim_range(
        &mut self,
        idx: usize,
        off: u64,
        end: u64,
        split: Option<RangeSplit>,
    ) -> RangeHandle {
        let handle = Arc::new(Mutex::new(RangeState {
            idx,
            pos: off,
            end,
            split,
        }));
        self.inflight.push(handle.clone());
        handle
    }

    fn is_given_up(&self, idx: usize) -> bool {
        self.failed.contains(&idx) || self.ended.contains_key(&idx)
    }

    fn finished(&self) -> bool {
        self.scan_done && self.empty()
    }

    fn left(&self) -> LeftOver {
        LeftOver {
            queued: self.files.len() + self.ranges.len() + self.finishes.len() + self.patches.len(),
            files: self.probing,
            ranges: self.inflight.len(),
            publications: self.finishing + self.publishing,
            patches: self.patching,
            workers: self.working,
        }
    }

    /// Whether something is claimed although every worker that could hold a claim waits
    /// for work. A worker hands back or finishes all that it has taken before it waits,
    /// parks or leaves, so nothing will ever finish this.
    fn is_stuck(&self) -> bool {
        self.working == self.waiting_workers && !self.abort && self.left().is_claimed()
    }

    fn empty(&self) -> bool {
        self.publishing == 0 && self.only_publishes()
    }

    /// Whether nothing is left but files that are being put in place, if any.
    fn only_publishes(&self) -> bool {
        self.probing == 0
            && self.finishing == 0
            && self.patching == 0
            && self.inflight.is_empty()
            && self.files.is_empty()
            && self.ranges.is_empty()
            && self.finishes.is_empty()
            && self.patches.is_empty()
    }
}

/// How waiting workers are woken. `cv` has one kind of waiter, a worker in
/// `take`, so a change that makes some number of items takeable wakes that
/// many waiters (`wake_takers`) and the rest sleep on. A waiter woken for an
/// item that another worker took looks, finds nothing and waits again.
/// A borrowed control that can't take a companion passes the wakeup on. All
/// of them are woken together only by a change every waiter waits for: work
/// is released, the scan ends, or the copy is aborted or finishes.
///
/// A range in flight can be stolen from repeatedly, so a range that can be
/// split counts as one item: the worker that claims one wakes one more
/// waiter if it can be split, and a thief that splits one wakes a waiter
/// for each of the two parts that can still be split.
///
/// A woken worker takes the most urgent work, not necessarily what it was
/// woken for. Only files queued in a burst have no wakeup of their own, so
/// a worker that takes one spends another item's wakeup, and the burst's
/// end issues it again (`Inner::spent_wakeups`).
pub struct Sched {
    inner: Mutex<Inner>,
    /// What the copy was ended for, if nobody worked on it any more.
    left_over: OnceLock<LeftOver>,
    cv: Condvar,
    /// Eager workers waiting to learn whether planning found file work
    /// (`wait_for_anticipated_file_work`), and later ones that may not have
    /// to connect (`wait_for_publications`). Their own condition variable keeps
    /// `cv`'s waiters all of one kind.
    file_work_cv: Condvar,
    donor_cv: Condvar,
    job_limit: OnceLock<usize>,
    drained: Condvar,
    tune_cv: Condvar,
    /// Whether the copy is aborted, for workers pacing under `--bwlimit`
    /// (`sleep_unless_aborted`), with what wakes them on `abort`. Its own
    /// lock keeps paced sleeps off `inner`, which every worker takes, and
    /// `cv` wakes for every queued file.
    paced_abort: (Mutex<bool>, Condvar),
    direct_fallback_workers: AtomicUsize,
    batch_start: AtomicUsize,
    batch_readers: AtomicUsize,
    slow_batch_reads: OnceLock<Instant>,
    /// Slow reads of small files stop early and hand back the rest.
    read_in_portions: AtomicBool,
    /// Whether `Inner::files` spreads workers over directories.
    spreads: AtomicBool,
    /// Workers read a batch in the order of its files' inodes (`read_by_inode`).
    by_inode: AtomicBool,
    /// And whether the source of those files is read in no time.
    reads_fast: AtomicBool,
    /// Both sides may be network mounts, so that comparing a file waits for each.
    pub between_mounts: AtomicBool,
    /// Files larger than this size count as large work in mixed copies.
    /// Configured before scanning begins so probes and queues classify files
    /// consistently; the scheduler mutex and `scan_done` order readers.
    small_file_limit: AtomicU64,
    /// When a copy also includes files larger than small-file batches, hold
    /// slow-read detection until no files larger than this limit remain.
    mixed_small_limit: AtomicU64,
    /// When the first slow read of small files began, with the bytes and
    /// files delivered by then, and how many milliseconds later the latest
    /// one ended.
    slow_reads: SlowReadWindow,
    /// Lock-free fast-path indicator for `Inner::mixed_slow_reads`.
    has_mixed_slow_reads: AtomicBool,
    uploading: AtomicUsize,
    /// The one file sharing an upload across the planner's channel and
    /// workers. Keep its identity even after the initial ranges are claimed.
    shared_upload: OnceLock<usize>,
    initial_range_workers: AtomicUsize,
    tune_request: AtomicUsize,
    pub jobs: Mutex<Jobs>,
    pub block: u64,
    pub min_split: u64,
    /// Files a command-restricted receiver is writing and has not
    /// published: it lists each as failed if the copy ends without it.
    receiver_holds: Mutex<HashSet<usize>>,
    worker_setups: Arc<crate::conn::WorkerSetups>,
    planned_bytes: std::sync::OnceLock<u64>,
}

/// First slow read epoch and latest elapsed offset (ms) for lock-free updates.
#[derive(Default)]
struct SlowReadWindow {
    since: OnceLock<(Instant, (u64, u64))>,
    elapsed_ms: AtomicU64,
}

impl SlowReadWindow {
    fn record(&self, began: Instant, delivered: (u64, u64)) -> bool {
        let first = self.since.set((began, delivered)).is_ok();
        let since = self.since.get().expect("set above").0;
        self.elapsed_ms
            .fetch_max(since.elapsed().as_millis() as u64, Relaxed);
        first
    }

    fn get(&self) -> Option<syq_tune::SlowReads> {
        let &(since, delivered) = self.since.get()?;
        let until = since + Duration::from_millis(self.elapsed_ms.load(Relaxed));
        Some(syq_tune::SlowReads {
            since,
            delivered,
            until,
        })
    }
}

/// A read of small files that takes this long stops at the end of a file.
/// Files that are read from slow storage are then delivered a few at a time,
/// and none waits long for a worker that has others to read first.
const READ_PORTION: Duration = Duration::from_millis(25);
/// Reads are slow if they get through no more files than this in that time.
/// Faster ones leave too little to gain from more workers.
pub(crate) const SLOW_PORTION_FILES: usize = 8;

/// A worker currently sending file data to this copy's receiver.
pub(crate) struct Upload(Arc<Sched>);

impl Upload {
    /// Share a 128 MiB target among senders. Independent full windows can
    /// leave hundreds of MiB queued if the receiver slows down. Idle
    /// connections should not reduce the share of the last few senders.
    ///
    /// This is a soft target. Existing writes can drain as more workers
    /// join, and even a very busy copy can send one piece per worker.
    pub(crate) fn window(&self) -> u64 {
        let senders = self.0.uploading.load(Relaxed);
        ((128 << 20) / senders as u64).clamp(crate::proto::COMPACT_PATCH_BYTES, 16 << 20)
    }
}

impl Drop for Upload {
    fn drop(&mut self) {
        self.0.uploading.fetch_sub(1, Relaxed);
    }
}

/// A worker on a batch of files of one directory (`Sched::in_directory`).
pub(crate) struct InDirectory {
    sched: Arc<Sched>,
    file: usize,
    entry: u64,
}

impl Drop for InDirectory {
    fn drop(&mut self) {
        let inner = self.sched.inner.lock();
        let mut g = inner.unwrap_or_else(std::sync::PoisonError::into_inner);
        g.files.leave(self.file, Some(self.entry));
        // A waiting worker may find room now.
        if g.waiting_workers > 0 {
            self.sched.cv.notify_one();
        }
    }
}

/// Planned files being queued back to back (`Sched::file_burst`).
pub struct FileBurst<'a> {
    sched: &'a Sched,
}

impl Drop for FileBurst<'_> {
    fn drop(&mut self) {
        // Planning that failed part way still wakes workers for what it
        // queued.
        let mut inner = self
            .sched
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner.bursts -= 1;
        if inner.bursts == 0 {
            self.sched.wake_for_queued_files(inner);
        }
    }
}

/// A worker holds this across operations, through its last pending publication.
/// A queue item is counted in Inner before the worker takes its first lease.
pub struct JobAccess(Arc<Sched>);

impl Drop for JobAccess {
    fn drop(&mut self) {
        let mut g = self
            .0
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.users -= 1;
        if g.users == 0 {
            self.0.drained.notify_one();
        }
    }
}

impl Sched {
    /// Changes to the destination's directories wait a round trip each, one
    /// after another in the same directory. Send workers to as many
    /// directories as there are, and no more to each for its queued files than
    /// keep it busy. Unread files that another worker has claimed go to
    /// anyone. Files of up to `batched` bytes go in batches. If the source is
    /// read in no time, one worker is assumed to be enough until requests have
    /// shown better (`note_directory_turns`).
    pub fn spread_over_directories(&self, batched: u64, reads_fast: bool) {
        let assumed = Duration::from_micros(u64::from(reads_fast));
        let mut spread = Spread {
            batched,
            inside: HashMap::new(),
            entries: 0,
            busy: assumed,
            held: assumed,
            files: 0.0,
            planning: true,
            most: 0,
            batch: None,
        };
        spread.count();
        let mut inner = self.inner.lock().unwrap();
        debug_assert!(inner.files.is_empty());
        inner.files.spread = Some(spread);
        self.reads_fast.store(reads_fast, Relaxed);
        self.spreads.store(true, Relaxed);
    }

    /// Read each batch of small files in the order of their inode numbers,
    /// which is mostly that of their data on disk: disks read ahead, and hard
    /// drives need not go back and forth. A network mount gains nothing.
    pub fn read_by_inode(&self) {
        self.by_inode.store(true, Relaxed);
    }

    /// Put a batch in the order to read it in (`read_by_inode`). The files for
    /// one directory stay together, as the receiver creates and publishes
    /// those that follow each other at once.
    pub fn order_reads(&self, batch: &mut [usize]) {
        if !self.by_inode.load(Relaxed) {
            return;
        }
        let directories: Vec<usize> = {
            let g = self.inner.lock().unwrap();
            batch.iter().map(|&idx| g.files.group_of[idx]).collect()
        };
        let mut files: Vec<_> = {
            let jobs = self.jobs.lock().unwrap();
            let files = batch.iter().zip(directories);
            files
                .map(|(&idx, directory)| {
                    let source = &jobs[idx].entry;
                    (directory, (source.dev, source.ino), idx)
                })
                .collect()
        };
        files.sort_unstable();
        let mut directories: Vec<_> = files.chunk_by(|a, b| a.0 == b.0).collect();
        directories.sort_by_key(|files| files[0].1);
        for (idx, file) in batch.iter_mut().zip(directories.into_iter().flatten()) {
            *idx = file.2;
        }
    }

    /// Take the files of a directory that are no larger than `limit` in the
    /// order in which they are planned, and not by their size. Files created
    /// one after another are often neighbors on disk as well, where reading
    /// ahead then finds them.
    pub fn keep_small_files_in_order(&self, limit: u64) {
        let mut inner = self.inner.lock().unwrap();
        debug_assert!(inner.files.is_empty());
        inner.files.in_order = Some(limit);
    }

    /// Whether requests wait for a slow destination alone, which writes and
    /// closes several files at once.
    pub fn fills_requests(&self) -> bool {
        self.reads_fast.load(Relaxed)
    }

    pub fn spreads_over_directories(&self) -> bool {
        self.spreads.load(Relaxed)
    }

    /// The size of a batch that begins with `first`, for a single request,
    /// where one of several `active` workers keeps a directory busy. Few
    /// files, so that others soon get their turn. If there is room for only
    /// one, together with the directory's last few files, which would
    /// otherwise need a batch of their own. More files if the receiver staged
    /// those of the worker's last request `apart` (`fsops::small_batch`), but
    /// not where requests wait for a slow source.
    pub fn directory_batch(&self, first: usize, active: usize, apart: bool) -> Option<usize> {
        if !self.spreads_over_directories() {
            return None;
        }
        let apart = apart && self.fills_requests();
        let mut g = self.inner.lock().unwrap();
        let directory = g.files.group_of[first];
        let left = 1 + g.files.groups[directory].len();
        let spread = g.files.spread.as_mut()?;
        let batch = spread.batch_in(directory, apart).filter(|_| active > 1)?;
        if let Some(inside) = spread.inside.get_mut(&first) {
            inside.small = true;
        }
        Some(if spread.most == 1 && left <= batch + batch / 2 {
            left
        } else {
            left.min(batch)
        })
    }

    /// The worker that took `idx` counts in its directory until this is
    /// dropped. None if it does not.
    pub(crate) fn in_directory(self: &Arc<Self>, idx: usize) -> Option<InDirectory> {
        if !self.spreads_over_directories() {
            return None;
        }
        let g = self.inner.lock().unwrap();
        let entry = g.files.spread.as_ref()?.inside.get(&idx)?.entry;
        Some(InDirectory {
            sched: self.clone(),
            file: idx,
            entry,
        })
    }

    #[cfg(test)]
    pub fn workers_in_directories(&self) -> usize {
        let inner = self.inner.lock().unwrap();
        (inner.files.spread.as_ref()).map_or(0, |spread| spread.inside.len())
    }

    /// A request for so many files took so long, without the time it stood in
    /// line, and held their directory for part of that.
    pub fn note_directory_turns(&self, files: usize, busy: Duration, held: Duration) {
        self.change_spread(|spread| spread.note(files, busy, held));
    }

    fn change_spread(&self, change: impl FnOnce(&mut Spread)) {
        let mut g = self.inner.lock().unwrap();
        let Some(spread) = &mut g.files.spread else {
            return;
        };
        let before = spread.most;
        change(spread);
        let more = spread.most.saturating_sub(before);
        let room = more.saturating_mul(g.files.places.len());
        self.notify_takers(g.waiting_workers, room);
    }

    pub fn limit_jobs(&self, n: usize) {
        // Exercise successive planning windows even on large CI hosts.
        #[cfg(debug_assertions)]
        let n = if std::env::var_os("SYQ_TEST_RETIRED_FILE_BATCHES").is_some() {
            2 * crate::scan::SMALL_BATCH
        } else {
            n
        };
        self.job_limit.set(n).expect("one limit per copy");
    }

    /// Keep scanning while the current group fits. Only the planner
    /// adds jobs. It samples memory without holding either scheduler lock,
    /// then checks again after at most one more group.
    pub fn extend_remote_scan(
        &self,
        next: &std::cell::Cell<usize>,
        extra: impl FnOnce() -> usize,
    ) -> bool {
        let Some(&step) = self.job_limit.get() else {
            return false;
        };
        // Smaller windows force retirement in tests.
        if step < crate::scan::BATCH {
            return false;
        }
        let count = self.jobs.lock().unwrap().len();
        if count < step.max(next.get()) {
            return true;
        }
        // The current estimate may cover only part of a group, especially
        // if available memory has fallen since the scan started.
        let remaining = extra().saturating_sub(count - step);
        if remaining > 0 {
            next.set(count.saturating_add(step.min(remaining)));
            return true;
        }
        next.set(0);
        false
    }

    pub fn streaming_start_files(&self, default: usize) -> usize {
        default.min(self.job_limit.get().copied().unwrap_or(default))
    }

    pub fn scan_batches(&self) -> crate::scan::Batching {
        use crate::scan::Batching;
        match self.job_limit.get() {
            Some(&n) if n < crate::scan::BATCH => Batching::Minimal,
            Some(&n) if n < 2 * crate::scan::BATCH => Batching::Compact,
            _ => Batching::Normal,
        }
    }

    pub fn access_jobs(self: &Arc<Self>) -> Option<JobAccess> {
        self.job_limit.get()?;
        self.inner.lock().unwrap().users += 1;
        Some(JobAccess(self.clone()))
    }

    /// Only the planner can add new files. Between scan batches wait for
    /// the current files, including all retries and publication replies,
    /// before releasing the memory for these jobs. A worker leaving its
    /// final item signals the planner when it has no more pending replies.
    pub fn retire_jobs(&self, source_device: Option<u64>) -> Option<bool> {
        let limit = *self.job_limit.get()?;
        if self.jobs.lock().unwrap().len() < limit {
            return None;
        }
        let mut g = self.inner.lock().unwrap();
        if !g.work_released || g.bursts != 0 {
            return None;
        }
        while !(g.abort || (g.empty() && g.users == 0)) {
            g = self.drained.wait(g).unwrap();
        }
        if g.abort {
            return None;
        }
        assert!(g.fast_groups.is_empty() && g.outstanding.is_empty());
        // Copies to a network filesystem keep their jobs (`limit_jobs`).
        debug_assert!(g.files.spread.is_none());
        g.files = FileQueue {
            in_order: g.files.in_order,
            ..FileQueue::default()
        };
        g.failed.clear();
        g.ended.clear();
        g.unannounced_files = 0;
        drop(g);
        let mut jobs = self.jobs.lock().unwrap();
        let mixed = source_device.is_some_and(|dev| jobs.iter().any(|j| j.entry.dev != dev));
        #[cfg(debug_assertions)]
        crate::fsops::record_test_event(
            "SYQ_TEST_RETIRED_FILE_BATCHES",
            format_args!("{}", jobs.len()),
        )
        .expect("record the number of settled jobs");
        jobs.recycle();
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        {
            // Return freed path storage while all workers are idle.
            // It can remain spread across several heaps even on larger copies.
            // SAFETY: glibc manages its own heaps. No pointers are passed.
            unsafe {
                libc::malloc_trim(0);
            }
        }
        Some(mixed)
    }

    pub(crate) fn start_upload(self: &Arc<Self>) -> Upload {
        self.uploading.fetch_add(1, Relaxed);
        Upload(self.clone())
    }

    pub fn new(block: u64, min_split: u64) -> Self {
        Sched {
            inner: Mutex::new(Inner {
                snapshot_donors: HashSet::new(),
                working: 0,
                users: 0,
                files: FileQueue::default(),
                ranges: RangeQueue::default(),
                finishes: Vec::new(),
                finishing: 0,
                publishing: 0,
                connecting: 0,
                large_publishing: 0,
                patches: VecDeque::new(),
                patching: 0,
                inflight: Vec::new(),
                upload_workers: None,
                defer_spare_until_ranges: false,
                outstanding: HashMap::new(),
                large_ranges: HashSet::new(),
                failed: HashSet::new(),
                ended: HashMap::new(),
                probing: 0,
                large_probing: HashSet::new(),
                waiting_workers: 0,
                #[cfg(test)]
                waits: 0,
                fast_probing: 0,
                fast_batches: 0,
                fast_groups: Vec::new(),
                file_work_anticipated: false,
                early_connection: EarlyConnection::Open,
                scan_done: false,
                small_only_since: None,
                mixed_slow_reads: None,
                unseen_slow_reads: false,
                work_released: false,
                trickle_batch: None,
                bursts: 0,
                unannounced_files: 0,
                spent_wakeups: 0,
                abort: false,
            }),
            left_over: OnceLock::new(),
            cv: Condvar::new(),
            file_work_cv: Condvar::new(),
            donor_cv: Condvar::new(),
            job_limit: OnceLock::new(),
            drained: Condvar::new(),
            tune_cv: Condvar::new(),
            paced_abort: Default::default(),
            direct_fallback_workers: AtomicUsize::new(0),
            batch_start: AtomicUsize::new(0),
            batch_readers: AtomicUsize::new(0),
            slow_batch_reads: OnceLock::new(),
            read_in_portions: AtomicBool::new(false),
            spreads: AtomicBool::new(false),
            by_inode: AtomicBool::new(false),
            reads_fast: AtomicBool::new(false),
            between_mounts: AtomicBool::new(false),
            small_file_limit: AtomicU64::new(u64::MAX),
            mixed_small_limit: AtomicU64::new(u64::MAX),
            slow_reads: SlowReadWindow::default(),
            has_mixed_slow_reads: AtomicBool::new(false),
            uploading: AtomicUsize::new(0),
            shared_upload: OnceLock::new(),
            initial_range_workers: AtomicUsize::new(0),
            tune_request: AtomicUsize::new(0),
            jobs: Mutex::new(Jobs::default()),
            block,
            min_split: min_split.max(2 * block),
            receiver_holds: Mutex::new(HashSet::new()),
            worker_setups: Default::default(),
            planned_bytes: Default::default(),
        }
    }

    /// Worker connections being set up for this copy.
    pub fn worker_setups(&self) -> &Arc<crate::conn::WorkerSetups> {
        &self.worker_setups
    }

    /// Let the worker setups ask this scheduler whether the copy has ended.
    pub fn watch_worker_setups(self: &Arc<Self>) {
        let sched = Arc::downgrade(self);
        self.worker_setups.set_ended(move || {
            let sched = sched.upgrade();
            sched.is_none_or(|sched| sched.needs_no_connection())
        });
    }

    /// The planner can be waiting for this worker to empty the queue.
    /// On a terminal error it must advance to the join that reports the
    /// error, even if the tuning thread could not start.
    pub fn worker_exited(&self, failed: bool) {
        if failed && self.job_limit.get().is_some() {
            self.abort();
        } else {
            self.end_unneeded_worker_setups();
        }
    }

    /// Once the copy has finished or failed, a worker connection still being
    /// set up can never be used. End those setups.
    fn end_unneeded_worker_setups(&self) {
        if self.is_aborted() || self.finished() {
            self.worker_setups.cancel();
        }
    }

    pub fn push_file(&self, job: FileJob) -> usize {
        thread_local! {
            /// The destination of the file being queued, built in place
            /// rather than allocated for each file.
            static DESTINATION: std::cell::RefCell<Vec<u8>> = const {
                std::cell::RefCell::new(Vec::new())
            };
        }
        let size = job.entry.size;
        let (idx, mut inner) = DESTINATION.with_borrow_mut(|dst| {
            job.paths.dst_into(dst);
            let idx = {
                let mut jobs = self.jobs.lock().unwrap();
                jobs.push(job);
                let idx = jobs.len() - 1;
                #[cfg(debug_assertions)]
                if std::env::var_os("SYQ_TEST_QUEUED_PATHS").is_some() {
                    let _ = crate::fsops::record_test_event(
                        "SYQ_TEST_QUEUED_PATHS",
                        format_args!("{}", jobs[idx].paths.kept()),
                    );
                }
                idx
            };
            // Neither lock waits on the other.
            let mut inner = self.inner.lock().unwrap();
            inner.files.register(idx, dst);
            (idx, inner)
        });
        inner.files.push((size, Reverse(FileOrder::new(idx))));
        let small_limit = self.small_file_limit.load(Relaxed);
        if size > small_limit {
            self.mark_large_work(&mut inner, small_limit);
        }
        let outgrew = inner.early_connection.outgrown_by(1, size);
        if let EarlyConnection::Hold { files, bytes, .. } = &mut inner.early_connection {
            *files -= 1;
            *bytes -= size;
        }
        if !std::mem::replace(&mut inner.file_work_anticipated, true) || outgrew {
            // Also wake the workers waiting to learn whether there is file work.
            self.file_work_cv.notify_all();
        }
        if inner.bursts == 0 {
            self.wake_for_queued_files(inner);
        } else {
            inner.unannounced_files += 1;
        }
        idx
    }

    /// Queue the files planned until the returned burst is dropped without
    /// waking a worker for each. The workers waiting for work are woken
    /// once, when the burst ends, and divide what it queued between them.
    /// Woken file by file while planning is slower than they are, each
    /// would take the few files queued at that moment as a batch of its own.
    /// Workers that are not waiting take the files as they are queued.
    ///
    /// Until a burst ends, its files have only the workers that were already
    /// busy, so it covers planning that waits on nothing. Planning that has
    /// to wait inside one, as for a reply from the destination, calls
    /// `announce_queued_files` first.
    #[must_use = "the burst ends, and wakes workers, when this is dropped"]
    pub fn file_burst(&self) -> FileBurst<'_> {
        self.inner.lock().unwrap().bursts += 1;
        FileBurst { sched: self }
    }

    /// Wake workers for the files queued so far, inside a burst too.
    /// Planning calls this before it waits on anything while a burst may be
    /// open, so that the files it has queued do not wait as well.
    pub fn announce_queued_files(&self) {
        self.wake_for_queued_files(self.inner.lock().unwrap());
    }

    /// Wake a waiting worker for each queued file, and all of them when
    /// there are no more workers than files: each takes at least one file,
    /// and `begin_fast_batch` divides the queue between those that come. A
    /// worker waits while runnable files are queued only if they were queued
    /// since it last looked, or if their directories have no room for it
    /// (`Spread`), so the queue holds every file that still needs a wakeup.
    /// Wakeups that woken workers spent on files queued in a burst, instead
    /// of the work they were woken for, are issued again.
    fn wake_for_queued_files(&self, mut inner: std::sync::MutexGuard<'_, Inner>) {
        // New batches can run once the source-wide preflights have passed.
        // Until then the files wait for that release, which wakes everyone.
        if !(inner.scan_done || inner.work_released) {
            return;
        }
        inner.unannounced_files = 0;
        let items = inner.files.len() + std::mem::take(&mut inner.spent_wakeups);
        let waiting = inner.waiting_workers;
        drop(inner);
        self.notify_takers(waiting, items);
    }

    /// Wake `items` of the `waiting` workers, or all of them when there are
    /// no more workers than items.
    fn notify_takers(&self, waiting: usize, items: usize) {
        if items >= waiting {
            if waiting > 0 {
                self.cv.notify_all();
            }
        } else {
            for _ in 0..items {
                self.cv.notify_one();
            }
        }
    }

    /// Wake waiting workers after a change to `inner` that queued `added`
    /// items: all of them if the copy has now finished, as they all exit,
    /// and otherwise one for each item. A change that queued nothing and did
    /// not finish the copy leaves waiting workers with nothing new to take.
    fn wake_takers(&self, inner: std::sync::MutexGuard<'_, Inner>, added: usize) {
        let waiting = inner.waiting_workers;
        if waiting == 0 {
            return;
        }
        if inner.finished() {
            drop(inner);
            self.cv.notify_all();
        } else if inner.scan_done || inner.work_released {
            // Until release, queued work waits for it, and release wakes
            // every worker.
            drop(inner);
            self.notify_takers(waiting, added);
        }
    }

    /// Where a steal would split `range`: near its middle and on its policy's
    /// block boundary, leaving each part at least its policy's minimum. None
    /// when it is too short to split.
    fn split_point(&self, range: &RangeState) -> Option<u64> {
        self.split_point_down_to(u64::MAX, range)
    }

    /// The same, for parts of `least` or more if that is less.
    fn split_point_down_to(&self, least: u64, range: &RangeState) -> Option<u64> {
        let (block, minimum) = range
            .split
            .map_or((self.block, self.min_split), |s| (s.block, s.minimum));
        let minimum = minimum.min(least);
        let rem = range.end.checked_sub(range.pos)?;
        if rem < minimum.saturating_mul(2) {
            return None;
        }
        let middle = range.pos + rem / 2;
        let fits = |split: u64| split - range.pos >= minimum && range.end - split >= minimum;
        // The boundary above the middle leaves the owner the larger part;
        // the one below serves when that would leave the thief too little.
        let up = middle.div_ceil(block) * block;
        let down = middle / block * block;
        [up, down]
            .into_iter()
            .find(|&split| split > range.pos && split < range.end && fits(split))
    }

    /// Wake one more waiting worker when `range`, just claimed or split, can
    /// be split again (`Sched`).
    fn wake_thief_for(&self, inner: &Inner, range: &RangeHandle) {
        if inner.waiting_workers > 0 && self.split_point(&range.lock().unwrap()).is_some() {
            self.cv.notify_one();
        }
    }

    /// File jobs and queues are index-addressed while workers are active. Once
    /// every worker and the tuner have joined, release their retained capacity
    /// before deletion, deferred metadata, and the destination's results continue.
    pub fn clear_finished_work(&self) {
        self.jobs.lock().unwrap().release();
        let mut inner = self.inner.lock().unwrap();
        inner.files = FileQueue::default();
        inner.ranges = RangeQueue::default();
        inner.finishes = Vec::new();
        inner.patches = VecDeque::new();
        inner.inflight = Vec::new();
        inner.fast_groups = Vec::new();
        inner.outstanding = HashMap::new();
        inner.large_ranges = HashSet::new();
        inner.failed = HashSet::new();
        inner.ended = HashMap::new();
        inner.large_probing = HashSet::new();
    }

    /// Wake the tuner when a speculative low-concurrency start discovers
    /// more parallel work (a local-copy fallback or a resumable basis).
    pub fn request_worker_count(&self, workers: usize) {
        // Share the scheduler mutex with the tuning wait predicate so a
        // request cannot land between the driver's check and its sleep.
        let _guard = self.inner.lock().unwrap();
        self.tune_request.fetch_max(workers, Relaxed);
        self.tune_cv.notify_one();
    }

    pub fn arm_direct_fallback(&self, workers: usize) {
        self.direct_fallback_workers.store(workers, Relaxed);
    }

    pub fn set_batch_start(&self, workers: usize) {
        self.batch_start.store(workers, Relaxed);
    }

    /// Unconditionally discard any pending startup restoration without marking
    /// slow batch reads.
    pub fn clear_batch_start(&self) {
        self.batch_start.store(0, Relaxed);
    }

    pub fn batch_read<T>(&self, read: impl FnOnce() -> T) -> T {
        if self.batch_start.load(Relaxed) == 0 {
            return read();
        }
        self.batch_readers.fetch_add(1, Relaxed);
        let result = read();
        self.batch_readers.fetch_sub(1, Relaxed);
        result
    }

    pub fn take_batch_start(&self, active: usize) -> usize {
        let target = self.batch_start.load(Relaxed);
        let portions = self.read_in_portions.load(Relaxed);
        // The first slow read of new files shows what to compare with.
        if target == 0 || portions && self.slow_reads.since.get().is_none() {
            return 0;
        }
        let work = self.tuning_work(target, 0, 0);
        if !work.scan_done {
            return 0;
        }
        let target = self.batch_start.swap(0, Relaxed);
        if target == 0 || !portions && self.batch_readers.load(Relaxed) <= active / 2 {
            return 0;
        }
        self.slow_batch_reads.get_or_init(Instant::now);
        if target <= active {
            return 0;
        }
        target.min((work.queued_files + work.unread_batch_files) / 8)
    }

    /// Whether a slow read of small files stops after a while and hands back
    /// what it has not read, for any worker to take.
    pub fn read_in_portions(&self, on: bool) {
        self.read_in_portions.store(on, Relaxed);
    }

    /// Configure the size threshold above which files count as large work in
    /// mixed copies. Call before scanning starts so probes classify files
    /// consistently.
    pub fn set_small_file_limit(&self, limit: u64) {
        self.small_file_limit.fetch_min(limit, Relaxed);
    }

    fn is_large_job(&self, idx: usize) -> bool {
        let limit = self.mixed_small_limit.load(Acquire);
        if limit == u64::MAX {
            return false;
        }
        let jobs = self.jobs.lock().unwrap();
        idx < jobs.len() && jobs[idx].entry.size > limit
    }

    fn mark_large_work(&self, g: &mut Inner, limit: u64) {
        self.mixed_small_limit.fetch_min(limit, Release);
        self.clear_batch_start();
        g.small_only_since = None;
        g.mixed_slow_reads = None;
        self.has_mixed_slow_reads.store(false, Release);
    }

    /// Mark that this copy includes files larger than `limit`, so slow-read
    /// scoring waits until all larger work has completed.
    pub fn set_mixed_small_limit(&self, limit: u64) {
        self.small_file_limit.fetch_min(limit, Relaxed);
        let mut g = self.inner.lock().unwrap();
        self.mark_large_work(&mut g, limit);
    }

    /// Keep a publication visible until its source recheck and finalization
    /// complete or requeue, so that no other worker leaves before.
    pub fn begin_publication(self: &Arc<Self>, idx: usize) -> PublicationGuard {
        let large = self.is_large_job(idx);
        self.count_publication(&mut self.inner.lock().unwrap(), large)
    }

    fn count_publication(self: &Arc<Self>, g: &mut Inner, large: bool) -> PublicationGuard {
        g.publishing += 1;
        g.large_publishing += usize::from(large);
        PublicationGuard {
            sched: self.clone(),
            large,
        }
    }

    /// A grouped check can finish a large file without starting any
    /// ranges. Keep the work visible until the group ends, but release
    /// its probe indices before another worker can take a requeued file.
    pub fn begin_digest_checks(
        self: &Arc<Self>,
        first: usize,
        peers: &[usize],
    ) -> Option<PublicationGuard> {
        if self.mixed_small_limit.load(Acquire) == u64::MAX {
            return None;
        }
        let mut g = self.inner.lock().unwrap();
        let before = g.large_probing.len();
        g.large_probing.remove(&first);
        for idx in peers {
            g.large_probing.remove(idx);
        }
        (g.large_probing.len() < before).then(|| self.count_publication(&mut g, true))
    }

    /// The same for a batch of files too large for a small-file batch.
    pub fn begin_large_batch(self: &Arc<Self>, files: &[usize]) -> Option<PublicationGuard> {
        if self.mixed_small_limit.load(Acquire) == u64::MAX {
            return None;
        }
        let mut g = self.inner.lock().unwrap();
        for idx in files {
            g.large_probing.remove(idx);
        }
        Some(self.count_publication(&mut g, true))
    }

    fn note_if_small_only(&self, g: &mut Inner) {
        let limit = self.mixed_small_limit.load(Acquire);
        if limit < u64::MAX
            && g.scan_done
            && g.small_only_since.is_none()
            && !Self::has_large_work(g, limit)
        {
            g.small_only_since = Some(Instant::now());
        }
    }

    fn has_large_work(g: &Inner, limit: u64) -> bool {
        !g.large_ranges.is_empty()
            || g.large_publishing > 0
            || !g.large_probing.is_empty()
            || !g.finishes.is_empty()
            || !g.patches.is_empty()
            || g.finishing > 0
            || g.patching > 0
            || g.files.peek().is_some_and(|&(size, _)| size > limit)
    }

    /// How long a read of small files goes on to the next file.
    pub fn read_portion(&self) -> Option<Duration> {
        self.read_in_portions.load(Relaxed).then_some(READ_PORTION)
    }

    /// A read took at least a portion of time for so many small files. So
    /// many bytes and files had been delivered when it began. The first slow
    /// read wakes the tuner.
    pub fn note_slow_read(&self, began: Instant, delivered: (u64, u64), files: usize) {
        if files > SLOW_PORTION_FILES {
            return;
        }
        if self.mixed_small_limit.load(Acquire) < u64::MAX {
            let mut g = self.inner.lock().unwrap();
            let mixed_limit = self.mixed_small_limit.load(Acquire);
            if !g.scan_done || Self::has_large_work(&g, mixed_limit) {
                return;
            }
            let clear_at = *g.small_only_since.get_or_insert_with(Instant::now);
            if began < clear_at {
                return;
            }
            let now = Instant::now();
            let first = match &mut g.mixed_slow_reads {
                Some(slow) => {
                    slow.until = slow.until.max(now);
                    false
                }
                None => {
                    g.mixed_slow_reads = Some(syq_tune::SlowReads {
                        since: began,
                        delivered,
                        until: now.max(began),
                    });
                    self.has_mixed_slow_reads.store(true, Release);
                    g.unseen_slow_reads = true;
                    true
                }
            };
            drop(g);
            if first {
                self.tune_cv.notify_one();
            }
            return;
        }
        if self.slow_reads.record(began, delivered) {
            self.inner.lock().unwrap().unseen_slow_reads = true;
            self.tune_cv.notify_one();
        }
    }

    /// Take back the files of a claimed group that a limited read did not get
    /// to. Their owner reads on from there, unless another worker takes them.
    pub fn return_unread(&self, handle: &FastBatchHandle, unread: std::ops::Range<usize>) {
        let mut g = self.inner.lock().unwrap();
        let mut batch = handle.lock().unwrap();
        let bytes = batch.files[unread.clone()].iter().map(|file| file.0).sum();
        batch.groups.push_front(FastGroup {
            files: unread,
            bytes,
        });
        drop(batch);
        if !g.fast_groups.iter().any(|h| Arc::ptr_eq(h, handle)) {
            g.fast_groups.push(handle.clone());
        }
        self.wake_takers(g, 1);
    }

    /// Slow reads of small files, once the plan is complete.
    pub fn slow_reads(&self) -> Option<syq_tune::SlowReads> {
        if self.slow_reads.since.get().is_none() && !self.has_mixed_slow_reads.load(Acquire) {
            return None;
        }
        let g = self.inner.lock().unwrap();
        if !self.read_in_portions.load(Relaxed) || !g.scan_done {
            return None;
        }
        let mixed_limit = self.mixed_small_limit.load(Acquire);
        if mixed_limit < u64::MAX {
            (!Self::has_large_work(&g, mixed_limit))
                .then_some(g.mixed_slow_reads)
                .flatten()
        } else {
            self.slow_reads.get()
        }
    }

    pub fn slow_batch_reads(&self) -> bool {
        self.slow_batch_reads.get().is_some()
    }

    pub fn initial_batch(&self, started: Instant) -> bool {
        self.slow_batch_reads
            .get()
            .is_some_and(|&detected| started <= detected)
    }

    pub fn plan_shared_upload(&self, idx: usize) {
        self.shared_upload.set(idx).expect("one shared upload");
        self.defer_spare_until_ranges();
    }

    pub fn shares_upload(&self, idx: usize) -> bool {
        self.shared_upload.get() == Some(&idx)
    }

    /// Only a plan with companions needs a separate choice of work for
    /// the control. Single-file resumes can use ordinary range stealing.
    pub fn upload_with_companions(&self) -> Option<usize> {
        let idx = *self.shared_upload.get()?;
        self.jobs.lock().unwrap().multiple_files().then_some(idx)
    }

    pub fn is_upload_companion(&self, idx: usize) -> bool {
        self.shared_upload.get().is_some_and(|&file| file != idx)
    }

    pub fn reserve_initial_ranges(&self, workers: usize) {
        // Reserve runnable work, not workers: an early connection can take
        // another queued range if its peers are still connecting.
        self.initial_range_workers.store(workers, Relaxed);
    }

    pub fn request_direct_fallback(&self, idx: usize) {
        let workers = self.direct_fallback_workers.load(Relaxed);
        if workers > 0 && !self.is_upload_companion(idx) {
            self.request_worker_count(workers);
        }
    }

    pub fn take_worker_count_request(&self) -> usize {
        self.tune_request.swap(0, Relaxed)
    }

    pub fn wait_for_tuning(&self, timeout: Duration) {
        let mut guard = self.inner.lock().unwrap();
        let due = |inner: &Inner| {
            self.tune_request.load(Relaxed) != 0
                || inner.abort
                || inner.finished()
                || inner.scan_done && inner.unseen_slow_reads
        };
        if !due(&guard) {
            guard = self
                .tune_cv
                .wait_timeout_while(guard, timeout, |inner| !due(inner))
                .unwrap()
                .0;
        }
        if guard.scan_done {
            guard.unseen_slow_reads = false;
        }
    }

    /// How long the workers wait for work that nobody has any more.
    const STUCK: Duration = Duration::from_millis(if cfg!(test) { 1000 } else { 5000 });

    /// Count the caller as a worker that can hold claims, until this is dropped.
    pub fn works(self: &Arc<Self>) -> Works {
        self.inner.lock().unwrap().working += 1;
        Works {
            sched: self.clone(),
            parked: false,
        }
    }

    /// End a copy that nobody can finish, and remember what is left of it.
    fn give_up(&self, inner: MutexGuard<'_, Inner>) {
        let _ = self.left_over.set(inner.left());
        drop(inner);
        self.abort();
    }

    /// What was left when the copy had to be ended for it (`Inner::is_stuck`), or now
    /// that every worker has ended, which should leave nothing.
    pub fn left_over(&self) -> Option<LeftOver> {
        let inner = self.inner.lock().unwrap();
        let unfinished = !inner.abort && !inner.finished();
        let left = self.left_over.get().copied();
        left.or_else(|| unfinished.then(|| inner.left()))
    }

    /// Let speculative workers warm while the planner performs remote
    /// namespace and directory work for a batch whose regular files are all
    /// work, as for an empty destination. Otherwise the first queued file
    /// signals file work.
    pub fn anticipate_file_work(&self, files: usize, bytes: u64) {
        let mut inner = self.inner.lock().unwrap();
        let outgrew = inner.early_connection.outgrown_by(files, bytes);
        let first = !inner.file_work_anticipated;
        inner.file_work_anticipated = true;
        drop(inner);
        if first || outgrew {
            self.file_work_cv.notify_all();
        }
    }

    /// Have workers that wait for file work connect only once planning has
    /// taken `patience` longer or found more than this. A plan complete before
    /// then can do without them (`plan_fits_control`).
    pub fn hold_early_connections(&self, patience: Duration, files: usize, bytes: u64) {
        self.inner.lock().unwrap().early_connection = EarlyConnection::Hold {
            patience,
            files,
            bytes,
        };
    }

    /// Workers are about to start whatever the plan's size.
    pub fn open_early_connections(&self) {
        self.inner.lock().unwrap().early_connection = EarlyConnection::Open;
        self.file_work_cv.notify_all();
    }

    /// Whether the plan is too large for the control connection already, or
    /// a worker has begun to connect for it.
    pub fn outgrew_control(&self) -> bool {
        matches!(
            self.inner.lock().unwrap().early_connection,
            EarlyConnection::Open
        )
    }

    /// The plan is complete. Whether it is small enough for the control
    /// connection, and no worker has begun to connect for it. The workers
    /// held back then wait for `scan_done`.
    pub fn plan_fits_control(&self) -> bool {
        let mut inner = self.inner.lock().unwrap();
        let fits = matches!(inner.early_connection, EarlyConnection::Hold { .. });
        if fits {
            inner.early_connection = EarlyConnection::Control;
        }
        fits
    }

    /// Wait to learn whether planning found file work. False means the scan
    /// ended or aborted without any, so an eager worker need not connect.
    pub fn wait_for_anticipated_file_work(&self) -> bool {
        let mut inner = self.inner.lock().unwrap();
        let mut held = None;
        loop {
            let settled = inner.scan_done || inner.abort;
            if !inner.file_work_anticipated {
                if settled {
                    return false;
                }
                inner = self.file_work_cv.wait(inner).unwrap();
                continue;
            }
            match inner.early_connection {
                EarlyConnection::Hold { patience, .. } if !settled => {
                    let since = *held.get_or_insert_with(Instant::now);
                    let left = patience.saturating_sub(since.elapsed());
                    if left.is_zero() {
                        inner.early_connection = EarlyConnection::Open;
                        self.file_work_cv.notify_all();
                        return true;
                    }
                    inner = self.file_work_cv.wait_timeout(inner, left).unwrap().0;
                }
                EarlyConnection::Control if !settled => {
                    inner = self.file_work_cv.wait(inner).unwrap();
                }
                _ => return true,
            }
        }
    }

    /// Whether another connection would have nothing to do. That can change as long as
    /// files are being put in place, since one may have to be copied again.
    pub fn needs_no_connection(&self) -> bool {
        // A worker that panicked with the lock has ended the copy.
        let inner = self.inner.lock();
        inner.map_or(true, |g| g.abort || g.scan_done && g.only_publishes())
    }

    /// Wait as long as it can change, before a worker connects.
    pub fn wait_for_publications(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.connecting += 1;
        while !inner.abort && inner.scan_done && inner.publishing > 0 && inner.only_publishes() {
            inner = self.file_work_cv.wait(inner).unwrap();
        }
        inner.connecting -= 1;
    }

    pub fn requeue(&self, idx: usize) {
        let size = self.jobs.lock().unwrap()[idx].entry.size;
        let mut g = self.inner.lock().unwrap();
        let small_limit = self.small_file_limit.load(Relaxed);
        if size > small_limit {
            self.mark_large_work(&mut g, small_limit);
        }
        g.files.push((size, Reverse(FileOrder::new(idx))));
        self.wake_takers(g, 1);
    }

    /// End the probe of file `idx` and queue it again, in one step: between
    /// the two the copy would look finished, and workers that woke then
    /// would leave and end the setups of connections it still needs.
    pub fn requeue_probed(&self, idx: usize) {
        let size = self.jobs.lock().unwrap()[idx].entry.size;
        let mut g = self.inner.lock().unwrap();
        g.probing -= 1;
        g.large_probing.remove(&idx);
        let small_limit = self.small_file_limit.load(Relaxed);
        if size > small_limit {
            self.mark_large_work(&mut g, small_limit);
        }
        g.files.push((size, Reverse(FileOrder::new(idx))));
        self.wake_takers(g, 1);
    }

    /// Files are queued a few at a time, as the directories they go into
    /// are created (`Planner::create_directories`): a small-file
    /// batch is sized against every active worker, busy ones included, and
    /// holds at least `files_per_worker`, the files each starting worker was
    /// counted for, as far as are queued (`begin_fast_batch`). None when
    /// they come in bursts again.
    pub fn trickling_files(&self, files_per_worker: Option<usize>) {
        self.inner.lock().unwrap().trickle_batch = files_per_worker.map(|files| files.max(1));
    }

    /// Release validated jobs while the planner finishes preparing later
    /// batches. An empty queue is still a wait, not EOF, until scan_done.
    pub fn release_preflighted_work(&self) {
        // Path-specific fixtures need the complete file population before any
        // worker chooses a copy path. scan_done releases all workers after
        // buffered replay, preserving their configured concurrency.
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_COPY_AFTER_PLANNING").is_some() {
            return;
        }
        let mut g = self.inner.lock().unwrap();
        g.work_released = true;
        // Every waiting worker is woken for the files queued so far.
        g.unannounced_files = 0;
        g.spent_wakeups = 0;
        drop(g);
        self.cv.notify_all();
    }

    /// How much all files take, once those are known.
    pub fn planned_bytes(&self) -> Option<u64> {
        let is_known = self.inner.lock().unwrap().scan_done;
        let count = || self.jobs.lock().unwrap().planned_size().1;
        is_known.then(|| *self.planned_bytes.get_or_init(count))
    }

    pub fn scan_done(&self) {
        {
            let mut g = self.inner.lock().unwrap();
            g.scan_done = true;
            if let Some(spread) = &mut g.files.spread {
                spread.planning = false;
                spread.count();
            }
            self.note_if_small_only(&mut g);
        }
        self.cv.notify_all();
        self.file_work_cv.notify_all();
        self.tune_cv.notify_one();
        self.end_unneeded_worker_setups();
    }

    /// Linking changes ctime and the link count under every name of a
    /// donor. Serialize only those names, without holding the scheduler
    /// lock across I/O. Only a worker holding no reservation may wait.
    pub fn reserve_donor(
        self: &Arc<Self>,
        key: (u64, u64),
        wait: bool,
    ) -> Option<DonorReservation> {
        let mut inner = self.inner.lock().unwrap();
        while !inner.abort {
            if inner.snapshot_donors.insert(key) {
                return Some(DonorReservation(self.clone(), key));
            }
            if !wait {
                break;
            }
            inner = self.donor_cv.wait(inner).unwrap();
        }
        None
    }

    pub fn abort(&self) {
        // Also for a worker that panicked with the lock, or the others would wait for it.
        let inner = self.inner.lock();
        inner.unwrap_or_else(PoisonError::into_inner).abort = true;
        self.donor_cv.notify_all();
        self.drained.notify_one();
        self.cv.notify_all();
        self.file_work_cv.notify_all();
        *self.paced_abort.0.lock().unwrap() = true;
        self.paced_abort.1.notify_all();
        self.tune_cv.notify_one();
        self.worker_setups.cancel();
    }

    pub fn is_aborted(&self) -> bool {
        self.inner.lock().unwrap().abort
    }

    /// Sleep until `until`, or until the copy is aborted.
    pub fn sleep_unless_aborted(&self, until: Instant) {
        let (aborted, woken) = &self.paced_abort;
        let mut aborted = aborted.lock().unwrap();
        loop {
            let now = Instant::now();
            if *aborted || now >= until {
                return;
            }
            aborted = woken.wait_timeout(aborted, until - now).unwrap().0;
        }
    }

    /// A command-restricted receiver now holds this file unfinished.
    pub fn receiver_holds(&self, idx: usize) {
        self.receiver_holds.lock().unwrap().insert(idx);
    }

    /// The receiver published this file: it no longer lists it as failed.
    pub fn receiver_published(&self, idx: usize) {
        self.receiver_holds.lock().unwrap().remove(&idx);
    }

    /// Whether the receiver held this file unfinished, forgetting it: the
    /// file's failure is being reported.
    pub fn take_receiver_hold(&self, idx: usize) -> bool {
        self.receiver_holds.lock().unwrap().remove(&idx)
    }

    /// Record failure before retiring work or reporting it. The return value
    /// elects one caller to report the error when several workers fail together.
    pub fn fail_file(&self, idx: usize) -> bool {
        let mut g = self.inner.lock().unwrap();
        g.ended.remove(&idx);
        g.failed.insert(idx)
    }

    pub fn is_failed(&self, idx: usize) -> bool {
        self.inner.lock().unwrap().failed.contains(&idx)
    }

    /// A range of job `idx` could not be read for this reason, as its source has changed.
    /// Nobody copies any more of it in this attempt (`is_given_up`), and whoever finishes
    /// the last range begins another one.
    pub fn source_ended(&self, idx: usize, error: anyhow::Error) {
        let mut g = self.inner.lock().unwrap();
        if !g.failed.contains(&idx) {
            g.ended.entry(idx).or_insert(error);
        }
    }

    /// Whether a worker has found that in job `idx`'s attempt.
    pub fn has_ended(&self, idx: usize) -> bool {
        self.inner.lock().unwrap().ended.contains_key(&idx)
    }

    /// The first such error of job `idx`'s attempt, which is over.
    pub fn take_ended(&self, idx: usize) -> Option<anyhow::Error> {
        self.inner.lock().unwrap().ended.remove(&idx)
    }

    /// Whether the ranges of job `idx` that are left are not to be copied.
    pub fn is_given_up(&self, idx: usize) -> bool {
        self.inner.lock().unwrap().is_given_up(idx)
    }

    /// After planning: whether no files are left but the `last` ones, which a
    /// worker still has.
    pub fn has_only(&self, last: usize) -> bool {
        let g = self.inner.lock().unwrap();
        let shared = |batch: &FastBatchHandle| !batch.lock().unwrap().groups.is_empty();
        !g.abort
            && g.probing == last
            && !g.fast_groups.iter().any(shared)
            && g.finishing == 0
            && g.publishing == 0
            && g.patching == 0
            && g.inflight.is_empty()
            && g.files.is_empty()
            && g.ranges.is_empty()
            && g.finishes.is_empty()
            && g.patches.is_empty()
    }

    /// All work handed out and finished (what makes `next` return Exit).
    pub fn finished(&self) -> bool {
        self.inner.lock().unwrap().finished()
    }

    /// Avoid the tuner's speculative second connection while a single
    /// worker compares or streams a file too small to split.
    pub fn defer_spare_until_ranges(&self) {
        self.inner.lock().unwrap().defer_spare_until_ranges = true;
    }

    /// Whether queued work, unread file groups, or an ordinary file probe can
    /// use another worker. Already-issued small-file requests cannot be stolen.
    pub fn needs_worker_capacity(&self) -> bool {
        let g = self.inner.lock().unwrap();
        if g.defer_spare_until_ranges {
            return false;
        }
        g.files.next_group().is_some()
            || !g.ranges.is_empty()
            || !g.finishes.is_empty()
            || !g.patches.is_empty()
            || g.probing > g.fast_probing
            || g.fast_groups
                .iter()
                .any(|h| !h.lock().unwrap().groups.is_empty())
            || g.inflight.iter().any(|handle| {
                let range = handle.lock().unwrap();
                range.pos < range.end
            })
    }

    /// Mark the first file of a fast batch and choose a balanced total batch
    /// size. Existing owners are subtracted from `active`, leaving each worker
    /// that has not yet claimed a batch a comparable share of the queue. The
    /// WAN ceiling remains useful without letting early local workers drain it.
    pub fn begin_fast_batch(&self, active: usize, max_n: usize) -> usize {
        let mut g = self.inner.lock().unwrap();
        Self::begin_sized_batch(&mut g, active, max_n, None).0
    }

    /// Size the batch and remove its siblings under the same queue lock.
    /// Otherwise a second worker can divide the same files among fewer
    /// workers before the first has taken its share.
    pub fn take_comparison_peers(
        &self,
        (first, size): (usize, u64),
        active: usize,
        max_n: usize,
        max_size: u64,
        max_bytes: u64,
        share_bytes: bool,
    ) -> Vec<usize> {
        let mut g = self.inner.lock().unwrap();
        let (target, share) =
            Self::begin_sized_batch(&mut g, active, max_n, share_bytes.then_some(size));
        let siblings = Self::take_small_group(
            &mut g,
            Some(first),
            0..=max_size,
            target - 1,
            max_bytes.min(share).saturating_sub(size),
            1,
            self.small_file_limit.load(Relaxed),
        );
        // Other workers sizing their batches must not count these
        // siblings as first files while we check their eligibility.
        g.fast_probing += siblings.len();
        siblings
    }

    /// Return ineligible siblings together, preserving their queue order.
    pub fn return_comparison_peers(&self, files: &[usize]) {
        if files.is_empty() {
            return;
        }
        let queued: Vec<_> = {
            let jobs = self.jobs.lock().unwrap();
            files
                .iter()
                .map(|&idx| (jobs[idx].entry.size, Reverse(FileOrder::new(idx))))
                .collect()
        };
        let mut g = self.inner.lock().unwrap();
        g.probing -= files.len();
        g.fast_probing -= files.len();
        for file in queued {
            g.files.push(file);
        }
        self.wake_takers(g, files.len());
    }

    /// With a first file size, also return a target for total batch bytes,
    /// including that file. Otherwise only the file count is bounded.
    /// Divide the queued bytes and the first files already claimed
    /// among workers that have not taken a batch yet.
    /// While directories are being created, arrivals are too irregular
    /// to use the size of the queue as a measure of the work left.
    fn begin_sized_batch(
        g: &mut Inner,
        active: usize,
        max_n: usize,
        first_bytes: Option<u64>,
    ) -> (usize, u64) {
        debug_assert!(g.probing > g.fast_probing);
        let available_files = g.files.len() + 1;
        // Workers with only a few files soon come back for their share.
        let soon_back = (g.files.spread.as_ref()).map_or(0, |spread| {
            spread.inside.values().filter(|inside| inside.small).count()
        });
        let served = g.fast_batches.saturating_sub(soon_back);
        let peers = active.saturating_sub(served).max(1);
        let bytes = match first_bytes {
            // Give earlier workers the extra file when sizes are alike. Round
            // by half a file when the leader is large compared to the rest.
            Some(size) if g.trickle_batch.is_none() && peers > 1 => {
                // Other workers may have taken their first file too.
                // Estimate those files at this one's size. Ordinary probes
                // also count here, so allow at most one per worker.
                let first = (g.probing - g.fast_probing).min(peers);
                let bytes = g
                    .files
                    .bytes
                    .saturating_add(size.saturating_mul(first as u64));
                let average = bytes / (g.files.len() + first).max(1) as u64;
                let rounding = (size / 2).max(average.min(size).saturating_sub(1));
                bytes.div_ceil(peers as u64).saturating_add(rounding)
            }
            _ => u64::MAX,
        };
        let target = match g.trickle_batch {
            // Files queued a few at a time leave busy workers holding few,
            // soon finished: this one takes its share against every worker,
            // or it would take all the files queued since while the others
            // finish. And it takes at least the batch the start assumed, or
            // a few files would be split one per worker, each costing a
            // request of its own.
            Some(least) => available_files.div_ceil(active.max(1)).max(least),
            None => available_files.div_ceil(peers),
        }
        .clamp(1, max_n);
        g.fast_probing += 1;
        g.fast_batches += 1;
        (target, bytes)
    }

    /// Further files claimed by a worker may include slow-path entries; mark
    /// only those that survived its fast-path eligibility check.
    pub fn mark_fast(&self, n: usize) {
        let mut g = self.inner.lock().unwrap();
        g.fast_probing += n;
        debug_assert!(g.fast_probing <= g.probing);
    }

    /// Share only unread groups. The first group stays with the original
    /// owner, which must retire at least one file and one fast-batch slot.
    pub fn share_fast_groups(
        &self,
        files: Vec<(u64, usize)>,
        mut groups: VecDeque<std::ops::Range<usize>>,
    ) -> (std::ops::Range<usize>, FastBatchHandle) {
        let first = groups.pop_front().expect("nonempty fast batch");
        let shareable = groups.len();
        // Keep totals with each shareable group, so sampling costs O(groups),
        // not O(files). Claiming or stealing removes its totals with the group.
        let groups = groups
            .into_iter()
            .map(|group| FastGroup {
                bytes: files[group.clone()].iter().map(|(size, _)| *size).sum(),
                files: group,
            })
            .collect();
        let handle = Arc::new(Mutex::new(FastBatchState {
            owned: vec![true; files.len()],
            files,
            groups,
        }));
        if shareable > 0 {
            let mut g = self.inner.lock().unwrap();
            g.fast_groups.push(handle.clone());
            self.wake_takers(g, shareable);
        }
        (first, handle)
    }

    /// Stop stealing before the caller checks sources, reports results, or
    /// retries after an error. Only still-owned files belong to that caller.
    pub fn finish_fast_groups(&self, handle: &FastBatchHandle) -> Vec<bool> {
        let mut g = self.inner.lock().unwrap();
        g.fast_groups.retain(|h| !Arc::ptr_eq(h, handle));
        handle.lock().unwrap().owned.clone()
    }

    fn steal_fast_group(&self, g: &mut Inner) -> Option<usize> {
        for handle in &g.fast_groups {
            let mut batch = handle.lock().unwrap();
            let Some(group) = batch.groups.pop_back() else {
                continue;
            };
            batch.owned[group.files.clone()].fill(false);
            let files = &batch.files[group.files];
            // All files were already counted as probes for the old owner.
            // Keep the returned file as a probe; return its siblings to the
            // ordinary queue and remove every stolen file from fast ownership.
            g.fast_probing -= files.len();
            g.probing -= files.len() - 1;
            let (first_size, first) = files[0];
            for &(size, idx) in &files[1..] {
                g.files.push((size, Reverse(FileOrder::new(idx))));
            }
            // The returned siblings are queued items. Each group still
            // unread had its wakeup when it was shared.
            let left = files.len() - 1;
            drop(batch);
            self.notify_takers(g.waiting_workers, left);
            g.files.enter(first, first_size);
            if first_size > self.small_file_limit.load(Relaxed) {
                g.large_probing.insert(first);
            }
            return Some(first);
        }
        None
    }

    /// End the claim on `done` files of a fast batch, which are finished,
    /// failed or queued again, before the batch itself. It `ends` too when
    /// it has no other files.
    pub fn leave_fast_batch(&self, done: usize, ends: bool) {
        let mut g = self.inner.lock().unwrap();
        debug_assert!(g.probing >= done && g.fast_probing >= done && g.fast_batches > 0);
        g.probing -= done;
        g.fast_probing -= done;
        g.fast_batches -= usize::from(ends);
        self.wake_takers(g, 0);
    }

    /// Finish all scheduler bookkeeping for one fast batch at once.
    pub fn complete_fast_batch(&self, n: usize) {
        let mut g = self.inner.lock().unwrap();
        debug_assert!(n > 0);
        debug_assert!(g.probing >= n && g.fast_probing >= n && g.fast_batches > 0);
        g.probing -= n;
        g.fast_probing -= n;
        g.fast_batches -= 1;
        self.wake_takers(g, 0);
    }

    /// Whether enough splittable activity remains to measure `n` workers.
    /// `minimum_activity` is derived from the observed aggregate rate and the
    /// time needed for a complete sampling window; queued files add the same
    /// completion credit the tuner uses for small-file workloads.
    pub fn work_left_for(&self, n: usize, minimum_activity: u64, file_credit: u64) -> bool {
        self.tuning_work(n, minimum_activity, file_credit)
            .sufficient
    }

    pub(crate) fn tuning_work(
        &self,
        n: usize,
        minimum_activity: u64,
        file_credit: u64,
    ) -> TuningWork {
        let g = self.inner.lock().unwrap();
        let mut evidence = TuningWork {
            scan_done: g.scan_done,
            remaining_bytes: 0,
            queued_files: 0,
            unread_batch_files: 0,
            unread_batch_bytes: 0,
            work_units: 0,
            minimum_split: self.min_split,
            workers: n,
            activity: 0,
            minimum_activity,
            parallel: false,
            sufficient: false,
        };
        // A probe needs the full queue. Companion progress during Prepare
        // must not start more logins before we know which ranges can run.
        if !g.scan_done || (g.defer_spare_until_ranges && self.shared_upload.get().is_some()) {
            return evidence;
        }
        let mut bytes = g.files.bytes + g.ranges.bytes;
        bytes += g
            .inflight
            .iter()
            .map(|h| {
                let r = h.lock().unwrap();
                r.end.saturating_sub(r.pos)
            })
            .sum::<u64>();
        // A worker's unread batch groups remain available to peers even when
        // the main queue is empty. Use the same groups that next() can steal;
        // already-issued requests and groups withdrawn after errors don't count.
        for handle in &g.fast_groups {
            let batch = handle.lock().unwrap();
            for group in &batch.groups {
                evidence.unread_batch_files += group.files.len();
                evidence.unread_batch_bytes += group.bytes;
            }
        }
        bytes += evidence.unread_batch_bytes;
        // Streamed patches waiting for a worker are whole units of work too.
        bytes += g.patches.iter().map(|patch| patch.sent).sum::<u64>();
        let available_files = g.files.len() + evidence.unread_batch_files;
        evidence.remaining_bytes = bytes;
        evidence.queued_files = g.files.len();
        evidence.activity =
            bytes.saturating_add((available_files as u64).saturating_mul(file_credit));
        // Small files are not split, and for queued ones more workers than
        // their directories have room for would only wait. Files that are
        // compared first need no room, but count the same here.
        let (files, unsplit) = match g.room(n) {
            Some(room) => (
                room + evidence.unread_batch_files,
                g.files.bytes + evidence.unread_batch_bytes,
            ),
            None => (available_files, 0),
        };
        evidence.work_units = files + g.patches.len() + g.ranges.len() + g.inflight.len();
        let mut extra_shares = 0usize;
        let mut measured_minimum = self.min_split;
        for handle in &g.inflight {
            let range = handle.lock().unwrap();
            if let Some(split) = range.split {
                measured_minimum = measured_minimum.min(split.minimum);
                // Stealing halves an interval. Count a conservative number
                // of balanced shares, not bytes that are already in flight.
                let shares = range.end.saturating_sub(range.pos) / split.minimum;
                let balanced = shares.checked_ilog2().map_or(0, |n| 1u64 << n);
                extra_shares = extra_shares
                    .saturating_add(balanced.saturating_sub(1).min(usize::MAX as u64) as usize);
            }
        }
        if let Some(workers) = g.upload_workers {
            // Count senders, not their pipeline refills. A probe that
            // already started can still measure its extra senders.
            let uploading = self.uploading.load(Relaxed);
            if uploading > 0 {
                // One sender can hold several pieces awaiting replies.
                // Once the queue drains these cannot occupy idle senders.
                evidence.work_units = evidence.work_units.min(uploading + g.ranges.len());
            }
            let senders = workers.max(uploading);
            // A slow worker can use smaller shares of the unread file,
            // including the queued pieces beyond its current block.
            let queued = if measured_minimum < self.min_split {
                (g.ranges.bytes / measured_minimum).min(g.ranges.len() as u64) as usize
            } else {
                0
            };
            evidence.work_units = evidence.work_units.min(senders + queued);
        }
        evidence.work_units = evidence.work_units.saturating_add(extra_shares);
        evidence.parallel = evidence.work_units >= n
            || bytes - unsplit >= (n as u64).saturating_mul(self.min_split);
        evidence.sufficient = evidence.parallel && evidence.activity >= minimum_activity;
        evidence
    }

    /// Wake waiting workers when a slow ordinary range exposes smaller shares.
    /// Match next()'s lock order and condition-variable predicate.
    pub fn update_range_split(&self, handle: &RangeHandle, split: RangeSplit) {
        if handle.lock().unwrap().split == Some(split) {
            return;
        }
        let guard = self.inner.lock().unwrap();
        handle.lock().unwrap().split = Some(split);
        self.wake_thief_for(&guard, handle);
        self.tune_cv.notify_one();
    }

    /// Hand the unread remainder of an in-flight range back to the queue (a
    /// worker being parked). The caller's range ends at its current position
    /// and drains normally.
    pub fn release_rest(&self, h: &RangeHandle) {
        self.release_suffix(h, None);
    }

    /// Share a lagging download with a waiting reader. Keep the suffix
    /// larger than an ordinary request window so it still streams.
    pub fn share_slow_download(&self, h: &RangeHandle, window: u64) {
        self.release_suffix(h, Some(window));
    }

    /// With no window the worker is leaving and must return everything.
    fn release_suffix(&self, h: &RangeHandle, window: Option<u64>) {
        let mut g = self.inner.lock().unwrap();
        let mut r = h.lock().unwrap();
        if r.end <= r.pos {
            return;
        }
        let mut pos = r.pos;
        if let Some(window) = window {
            // Wait until there is a spare reader for every range still
            // being copied. Leave ordinary stealing and split hints alone.
            if !g.scan_done
                || !g.ranges.is_empty()
                || g.waiting_workers < g.inflight.len()
                || r.split.is_some()
                || r.end - pos >= self.min_split.saturating_mul(2)
            {
                return;
            }
            // Leave two full blocks past the next hash boundary to absorb
            // frames already in flight when the stream is shortened.
            pos = pos
                .div_ceil(self.block)
                .saturating_add(2)
                .saturating_mul(self.block);
            if r.end.saturating_sub(pos) <= window {
                return;
            }
        }
        let (idx, end, split) = (r.idx, r.end, r.split);
        r.end = pos;
        drop(r);
        *g.outstanding.entry(idx).or_insert(0) += 1;
        g.ranges.push((idx, pos, end), split);
        self.wake_takers(g, 1);
    }

    /// Return an assignment claimed while a worker was being retired, before
    /// it issued any requests. Keep the work visible throughout the handoff.
    pub fn return_unstarted(&self, item: Item) {
        let g = match item {
            Item::Exit => return,
            Item::File(idx) => {
                let size = self.jobs.lock().unwrap()[idx].entry.size;
                let mut g = self.inner.lock().unwrap();
                g.probing -= 1;
                g.large_probing.remove(&idx);
                g.files.leave(idx, None);
                let small_limit = self.small_file_limit.load(Relaxed);
                if size > small_limit {
                    self.mark_large_work(&mut g, small_limit);
                }
                g.files.push((size, Reverse(FileOrder::new(idx))));
                g
            }
            Item::Range(handle) => {
                let mut g = self.inner.lock().unwrap();
                g.inflight.retain(|h| !Arc::ptr_eq(h, &handle));
                let range = handle.lock().unwrap();
                // The queued range keeps the assignment's outstanding share.
                g.ranges
                    .push((range.idx, range.pos, range.end), range.split);
                drop(range);
                g
            }
            Item::Finish { idx, matched } => {
                let mut g = self.inner.lock().unwrap();
                g.finishes.push((idx, matched));
                g.finishing -= 1;
                g
            }
            Item::Patch(patch) => {
                let mut g = self.inner.lock().unwrap();
                g.patches.push_front(patch);
                g.patching -= 1;
                g
            }
        };
        self.wake_takers(g, 1);
    }

    #[cfg(test)]
    pub fn next(&self) -> Item {
        self.take(true, None)
            .expect("a waiting take returns an item")
    }

    /// `next` without waiting: None when there is no work yet, though the
    /// copy has not finished.
    #[cfg(test)]
    pub fn try_next(&self) -> Option<Item> {
        self.take(false, None)
    }

    /// A borrowed control owns the destination stages and cannot reconnect.
    /// Give it only the large file and its queued ranges. Ordinary workers
    /// can retry a companion batch even if its reply was lost.
    pub fn take(&self, wait: bool, upload_only: Option<usize>) -> Option<Item> {
        let mut g = self.inner.lock().unwrap();
        let mut woken = false;
        loop {
            if g.abort {
                self.tune_cv.notify_one();
                return Some(Item::Exit);
            }
            let released = g.scan_done || g.work_released;
            if released {
                let queued = match upload_only {
                    Some(idx) => g.ranges.pop_for(idx),
                    None => g.ranges.pop(),
                };
                if let Some((idx, off, end, split)) = queued {
                    let range = g.claim_range(idx, off, end, split);
                    self.wake_thief_for(&g, &range);
                    return Some(Item::Range(range));
                }
            }
            if let Some(idx) = upload_only.filter(|_| released) {
                // A shared upload is fully planned, with the largest file first.
                if g.files
                    .peek()
                    .is_some_and(|(_, Reverse(order))| order.index() == idx)
                {
                    let (size, _) = g.files.pop().expect("peeked above");
                    g.probing += 1;
                    if size > self.small_file_limit.load(Relaxed) {
                        g.large_probing.insert(idx);
                    }
                    return Some(Item::File(idx));
                }
                if woken {
                    self.cv.notify_one();
                }
            } else if released {
                if let Some((idx, matched)) = g.finishes.pop() {
                    g.finishing += 1;
                    return Some(Item::Finish { idx, matched });
                }
                // Other paths take queued files without counting them off.
                g.unannounced_files = g.unannounced_files.min(g.files.len());
                if let Some((size, Reverse(order))) = g.files.pop() {
                    // A file queued in a burst has no wakeup of its own: a
                    // worker woken for other work that takes it spends that
                    // work's wakeup, which the burst's end issues again.
                    if g.unannounced_files > 0 {
                        g.unannounced_files -= 1;
                        g.spent_wakeups += usize::from(woken);
                    }
                    let idx = order.index();
                    g.probing += 1;
                    if size > self.small_file_limit.load(Relaxed) {
                        g.large_probing.insert(idx);
                    }
                    g.files.enter(idx, size);
                    return Some(Item::File(idx));
                }
                // A streamed patch is queued work, taken before work is
                // stolen from another worker.
                if let Some(patch) = g.patches.pop_front() {
                    g.patching += 1;
                    return Some(Item::Patch(patch));
                }
                if let Some(h) = self.steal(&mut g) {
                    return Some(Item::Range(h));
                }
                if let Some(idx) = self.steal_fast_group(&mut g) {
                    return Some(Item::File(idx));
                }
            }
            if g.finished() {
                self.tune_cv.notify_one();
                return Some(Item::Exit);
            }
            if !wait {
                return None;
            }
            g.waiting_workers += 1;
            #[cfg(test)]
            {
                g.waits += 1;
            }
            if g.is_stuck() {
                // This is the last worker to wait, and would forever. That takes a
                // mistake in syq. Wait some seconds in case work still comes, then end
                // the copy.
                let (inner, waited) = self.cv.wait_timeout(g, Self::STUCK).unwrap();
                g = inner;
                if waited.timed_out() && g.is_stuck() {
                    self.give_up(g);
                    g = self.inner.lock().unwrap();
                }
            } else {
                g = self.cv.wait(g).unwrap();
            }
            g.waiting_workers -= 1;
            woken = true;
        }
    }

    /// Split the in-flight range with the most left to read. The scheduler
    /// lock fixes every range's end and split policy, but an owner claims
    /// reads under its range's lock alone, so the range is checked again
    /// once locked to split. An owner only moves forward, so a range that no
    /// longer splits never splits again, and the search ends.
    fn steal(&self, g: &mut Inner) -> Option<RangeHandle> {
        self.steal_down_to(u64::MAX, g)
    }

    /// Steal for a worker that must not be idle, even what is too short to split
    /// for others.
    pub fn take_part(&self) -> Option<Item> {
        let mut g = self.inner.lock().unwrap();
        self.steal_down_to(self.block, &mut g).map(Item::Range)
    }

    fn steal_down_to(&self, least: u64, g: &mut Inner) -> Option<RangeHandle> {
        loop {
            let mut best: Option<(u64, usize)> = None;
            for (i, h) in g.inflight.iter().enumerate() {
                let r = h.lock().unwrap();
                let rem = r.end.saturating_sub(r.pos);
                if best.is_none_or(|(b, _)| rem > b)
                    && self.split_point_down_to(least, &r).is_some()
                {
                    best = Some((rem, i));
                }
            }
            let (_, i) = best?;
            let victim = g.inflight[i].clone();
            let mut r = victim.lock().unwrap();
            let Some(split) = self.split_point_down_to(least, &r) else {
                continue;
            };
            let (idx, old_end, policy) = (r.idx, r.end, r.split);
            r.end = split;
            let victim_splits = self.split_point(&r).is_some();
            drop(r);
            *g.outstanding.entry(idx).or_insert(0) += 1;
            let stolen = g.claim_range(idx, split, old_end, policy);
            // Each part that can still be split is an item of its own.
            if victim_splits && g.waiting_workers > 0 {
                self.cv.notify_one();
            }
            self.wake_thief_for(g, &stolen);
            return Some(stolen);
        }
    }

    /// Pop further queued files no larger than `max_size` (largest-first order
    /// means once the top is small, everything left is). Each is marked as
    /// being probed, like `Item::File`.
    #[cfg(test)]
    pub fn take_small(&self, max_size: u64, max_n: usize, max_bytes: u64) -> Vec<usize> {
        let mut g = self.inner.lock().unwrap();
        Self::take_small_group(
            &mut g,
            None,
            0..=max_size,
            max_n,
            max_bytes,
            1,
            self.small_file_limit.load(Relaxed),
        )
    }

    pub fn take_small_near(
        &self,
        first: usize,
        max_size: u64,
        max_n: usize,
        max_bytes: u64,
    ) -> Vec<usize> {
        self.take_sizes_near(first, 0..=max_size, max_n, max_bytes)
    }

    /// Take files of these sizes only, and leave smaller ones to batches of
    /// their own.
    pub fn take_sizes_near(
        &self,
        first: usize,
        sizes: std::ops::RangeInclusive<u64>,
        max_n: usize,
        max_bytes: u64,
    ) -> Vec<usize> {
        let mut g = self.inner.lock().unwrap();
        Self::take_small_group(
            &mut g,
            Some(first),
            sizes,
            max_n,
            max_bytes,
            1,
            self.small_file_limit.load(Relaxed),
        )
    }

    /// Take additional files for this worker to probe. Bound both the
    /// number of replies and the amount of source work sent ahead.
    pub fn take_probe_peers(
        &self,
        first: usize,
        active: usize,
        max_n: usize,
        max_bytes: u64,
    ) -> Vec<usize> {
        let mut g = self.inner.lock().unwrap();
        Self::take_small_group(
            &mut g,
            Some(first),
            0..=max_bytes,
            max_n,
            max_bytes,
            active,
            self.small_file_limit.load(Relaxed),
        )
    }

    fn take_small_group(
        g: &mut Inner,
        first: Option<usize>,
        sizes: std::ops::RangeInclusive<u64>,
        max_n: usize,
        max_bytes: u64,
        active: usize,
        small_limit: u64,
    ) -> Vec<usize> {
        let (min_size, max_size) = sizes.into_inner();
        let Inner {
            files,
            large_probing,
            ..
        } = g;
        // For probe look-ahead, leave each active worker an equal share.
        // Count the file already claimed and choose under the queue lock.
        let max_n = if active > 1 {
            max_n.min(((files.len() + 1) / active).saturating_sub(1))
        } else {
            max_n
        };
        let mut group = first.map(|idx| files.group_of[idx]);
        let mut out = Vec::new();
        let mut bytes = 0u64;
        while out.len() < max_n {
            // Exhaust nearby siblings before moving on, but do not turn a
            // tree of singleton directories into one-file network requests.
            if group.is_some_and(|group| files.groups[group].is_empty()) {
                group = files.next_group();
            }
            let Some(selected) = group.or_else(|| files.next_group()) else {
                break;
            };
            let Some(&head) = files.groups[selected].peek() else {
                break;
            };
            if head.size() < min_size && group.take().is_some() {
                // Only smaller files are left in this directory.
                continue;
            }
            if head.size() < min_size || head.size() > max_size || head.size() > max_bytes - bytes {
                break;
            }
            // This lock excludes other queue users for the entire batch.
            // Update the global directory head once, after draining siblings.
            files.change(selected, |files| {
                let heap = &mut files.groups[selected];
                while out.len() < max_n {
                    let Some(next) = heap.peek() else {
                        break;
                    };
                    let (size, idx) = (next.size(), next.idx);
                    if size < min_size || size > max_size || size > max_bytes - bytes {
                        break;
                    }
                    heap.pop();
                    bytes += size;
                    out.push(idx);
                    if size > small_limit {
                        large_probing.insert(idx);
                    }
                    if first.is_none() {
                        // The test-only global order must reconsider every head.
                        break;
                    }
                }
            });
        }
        files.bytes -= bytes;
        files.count -= out.len();
        g.probing += out.len();
        out
    }

    /// Claim one same-file range only when a worker can issue its next read.
    /// Leave work for peers waiting in `next`, without reserving another range
    /// for workers already busy. A peer returning to the queue competes normally
    /// with these bounded, immediately issued claims.
    pub fn take_short_range(&self, idx: usize, max_size: u64) -> Option<RangeHandle> {
        if max_size == 0 {
            return None;
        }
        match self.range_work(idx, Some(max_size)) {
            RangeWork::Cancelled => None,
            RangeWork::Ready(next) => next,
        }
    }

    /// Combine the pipeline's failure, abort and optional refill probes. A
    /// draining window still observes cancellation without three lock visits.
    pub fn range_work(&self, idx: usize, max_size: Option<u64>) -> RangeWork {
        let mut g = self.inner.lock().unwrap();
        if g.abort || g.is_given_up(idx) {
            return RangeWork::Cancelled;
        }
        let next = max_size.filter(|size| *size > 0).and_then(|size| {
            if g.ranges.len() <= g.waiting_workers {
                return None;
            }
            let (idx, off, end, split) = g.ranges.take_short(idx, size)?;
            let range = g.claim_range(idx, off, end, split);
            self.wake_thief_for(&g, &range);
            Some(range)
        });
        RangeWork::Ready(next)
    }

    /// After probing a file: register its ranges. Returns the handle for the
    /// first range (already marked in flight) or None if nothing to transfer.
    pub fn ranges_ready(&self, idx: usize, ranges: Vec<(u64, u64)>) -> Option<RangeHandle> {
        self.start_ranges(idx, ranges, None)
    }

    pub fn start_ranges(
        &self,
        idx: usize,
        mut ranges: Vec<(u64, u64)>,
        upload_piece: Option<u64>,
    ) -> Option<RangeHandle> {
        let is_large = self.is_large_job(idx);
        let mut g = self.inner.lock().unwrap();
        g.probing -= 1;
        let was_large = g.large_probing.remove(&idx) || is_large;
        // A small companion can reach the per-file path on a retry.
        // Leave the large file's reservation and sender count intact.
        let workers = if self.is_upload_companion(idx) {
            0
        } else {
            g.defer_spare_until_ranges = false;
            g.upload_workers = None;
            self.initial_range_workers.swap(0, Relaxed) as u64
        };
        // Expose the initial parallelism before any worker's progress
        // makes balanced stealing impossible.
        if workers > 1 && (g.files.is_empty() || self.shares_upload(idx)) && ranges.len() == 1 {
            let (start, end) = ranges[0];
            // While SSH channels or independent logins open, let the first
            // workers refill their pipelines. Count the senders, not the
            // pieces, and bound the queue to 16 pieces per worker.
            if let Some(piece) =
                upload_piece.filter(|&n| start == 0 && end.div_ceil(n) <= 16 * workers)
            {
                g.upload_workers = Some(workers as usize);
                ranges = (0..end.div_ceil(piece))
                    .map(|i| (i * piece, ((i + 1) * piece).min(end)))
                    .collect();
            } else if start.is_multiple_of(self.block) {
                // Ordinary reservations preserve the minimum split size.
                let blocks = (end - start) / self.block;
                let parts = workers
                    .min(blocks / self.min_split.div_ceil(self.block))
                    .max(1);
                if parts > 1 {
                    ranges.clear();
                    let mut off = start;
                    for part in 0..parts {
                        let n = blocks / parts + u64::from(part < blocks % parts);
                        let limit = if part + 1 == parts {
                            end
                        } else {
                            off + n * self.block
                        };
                        ranges.push((off, limit));
                        off = limit;
                    }
                }
            }
        }
        if !ranges.is_empty() {
            g.outstanding.insert(idx, ranges.len() as u32);
            if was_large {
                g.large_ranges.insert(idx);
            }
        }
        let mut it = ranges.into_iter();
        let first = it
            .next()
            .map(|(off, end)| g.claim_range(idx, off, end, None));
        let queued = it.as_slice().len();
        g.ranges.extend(idx, it.as_slice());
        // The first range is a thief's item while it can be split.
        let splits = first
            .as_ref()
            .is_some_and(|first| self.split_point(&first.lock().unwrap()).is_some());
        if first.is_none() {
            self.note_if_small_only(&mut g);
        }
        self.wake_takers(g, queued + usize::from(splits));
        first
    }

    /// Mark a range finished; true if this completed the file.
    pub fn range_done(&self, h: &RangeHandle) -> bool {
        let mut g = self.inner.lock().unwrap();
        g.inflight.retain(|x| !Arc::ptr_eq(x, h));
        let idx = h.lock().unwrap().idx;
        let n = g.outstanding.get_mut(&idx).expect("outstanding");
        *n -= 1;
        let done = *n == 0;
        if done {
            g.outstanding.remove(&idx);
            g.large_ranges.remove(&idx);
        }
        let publish = done && !g.abort && !g.failed.contains(&idx);
        self.note_if_small_only(&mut g);
        self.wake_takers(g, 0);
        publish
    }

    /// Mark a range finished and atomically claim publication tracking when
    /// this completes the file, leaving no gap before `publish` runs.
    pub fn range_done_for_publish(self: &Arc<Self>, h: &RangeHandle) -> Option<PublicationGuard> {
        let mut g = self.inner.lock().unwrap();
        g.inflight.retain(|x| !Arc::ptr_eq(x, h));
        let idx = h.lock().unwrap().idx;
        let n = g.outstanding.get_mut(&idx).expect("outstanding");
        *n -= 1;
        let done = *n == 0;
        let was_large = if done {
            g.outstanding.remove(&idx);
            g.large_ranges.remove(&idx)
        } else {
            false
        };
        let publish = done && !g.abort && !g.failed.contains(&idx);
        let guard = publish.then(|| self.count_publication(&mut g, was_large));
        if !(publish && was_large) {
            self.note_if_small_only(&mut g);
        }
        self.wake_takers(g, 0);
        guard
    }

    /// A connection died while it copied this range, of which all before `start` is
    /// written. Put the rest of its claimed interval back without changing
    /// `outstanding`: the replacement carries the failed handle's existing share.
    pub fn retry_range(&self, h: &RangeHandle, start: u64) {
        let mut g = self.inner.lock().unwrap();
        g.inflight.retain(|candidate| !Arc::ptr_eq(candidate, h));
        let range = h.lock().unwrap();
        let mut added = 1;
        if start < range.end {
            g.ranges.push((range.idx, start, range.end), range.split);
        } else {
            let n = g.outstanding.get_mut(&range.idx).expect("outstanding");
            *n -= 1;
            if *n == 0 {
                g.outstanding.remove(&range.idx);
                g.large_ranges.remove(&range.idx);
                g.finishes.push((range.idx, None));
            } else {
                added = 0;
            }
        }
        drop(range);
        self.wake_takers(g, added);
    }

    /// Release a claimed publication after completion, failure, or queuing its
    /// retry. Keep it visible until then so other workers cannot exit early.
    pub fn finish_done(&self) {
        let mut g = self.inner.lock().unwrap();
        g.finishing -= 1;
        self.note_if_small_only(&mut g);
        self.wake_takers(g, 0);
        self.tune_cv.notify_one();
    }

    /// Leave streamed patches for any worker to take, as soon as one is idle.
    /// The worker that compared their files still holds them until it ends
    /// its batch, which it does after taking back those no other worker took
    /// (`take_back_patch`).
    pub fn share_patches(&self, patches: Vec<SharedPatch>) {
        if patches.is_empty() {
            return;
        }
        let added = patches.len();
        let mut g = self.inner.lock().unwrap();
        g.patches.extend(patches.into_iter().map(Box::new));
        self.wake_takers(g, added);
    }

    /// When fewer than two files per worker remain, taking them back
    /// early can leave a slow connection alone with the last few files.
    /// Keep filling the ordinary read windows while there is enough work
    /// in the queue for another doubling.
    pub fn download_tail(&self, active: usize) -> bool {
        if active < 2 {
            return false;
        }
        let g = self.inner.lock().unwrap();
        g.files.len() + g.patches.len() < active.saturating_mul(2)
    }

    /// Take back a streamed patch that the comparison batch `compared_in`
    /// shared and no other worker has taken. That batch still holds the
    /// file, so it is not counted as claimed. A patch left by a batch that
    /// has ended, as when its connection failed, is taken only through
    /// `next`.
    pub fn take_back_patch(&self, compared_in: u64) -> Option<Box<SharedPatch>> {
        let mut g = self.inner.lock().unwrap();
        let position = g
            .patches
            .iter()
            .position(|patch| patch.compared_in == compared_in)?;
        g.patches.remove(position)
    }

    /// A claimed streamed patch is settled: its file is complete, failed, or
    /// queued again.
    pub fn patch_done(&self) {
        let mut g = self.inner.lock().unwrap();
        g.patching -= 1;
        self.note_if_small_only(&mut g);
        self.wake_takers(g, 0);
        self.tune_cv.notify_one();
    }

    /// Final publication is separate from range accounting so a lost
    /// Finalize response can be retried on a fresh connection.
    pub fn requeue_finish(&self, idx: usize, matched: Option<MetadataOutcome>) {
        let large = self.is_large_job(idx);
        let mut g = self.inner.lock().unwrap();
        if large {
            let small_limit = self.small_file_limit.load(Relaxed);
            self.mark_large_work(&mut g, small_limit);
        } else if self.mixed_small_limit.load(Acquire) < u64::MAX {
            g.small_only_since = None;
            g.mixed_slow_reads = None;
            self.has_mixed_slow_reads.store(false, Release);
        }
        g.finishes.push((idx, matched));
        self.wake_takers(g, 1);
    }
}

#[cfg(test)]
pub(crate) mod tests;
