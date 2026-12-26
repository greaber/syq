//! Replaced files up to `PATCH_MAX_FILE` bytes are compared before any
//! contents are sent, in groups that flow through three requests:
//!
//! 1. the destination hashes the blocks of the files they would replace
//!    (`HashExistingBatch`);
//! 2. the source reads each file once and returns only the blocks whose
//!    hashes differ (`ReadDifferingBatch`);
//! 3. the destination publishes each file from those blocks and the
//!    matching blocks of the file it replaces, which must be unchanged since
//!    they were hashed, or keeps a file that matched whole and still does
//!    (`PatchSmallBatch`).
//!
//! Groups are pipelined through these stages, so a run of files costs about
//! one round trip of lead time rather than round trips per file. Groups are
//! small and many are in flight (`COMPARE_WINDOW`). An in-process source's
//! reply moves on before the next read, so a worker holds one group's data
//! at a time; a remote source's replies are bounded by its connection's
//! reply queue.
//!
//! The source returns no data for a file whose differences exceed one
//! patch (`MAX_DIFFERING_FILE_BYTES`) or the remaining space in a compact
//! reply (`COMPACT_PATCH_BYTES` for the group). On automatic uploads
//! each such file can take one other changed file from its group into
//! the stream to limit the receiver's backlog. After the grouped replies
//! finish, `PatchBegin` sends the patch without data. Its differing blocks
//! follow as they are read from the source in `PatchData` pieces.
//! `PatchEnd` publishes the patch or abandons it
//! when the source changed while it was read. A destination connection
//! carries nothing else while a patch is open on it, so a worker streams
//! its patches one after another, each next one beginning as the last ends.
//! Pieces are pipelined. From a remote source, sixteen are read ahead, or
//! more within `STREAM_READ_AHEAD_BYTES`, and never more than
//! `STREAM_BUFFER_BYTES`. Those sent await their acknowledgments within the
//! destination's reply queue and `UNACKNOWLEDGED_PIECE_BYTES`: scattered
//! changes make pieces of a single block, so a stream needs many of them in
//! flight to fill a long link.
//!
//! New remote files use the same pipeline. Their first request checks for
//! an earlier partial without reading any blocks. A confirmed fresh file
//! streams directly from the source, with no comparison read. A partial
//! or an inconclusive lookup goes to the ordinary resume path instead. There
//! is no such request, and no wait for its reply, if no partial can be there
//! (`FileJobData::no_partials`), except for uploads over TCP
//! (`Worker::asks_for_partial`).
//! One that this copy leaves there, as when a connection is lost, goes to the
//! resume path as well (`stream_patches`).
//!
//! A worker streams the first of its batch's patches itself and leaves the
//! others in the queue (`Sched::share_patches`), for workers that have
//! nothing else to do. It takes back each one no other worker has taken as
//! its last stream's pieces are read, so its patches still follow one
//! another on its connection. A patch another worker takes is streamed on
//! that worker's connection. Its begin names the batch that compared the
//! file, so that the receiver, which serves every connection of a copy,
//! uses the lease that comparison took; if the comparing connection has let
//! it go, the receiver reads back the blocks the stage takes from the file
//! it replaces.
//!
//! Each file is complete, and counts as progress, as soon as the reply that
//! keeps or publishes it arrives, not when its batch ends; a streamed patch's
//! pieces count as they are acknowledged, and no longer count if the patch is
//! not published. Once the copy is aborted, nothing further is sent for the
//! groups in flight, as the per-file path publishes nothing after an abort.
//!
//! Under `--in-place=update`, an existing file the copy updates in place
//! goes through the same groups, up to `IN_PLACE_MAX_FILE`. An edit
//! larger than a compact reply travels in pieces, with the receiver
//! collecting a single complete patch before it writes anything.
//! The patch asks the receiver to write the new
//! blocks into the file where it can vouch for it, judged as it writes
//! (`SmallPatch::update_in_place`). The receiver otherwise publishes the
//! patch through a stage, as for any replaced file, and says why; the file
//! is counted as replaced for that reason. A file whose write fails once the
//! receiver began it fails, as on the per-file path. As there, only the
//! blocks that differ are written with block reuse; `--compare hash` alone only
//! decides whether the file is unchanged, and one that differs is copied
//! whole on the per-file path; without either, the file is not compared,
//! and its whole contents are sent in its group and written over it.
//!
//! Under `--if-exists=error-if-different` a group asks the source only
//! whether each file matches. One that differs is reported, and one that
//! matches is patched with `SmallPatch::keep_only`: the receiver keeps it or
//! writes nothing. A file it does not keep, as one that changed after it was
//! compared, is compared again on the per-file path. The sources of the files
//! kept are checked once more before those files count as complete, as the
//! per-file path does.

use super::*;
use crate::proto::{COMPACT_PATCH_BYTES, PATCH_PIECE_BYTES};
use crate::sched::SharedPatch;
use crate::transfer_tuning::COMPARE_WINDOW;

/// Each batch of groups gets its own number, so that a receiver can let go
/// of what it holds for the files of an earlier one on the same connection
/// (`Request::HashExistingBatch::batch`).
static NEXT_COMPARE_BATCH: AtomicU64 = AtomicU64::new(1);

/// The size of the blocks that grouped comparisons hash. An explicit
/// comparison block size applies here too.
pub(super) fn patch_block(opts: &Opts) -> u64 {
    if opts.block_explicit || opts.tuning.comparison_block_size.is_some() {
        opts.block
    } else if opts.restricted_source && !opts.reuses_blocks() {
        // One comparison block covers any whole file that fits in the reply,
        // so a change sends the entire file exactly once.
        crate::proto::MAX_DIFFERING_FILE_BYTES
    } else {
        opts.block.min(PATCH_BLOCK)
    }
}

/// Most piece data a worker reads ahead of sending it while streaming a
/// patch: as much as a group's patches hold.
const STREAM_BUFFER_BYTES: u64 = crate::proto::MAX_DIFFERING_FILE_BYTES;
/// Limit each side of the pipeline, including the bytes queued by TCP.
const COMPACT_STREAM_BYTES: u64 = 12 * COMPACT_PATCH_BYTES;
/// If even one compact worker exceeds the estimate, halve the usual
/// allowance for a download. Large whole files can use separate reads.
const MINIMUM_DOWNLOAD_BYTES: u64 = STREAM_BUFFER_BYTES / 2;
/// Most piece data a worker reads ahead from a remote source once sixteen
/// reads await replies (and never more than `STREAM_BUFFER_BYTES`): enough
/// for scattered single-block pieces to fill a long link, while what waits
/// for a stalled destination stays near what sixteen such reads held.
const STREAM_READ_AHEAD_BYTES: u64 = 2 << 20;

/// Most piece data a worker has sent and the destination not yet
/// acknowledged while streaming patches: what sixteen full pieces carry.
/// The worker does not keep the pieces it sent: each is written to its
/// connection before it reads another, and a receiver decodes only a few
/// requests ahead of the one it serves. A piece is one whole comparison
/// block when that is larger, so every piece fits the bound.
const UNACKNOWLEDGED_PIECE_BYTES: u64 = 16 * PATCH_PIECE_BYTES;
const _: () = assert!(PATCH_PIECE_BYTES <= UNACKNOWLEDGED_PIECE_BYTES);
const _: () = assert!(crate::proto::MAX_HASH_BLOCK_BYTES <= UNACKNOWLEDGED_PIECE_BYTES);

/// Replies a stream leaves room for in its connections' reply queues: those
/// still owed for requests sent before it began, such as a deferred
/// publication's check or finalize, or the connection's setup.
const OWED_REPLIES: usize = COMPARE_WINDOW;
const _: () = assert!(super::publication::DEFERRED_PUBLICATIONS < OWED_REPLIES);
const _: () = assert!(super::publication::DEFERRED_MATCHES < OWED_REPLIES);

/// Pieces and reads a stream may have awaiting replies on a connection whose
/// reader queues `queue` replies: the queue less the room for replies still
/// owed, so that the reader never stops reading replies while the worker
/// sends, and never fewer than sixteen, or the whole queue if it is smaller.
pub(super) fn stream_window(queue: usize) -> usize {
    queue
        .saturating_sub(OWED_REPLIES)
        .max(queue.min(COMPARE_WINDOW))
}

/// Number of whole-file replies a compact worker can have in flight,
/// including changed data still awaiting publication. A single reply
/// may use up to 1.5 times the target. Round up on some groups and
/// down on others, so one byte above half the target doesn't halve
/// the window. Reserving room for one more group keeps the rounded
/// peak within 1.5 times the target, with room for at least one reply.
fn compact_reply_slots(largest: u64, group: usize, limit: u64) -> usize {
    debug_assert!((1..=limit + limit / 2).contains(&largest));
    let target = (limit + limit / 2 - largest).min(limit).max(largest);
    // Difference between successive rounded totals. Group numbers are
    // positions within a single batch.
    let total = |n: u64| (n * target + largest / 2) / largest;
    (total(group as u64 + 1) - total(group as u64)) as usize
}

#[test]
fn compact_reply_width_is_bounded_and_gradual_at_whole_group_sizes() {
    // At 8 MiB + 1 the worker should usually still send two. At
    // 10 MiB it can overlap a second reply on some groups.
    let mib = 1 << 20;
    let slots = |size| {
        (0..100)
            .map(|i| compact_reply_slots(size, i, STREAM_BUFFER_BYTES))
            .sum::<usize>()
    };
    for n in [2, 3, 4] {
        let size = STREAM_BUFFER_BYTES / n;
        for near in [size - 1, size, size + 1] {
            assert_eq!(slots(near), n as usize * 100);
        }
    }
    assert_eq!(slots(10 * mib), 140);
    for size in [12 * mib - 1, 12 * mib, 12 * mib + 1, 16 * mib] {
        assert_eq!(slots(size), 100);
    }
    for (limit, largest) in [
        (MINIMUM_DOWNLOAD_BYTES, COMPACT_STREAM_BYTES),
        (STREAM_BUFFER_BYTES, STREAM_BUFFER_BYTES),
    ] {
        for size in (mib..=largest).step_by(64 << 10) {
            for group in 0..100 {
                let count = compact_reply_slots(size, group, limit) as u64;
                assert!(count >= 1);
                assert!(count * size <= limit + limit / 2);
            }
        }
        for size in [limit / 2 - 1, limit / 2, limit / 2 + 1] {
            assert_eq!(compact_reply_slots(size, 0, limit), 2);
        }
    }
}

/// Files and source bytes per group.
const COMPARE_GROUP_FILES: usize = 256;
const COMPARE_GROUP_BYTES: u64 = 4 << 20;
/// Files up to this size are compared and patched in groups. A larger file
/// takes the per-file path, whose ranges several workers can share.
const PATCH_MAX_FILE: u64 = crate::proto::MAX_PATCH_FILE_BYTES;
// Every group fits what a receiver patches in one batch
// (`proto::patch_batch_fits`): several files hold at most
// `COMPARE_GROUP_BYTES`, and a larger file, of at most `PATCH_MAX_FILE`,
// makes a group of its own.
const _: () = assert!(COMPARE_GROUP_BYTES <= crate::proto::MAX_READ_BYTES);
/// Files up to this size are compared in groups under
/// `--if-exists=error-if-different`. The per-file path hashes both files at
/// once, where a group's source waits for the destination's hashes: on a
/// fast link, larger files take longer in groups.
const PROTECTED_MAX_FILE: u64 = 512 << 10;
/// Files up to this size are compared in groups on the same host without block
/// reuse. For small ones the per-file path mostly passes requests back and
/// forth. From about four times this size on it is as fast, as it hashes both
/// files at once.
const LOCAL_MAX_FILE: u64 = 64 << 10;
/// Files per group there. A batch of `LOCAL_GROUP_FILES` has several, so that the
/// source is read while the destination goes on with the next one.
const LOCAL_COMPARE_FILES: usize = LOCAL_GROUP_FILES / 4;
/// Comparison block of the grouped path unless one is configured. A small
/// edit then costs this much, not a whole default comparison block.
const PATCH_BLOCK: u64 = crate::proto::MIN_HASH_BLOCK_BYTES;
/// Files up to this size that `--in-place=update` updates in place are
/// compared in groups. The receiver can collect the differing blocks
/// of one such file before writing, even when they arrive in pieces.
const IN_PLACE_MAX_FILE: u64 = crate::proto::MAX_DIFFERING_FILE_BYTES;

/// What comparing one file decided.
pub(super) enum Compared {
    /// The destination already held the source's contents and was kept, with
    /// the kept inode when the publication flags asked for it.
    Kept(KeptFile),
    /// Published from `sent` new bytes and `reused` bytes of the file it
    /// replaced, the new bytes `streamed` in pieces, or, under
    /// `--in-place=update`, written into that file. `replaced` says why the
    /// receiver replaced the file rather than change it in place.
    Published {
        identity: Option<(u64, u64)>,
        sent: u64,
        reused: u64,
        streamed: bool,
        replaced: Option<crate::proto::ReplaceReason>,
    },
    /// The source changed after it was planned, to this or nothing.
    SourceChanged(Option<Entry>),
    /// Compare individually, retaining block reuse and partial recovery.
    ComparePerFile,
    /// The file could not be compared or patched: replace it whole.
    Differs,
    /// The destination no longer met the patch's target condition, as when
    /// keeping another name of the same file changed it: compare it again,
    /// under a fresh condition.
    StaleCondition,
    /// The destination already held the source's contents, but keeping it
    /// failed: a file error, as for a content-identical per-file finish.
    KeepFailed(WireError),
    /// The receiver began updating the file in place, and that failed: a
    /// file error, as when an in-place file's write fails on the per-file
    /// path.
    UpdateFailed(WireError),
    /// A new file has no comparison basis to refresh. A failed
    /// publication must be reported, even if a later stream disconnects.
    PublishFailed(WireError),
    /// The destination holds other contents, which the copy may not replace
    /// (`--if-exists=error-if-different`): a file error.
    Conflicts,
    /// Completed or failed when the receiver's final reply arrived.
    Completed,
    /// Its patch was left for any worker to stream, and the worker that
    /// takes it settles the file.
    Shared,
}

#[derive(Clone, Copy)]
enum Stage {
    Hash,
    Read,
    Patch,
}

/// A file of a group sent to be read.
struct PendingRead {
    /// Its position in the batch.
    file: usize,
    /// The destination's block hashes, and the fingerprint of the file they
    /// came from.
    expected: Vec<ContentDigest>,
    basis: Option<FileFingerprint>,
    /// The comparison only decides whether the file is unchanged.
    compare_only: bool,
}

/// A file of which more differs than one patch carries: its patch, without
/// data, until it is sent, the new and reused bytes it publishes, and the
/// batch that compared it.
struct Streamed {
    file: usize,
    patch: Option<SmallPatch>,
    sent: u64,
    reused: u64,
    compared_in: u64,
}

/// The ranges of a patch's differing blocks, in file order, each of whole
/// blocks and at most `piece` bytes.
fn differing_ranges(patch: &SmallPatch, piece: u64) -> Vec<(u64, u32)> {
    let SmallPatch {
        len, block, reuse, ..
    } = patch;
    let mut ranges = Vec::new();
    let mut index = 0;
    while index < reuse.len() {
        if reuse[index].is_some() {
            index += 1;
            continue;
        }
        let mut start = index as u64 * block;
        while index < reuse.len() && reuse[index].is_none() {
            index += 1;
        }
        let end = (index as u64 * block).min(*len);
        while start < end {
            let range = piece.min(end - start);
            ranges.push((start, range as u32));
            start += range;
        }
    }
    ranges
}

/// Where a streamed patch's request stands on its connection.
enum StreamStep {
    /// A piece read from the source, at its offset and length.
    Piece(usize, u64, u32),
    /// The patch's begin, or a piece of this length, sent to the destination.
    Begin(usize),
    Ack(usize, u32),
    /// The source's metadata read after the patch's last piece.
    Recheck(usize),
    End {
        index: usize,
        commit: bool,
    },
}

/// The piece data sent to the destination and not yet acknowledged.
fn unacknowledged(
    destination: &std::collections::VecDeque<(StreamStep, std::time::Instant)>,
) -> u64 {
    destination
        .iter()
        .map(|(step, _)| match step {
            StreamStep::Ack(_, len) => u64::from(*len),
            _ => 0,
        })
        .sum()
}

/// What streaming one patch has learned.
#[derive(Default)]
struct StreamState {
    /// A new file has no comparison basis and can leave a resumable prefix.
    new_file: bool,
    /// Its ranges read from the source, and the next to read.
    ranges: Vec<(u64, u32)>,
    next: usize,
    begun: bool,
    /// It cannot be published: a piece failed, or the receiver reported
    /// that the patch did.
    failed: bool,
    /// The receiver refused its begin, so no patch is open there to end.
    refused: bool,
    /// The receiver accepted its begin.
    opened: bool,
    /// The source changed while it was read, to this or nothing.
    changed: Option<Option<Entry>>,
    /// Bytes of its pieces the receiver acknowledged, counted as progress
    /// until the patch is published or fails.
    counted: u64,
}

/// One group's files, as positions in the batch, and what each stage
/// learned about those still in flight.
#[derive(Default)]
struct Group {
    files: Vec<usize>,
    /// Files sent to be read.
    reads: Vec<PendingRead>,
    /// The replies to those of them that came with the listing, by position
    /// (`early_contents::differing`). Only the others are requested.
    early: Vec<Option<DifferingBlocks>>,
    /// Most file data the outstanding read can return.
    read_bytes: u64,
    /// Files sent to be published, and the bytes sent and reused.
    published: Vec<(usize, u64, u64)>,
    /// Changed bytes carried by this group's publication request.
    inline_bytes: u64,
}

impl Worker {
    /// Only automatic whole-file comparisons on approved downloads can
    /// ask for hashes ahead of separate payload reads. All other paths
    /// keep the previous single-charge and in-place comparison rules.
    pub(super) fn whole_reply_limit(&self) -> u64 {
        if self.minimum_download_buffers() && self.overlaps_source_hashes() {
            // A whole-file reply replaces both reads and read-ahead.
            // Keep up to one compact stream inline before switching to
            // separate reads with a smaller window on each side.
            COMPACT_STREAM_BYTES
        } else {
            STREAM_BUFFER_BYTES
        }
    }

    pub(super) fn patch_block(&self) -> u64 {
        patch_block(&self.opts)
    }

    /// Whether the grouped comparison hashes `job`'s destination: always for
    /// a file it replaces or may not replace, and for one
    /// `--in-place=update` writes in place when the per-file path would
    /// compare it, with block reuse or with `--compare hash` at the same
    /// size. Another such file is sent whole, in its group, and written over.
    fn hashes_destination(&self, job: &WorkerJob) -> bool {
        let Some(existing) = job.dst_entry.as_deref() else {
            return false;
        };
        !job.inplace
            || self.opts.protects_existing_contents()
            || self.opts.reuses_blocks()
            || (self.opts.checksum && existing.size() == job.entry.size)
    }

    /// An approved source charges the entire comparison. An approved
    /// receiver accepts in-place updates only in the original group.
    /// Keep a full patch in one reply for either.
    /// Compact whole-file downloads bound these replies separately from
    /// the hash requests (see `compare_small_files`).
    fn compact_reads(&self) -> bool {
        (self.compact_windows || self.automatic_upload())
            && !self.opts.restricted_source
            && !(self.opts.restricted_receiver && self.opts.inplace)
    }

    /// Whether groups only find the files to keep. The per-file path deals with
    /// all others: it reports those that cannot be read, and on the same host
    /// it copies in the kernel.
    fn only_keeps(&self) -> bool {
        self.opts.protects_existing_contents() || self.compares_whole_here()
    }

    /// A file the copy may not replace needs no contents. With whole-file
    /// copies a changed file must be sent in full. An approved source can
    /// compare and send it in one charged request when the whole file is one
    /// block. Larger files use hashes first.
    fn compare_only(&self, job: &WorkerJob) -> bool {
        self.opts.protects_existing_contents()
            || (!self.opts.reuses_blocks()
                && self.hashes_destination(job)
                && !(self.opts.restricted_source && job.entry.size <= self.patch_block()))
    }

    /// An approved source charges the entire grouped comparison, even
    /// when a changed file needs another request for its data. Use the
    /// authorized per-file hashes before spending that allowance instead.
    fn needs_separate_source_read(&self, job: &WorkerJob) -> bool {
        let inline = if self.compact_reads() {
            COMPACT_PATCH_BYTES
        } else {
            self.whole_reply_limit()
        };
        (self.opts.restricted_source && (job.entry.size > inline || self.compare_only(job)))
            || (job.inplace && job.entry.size > inline && !self.hashes_destination(job))
    }

    /// The largest file `--in-place=update` writes in place to compare in
    /// groups.
    pub(super) fn in_place_group_limit(&self) -> u64 {
        // An edit can fit in a compact reply even when the file does
        // not. Without a comparison we already know its full size.
        if self.compact_windows && !self.opts.reuses_blocks() && !self.opts.checksum {
            COMPACT_PATCH_BYTES.min(self.compare_group_limits().0)
        } else {
            self.compare_group_limits().0.min(IN_PLACE_MAX_FILE)
        }
    }

    /// The largest file, and the most source bytes of one group, to compare
    /// in groups.
    pub(super) fn compare_group_limits(&self) -> (u64, u64) {
        let group = if self.compact_windows {
            COMPACT_PATCH_BYTES
        } else {
            COMPARE_GROUP_BYTES
        };
        let file = if self.opts.protects_existing_contents() {
            PROTECTED_MAX_FILE
        } else if self.compares_whole_here() {
            LOCAL_MAX_FILE
        } else {
            PATCH_MAX_FILE
        };
        (file, group)
    }

    /// Whether to ask the receiver for an earlier partial of `job` before it is sent.
    fn asks_for_partial(&self, job: &WorkerJob) -> bool {
        // A direct TCP connection sends no more than ten packets before the first is
        // acknowledged, and then more each round trip. The small ones up to this
        // question make a start with that. If a few connections begin with contents
        // instead, that can take longer than it saves, probably as they meet earlier
        // in a queue on the way and slow down for it.
        !job.no_partials || self.dst.tcp_socket().is_some()
    }

    /// Claim files near `idx` whose destinations can be compared, and
    /// compare them. Kept and published files are complete, most as soon as
    /// their replies arrive; the others return to the queue, those that
    /// failed marked to be replaced whole.
    pub(super) fn compare_small_batch(&mut self, idx: usize) -> Result<()> {
        let first = self.job(idx);
        let fresh_download =
            self.opts.src_remote && !self.opts.dst_remote && first.dst_entry.is_none();
        let (max_file, group_bytes) = self.compare_group_limits();
        // Only differing blocks cross the network, so a batch holds enough
        // groups to keep the pipeline full: two windows of them.
        // New files queue just a layout. Their bytes are bounded by the
        // stream's credits, independently of the size of comparison replies.
        let inline = self.whole_reply_limit();
        let hash_only =
            self.overlaps_source_hashes() && !first.inplace && first.entry.size > inline;
        let max_n = if hash_only {
            self.fast_batch_files.min(COMPARE_WINDOW)
        } else if self.compares_whole_here() {
            // One that takes many before the others have started leaves them
            // nothing to do.
            self.fast_batch_files.min(LOCAL_GROUP_FILES)
        } else {
            self.fast_batch_files
        };
        let batch_bytes = if hash_only {
            // These groups determine whether there is a readable basis.
            // No file data is read from the source in this step.
            max_file * COMPARE_WINDOW as u64
        } else if first.dst_entry.is_none() {
            COMPARE_GROUP_BYTES * 2 * COMPARE_WINDOW as u64
        } else if self.compact_windows && self.overlaps_source_hashes() {
            // A file larger than the compact group forms a group on its
            // own. Keep two windows of these jobs available too. Only
            // the requests admitted below can bring back file contents.
            let groups = 2 * crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH as u64;
            (group_bytes * 2 * COMPARE_WINDOW as u64).max(first.entry.size.min(inline) * groups)
        } else {
            group_bytes * 2 * COMPARE_WINDOW as u64
        };
        let mut batch = vec![idx];
        // A few large files may carry most of a new download's data, or
        // most of what a check of protected files reads.
        // Leave a share for other connections.
        batch.extend(self.sched.take_comparison_peers(
            (idx, first.entry.size),
            self.gate.active(),
            max_n,
            max_file,
            batch_bytes,
            fresh_download && !hash_only || self.opts.protects_existing_contents(),
        ));
        let (batch, others): (Vec<usize>, Vec<usize>) = batch.into_iter().partition(|&i| {
            i == idx
                || (self.compare_candidate(i)
                    && (!hash_only || self.sched.jobs.lock().unwrap()[i].entry.size > inline))
        });
        self.sched.return_comparison_peers(&others);
        self.benchmark.compared_files += batch.len() as u64;
        let (outcomes, result) = self.compare_small_files(&batch);
        // Requeue before releasing the claim, so the queue is never empty
        // while these files are still unfinished.
        let completed = self.settle_outcomes(&batch, outcomes);
        self.sched.complete_fast_batch(batch.len());
        result.and(completed)
    }

    /// Act on what comparing `batch` decided for each file: complete it,
    /// fail it, or queue it again.
    fn settle_outcomes(&mut self, batch: &[usize], outcomes: Vec<Option<Compared>>) -> Result<()> {
        let mut finished = Vec::new();
        let mut kept = Vec::new();
        for (&i, outcome) in batch.iter().zip(outcomes) {
            match outcome {
                Some(Compared::Kept(file)) if self.rechecks_kept(i) => {
                    kept.push((i, file));
                }
                // The receiver did not keep a file the copy may not replace.
                Some(Compared::Differs | Compared::StaleCondition)
                    if self.opts.protects_existing_contents() =>
                {
                    self.sched.jobs.lock().unwrap()[i].compare_per_file = true;
                    self.sched.requeue(i);
                }
                Some(Compared::Differs) => {
                    self.sched.jobs.lock().unwrap()[i].compared = true;
                    self.sched.requeue(i);
                }
                Some(Compared::StaleCondition) => {
                    // The file no longer meets the patch's condition.
                    // Comparing it again as many times as this copy has
                    // names of the file, and once more for a change from
                    // outside, bounds the work for a file that keeps
                    // changing, which is then replaced whole. Names of it
                    // outside this copy do not count.
                    let mut jobs = self.sched.jobs.lock().unwrap();
                    let names = jobs.destination_names(i);
                    let job = &mut jobs[i];
                    job.recompared = job.recompared.saturating_add(1);
                    job.compared = u32::from(job.recompared) > names || job.recompared == u16::MAX;
                    drop(jobs);
                    self.sched.requeue(i);
                }
                Some(Compared::ComparePerFile) => {
                    self.sched.jobs.lock().unwrap()[i].compare_per_file = true;
                    self.sched.requeue(i);
                }
                Some(Compared::SourceChanged(now)) => {
                    let job = self.job(i);
                    self.retry_changed_small(i, &job, now);
                }
                Some(Compared::Completed | Compared::Shared) => {}
                Some(outcome) => finished.push((i, outcome)),
                None => self.sched.requeue(i),
            }
        }
        let completed = finished
            .into_iter()
            .try_for_each(|(i, outcome)| self.complete_compared(i, outcome));
        completed.and(self.recheck_kept(kept))
    }

    /// Whether a kept file's source is checked once more before the file is
    /// complete. The per-file path does so for every file. The groups do for
    /// those they only keep and for one with an expected hash.
    fn rechecks_kept(&self, idx: usize) -> bool {
        self.only_keeps()
            || (!self.opts.mapping_expected_hashes.is_empty()
                && self
                    .opts
                    .has_expected_for(&self.sched.jobs.lock().unwrap()[idx]))
    }

    /// Complete files the receiver kept, once their sources are
    /// known not to have changed meanwhile. One that did is copied again, as
    /// on the per-file path. A check that fails, or cannot be made on these
    /// connections, is left to that path, which makes it for each file.
    pub(super) fn recheck_kept(&mut self, kept: Vec<(usize, KeptFile)>) -> Result<()> {
        type Kept = Vec<(usize, WorkerJob, KeptFile)>;
        if kept.is_empty() {
            return Ok(());
        }
        let mut kept = kept.into_iter().map(|(i, file)| (i, self.job(i), file));
        let mut groups = std::collections::VecDeque::<Kept>::new();
        loop {
            let group: Kept = kept.by_ref().take(COMPARE_GROUP_FILES).collect();
            if group.is_empty() {
                break;
            }
            groups.push_back(group);
        }
        // Once either connection has failed, the source can still owe
        // replies to earlier requests.
        let mut result = if self.transport_dead() {
            Err(anyhow::anyhow!(
                "connection lost before the sources were checked again"
            ))
        } else {
            Ok(())
        };
        let queue = self.src.reply_queue().unwrap_or(COMPARE_WINDOW);
        let window = queue.clamp(1, COMPARE_WINDOW);
        let mut pending = std::collections::VecDeque::new();
        while result.is_ok() {
            while pending.len() < window {
                let Some(group) = groups.pop_front() else {
                    break;
                };
                let request = Request::StatMany {
                    paths: group.iter().map(|(_, job, _)| job.src()).collect(),
                    sources: Some(group.iter().map(|(_, job, _)| job.source()).collect()),
                    follow: false,
                };
                match self.src.send_pending(request) {
                    Ok(reply) => pending.push_back((reply, group)),
                    Err(error) => {
                        groups.push_front(group);
                        result = Err(error);
                        break;
                    }
                }
            }
            if result.is_err() {
                break;
            }
            let Some((reply, group)) = pending.pop_front() else {
                break;
            };
            let checked = self.src.take_reply(reply).and_then(|response| {
                match ok(response, "check kept files' sources")? {
                    Response::Stats(entries) if entries.len() == group.len() => Ok(entries),
                    other => bail!("unexpected response {other:?}"),
                }
            });
            match checked {
                Ok(entries) => result = self.settle_kept(group, entries),
                Err(error) => {
                    self.requeue_kept(group);
                    if self.transport_dead() || crate::conn::is_deferred_request_error(&error) {
                        result = Err(error);
                    }
                }
            }
        }
        for group in pending.into_iter().map(|(_, group)| group).chain(groups) {
            self.requeue_kept(group);
        }
        result
    }

    /// Complete each kept file whose source is as it was compared, `entries`
    /// holding what the sources are now.
    fn settle_kept(
        &mut self,
        group: Vec<(usize, WorkerJob, KeptFile)>,
        entries: Vec<Option<Entry>>,
    ) -> Result<()> {
        for ((i, job, file), now) in group.into_iter().zip(entries) {
            if !self.opts.source_changed(&job.entry, now.as_ref()) {
                self.complete_compared(i, Compared::Kept(file))?;
                continue;
            }
            self.count_kept(&job);
            if let Err(error) = self.source_unchanged(i, &job, DestinationAtRecheck::Matched, now) {
                self.record_file_failure(i, &error);
            }
        }
        Ok(())
    }

    /// Leave the source checks of kept files to the per-file path.
    fn requeue_kept(&self, group: Vec<(usize, WorkerJob, KeptFile)>) {
        for (i, job, file) in group {
            // That path only looks at the source. Other names are linked to
            // the file that was kept here.
            if let Err(error) = self.record_hardlink_identity(i, &job, file.identity) {
                self.record_file_failure(i, &error);
                continue;
            }
            self.count_kept(&job);
            self.sched.requeue_finish(i, Some(file.metadata));
        }
    }

    /// Count a kept file's bytes as unchanged.
    fn count_kept(&self, job: &WorkerJob) {
        job.done().store(job.entry.size, Relaxed);
        self.progress
            .bytes_unchanged
            .fetch_add(job.entry.size, Relaxed);
        self.progress.bytes_total.fetch_sub(job.entry.size, Relaxed);
    }

    /// Stream a patch the worker that compared its file left for others,
    /// and settle the file. A patch that does not reach its end is compared
    /// again.
    pub(super) fn stream_shared_patch(&mut self, shared: Box<SharedPatch>) -> Result<()> {
        let SharedPatch {
            idx,
            job,
            patch,
            sent,
            reused,
            compared_in,
            ..
        } = *shared;
        let batch = [idx];
        let jobs = [job];
        let mut outcomes = vec![None];
        let result = if self.sched.is_aborted() {
            Ok(())
        } else {
            let streams = vec![Streamed {
                file: 0,
                patch: Some(patch),
                sent,
                reused,
                compared_in,
            }];
            self.stream_patches(&batch, &jobs, streams, &mut outcomes, None)
        };
        let settled = self.settle_outcomes(&batch, outcomes);
        self.sched.patch_done();
        result.and(settled)
    }

    /// Compare `batch` with the destination in pipelined groups. Returns each
    /// file's outcome, None for a file left unfinished because comparison
    /// stopped early, and the first error that stopped it.
    fn compare_small_files(&mut self, batch: &[usize]) -> (Vec<Option<Compared>>, Result<()>) {
        let jobs: Vec<WorkerJob> = {
            let all = self.sched.jobs.lock().unwrap();
            batch.iter().map(|&i| all.snapshot(i)).collect()
        };
        let mut outcomes: Vec<Option<Compared>> = (0..jobs.len()).map(|_| None).collect();
        let mut unissued = std::collections::VecDeque::new();
        let (_, mut group_bytes) = self.compare_group_limits();
        // A file with an expected hash is not streamed, so what differs of
        // its group must fit the source's reply.
        if self.compact_reads() && jobs.iter().any(|job| self.opts.has_expected_for(job)) {
            group_bytes = group_bytes.min(COMPACT_PATCH_BYTES);
        }
        let group_files = if self.compares_whole_here() {
            LOCAL_COMPARE_FILES
        } else {
            COMPARE_GROUP_FILES
        };
        // A group also ends before its files' failures, each naming its
        // destination, could overfill a reply.
        let (mut start, mut bytes) = (0, 0u64);
        let mut replies = crate::proto::SmallFileReplies::default();
        let reply_hint = |job: &WorkerJob| crate::proto::failed_small_file_hint(&job.dst());
        for (i, job) in jobs.iter().enumerate() {
            // The new-file probe carries no hashes or file data. Still
            // split by the file count and the encoded reply budget.
            // The source's reply also carries each compared file's attributes.
            let compared = if job.dst_entry.is_some() {
                let attributes = job.entry.inode_metadata.as_ref();
                job.entry.size + attributes.map_or(0, |m| m.size_hint()) as u64
            } else {
                0
            };
            if i > start
                && (i - start >= group_files
                    || bytes.saturating_add(compared) > group_bytes
                    || !replies.fits(
                        job.paths.dst_len(),
                        || jobs[start..i].iter().map(reply_hint).sum(),
                        || reply_hint(job),
                    ))
            {
                unissued.push_back((start..i).collect::<Vec<_>>());
                (start, bytes) = (i, 0);
                replies.start();
            }
            bytes += compared;
            replies.add(job.paths.dst_len(), || reply_hint(job));
        }
        if start < jobs.len() {
            unissued.push_back((start..jobs.len()).collect());
        }
        // Each group has at most one request outstanding, so the groups in
        // flight bound the replies the destination owes, and waiting reads
        // those the source owes, to what each connection queues. An
        // in-process source answers each read as it is sent: it is sent one
        // at a time, so that its data moves on before the next is read.
        let window = self
            .dst
            .reply_queue()
            .map_or(COMPARE_WINDOW, |queue| queue.min(COMPARE_WINDOW));
        let compact_download = self.compact_windows && self.overlaps_source_hashes();
        let window = if !self.compact_windows {
            window
        } else if !compact_download
            && !self.compact_reads()
            && jobs.iter().any(|job| job.entry.size > COMPACT_PATCH_BYTES)
        {
            // The original reply can contain up to 16 MiB. Keep a single
            // group outstanding, including its publication acknowledgment.
            1
        } else {
            window.min(crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH)
        };
        let mut source_queue = self.src.reply_queue().unwrap_or(1);
        let reply_target = if self.minimum_download_buffers() {
            MINIMUM_DOWNLOAD_BYTES
        } else {
            STREAM_BUFFER_BYTES
        };
        if !compact_download && self.opts.restricted_source && !self.opts.reuses_blocks() {
            // Every changed file can arrive with its comparison, even
            // under --whole-file. Allow two full replies while other
            // groups can still hash or publish their destinations.
            let limit = self.whole_reply_limit();
            let largest = jobs
                .iter()
                .fold(group_bytes, |size, job| size.max(job.entry.size.min(limit)));
            source_queue = source_queue.min((2 * limit / largest) as usize);
        }
        let compare_batch = NEXT_COMPARE_BATCH.fetch_add(1, Relaxed);
        let mut groups: Vec<Group> = Vec::new();
        // Patches to stream once the groups are done.
        let mut streams = Vec::new();
        let mut in_flight = 0;
        // Bound inline payloads without reducing the number of outstanding
        // hash requests. Unchanged files use no payload credit.
        let mut writes = ChangedWrites::default();
        // Reads waiting for the source to owe fewer replies.
        let mut waiting: std::collections::VecDeque<(usize, Request)> = Default::default();
        type Pending = std::collections::VecDeque<(usize, Stage, std::time::Instant)>;
        let mut source = Pending::new();
        let mut destination = Pending::new();
        // Replies that wait for nothing: to hashes, which came along with the
        // preparation of the destination (`HashedAhead`), and to reads, of what
        // came along with the listing (`early_contents`).
        let mut known = std::collections::VecDeque::new();
        let result = (|| -> Result<()> {
            loop {
                // Once the copy is aborted, the groups in flight send nothing
                // further: what they have outstanding is drained below.
                if self.sched.is_aborted() {
                    return Ok(());
                }
                while source.len() < source_queue && writes.has_room() {
                    let Some(&(next, _)) = waiting.front() else {
                        break;
                    };
                    if compact_download {
                        // Only the current window matters. Once a large
                        // file is acknowledged, small siblings can use
                        // all four slots again. Hashes hold no payload.
                        let mut largest = groups[next].read_bytes.max(group_bytes);
                        let mut pending = source.len();
                        for &(index, ..) in &source {
                            largest = largest.max(groups[index].read_bytes);
                        }
                        for &(index, stage, _) in &destination {
                            let bytes = groups[index].inline_bytes;
                            if matches!(stage, Stage::Patch) && bytes > 0 {
                                pending += 1;
                                largest = largest.max(bytes);
                            }
                        }
                        let first = source.front().map_or(next, |&(index, ..)| index);
                        if pending >= compact_reply_slots(largest, first, reply_target) {
                            break;
                        }
                    }
                    let (group, request) = waiting.pop_front().unwrap();
                    self.src.send(request)?;
                    source.push_back((group, Stage::Read, std::time::Instant::now()));
                }
                while in_flight < window && !self.retires() && !self.sched.is_aborted() {
                    let Some(mut files) = unissued.pop_front() else {
                        break;
                    };
                    let ahead = self.opts.hashed_ahead.take(&jobs, &mut files);
                    if let Some((hashed, reply)) = ahead {
                        known.push_back((groups.len(), Stage::Hash, reply));
                        groups.push(Group {
                            files: hashed,
                            ..Default::default()
                        });
                        in_flight += 1;
                        if !files.is_empty() {
                            unissued.push_front(files);
                        }
                        continue;
                    }
                    let new;
                    (new, files) =
                        (files.into_iter()).partition(|&i| !self.asks_for_partial(&jobs[i]));
                    if !new.is_empty() {
                        let nothing = ExistingHashes {
                            fingerprint: None,
                            hashes: Vec::new(),
                            partials: false,
                        };
                        let reply = Response::ExistingHashes(vec![Ok(nothing); new.len()]);
                        known.push_back((groups.len(), Stage::Hash, reply));
                        groups.push(Group {
                            files: new,
                            ..Default::default()
                        });
                        in_flight += 1;
                        if !files.is_empty() {
                            unissued.push_front(files);
                        }
                        continue;
                    }
                    let existing = files
                        .iter()
                        .map(|&i| {
                            let job = &jobs[i];
                            ExistingRead {
                                path: job.dst(),
                                // A new file or a file updated without
                                // comparing its blocks is only looked at.
                                len: if self.hashes_destination(job)
                                    && !self.needs_separate_source_read(job)
                                {
                                    job.entry.size
                                } else {
                                    0
                                },
                                condition: job.target_condition,
                            }
                        })
                        .collect();
                    self.dst.send(Request::HashExistingBatch {
                        block: self.patch_block(),
                        files: existing,
                        batch: compare_batch,
                        check_only: self.only_keeps(),
                    })?;
                    destination.push_back((groups.len(), Stage::Hash, std::time::Instant::now()));
                    groups.push(Group {
                        files,
                        ..Default::default()
                    });
                    in_flight += 1;
                }
                // Replies arrive in order on each connection, and each is
                // acted on as soon as it is taken, so that what a patch reply
                // published is recorded before anything else can fail. A
                // destination reply that has already arrived goes first:
                // acting on it sends nothing, and a patch reply, which waits
                // behind the hash replies of the groups issued before it,
                // then counts its files at once rather than after a source
                // reply whose patch may first wait for the bandwidth limit.
                // After it go replies that are known without a request, for
                // which there is nothing to wait. Next comes a source reply
                // that has arrived, as an in-process source's has, so that
                // the data it holds moves on at once; otherwise wait for the
                // reply whose request went out first.
                if self.closes_behind_files() {
                    // Each file is complete, or on its way to be.
                    let unsettled = outcomes
                        .iter()
                        .filter(|outcome| !matches!(outcome, Some(Compared::Completed)))
                        .count();
                    let publishing = || {
                        destination
                            .iter()
                            .filter(|(_, stage, _)| matches!(stage, Stage::Patch))
                            .flat_map(|&(group, ..)| &groups[group].published)
                    };
                    let count = publishing().count();
                    if count > 0
                        && count == unsettled
                        // One of these can still be copied again if it is kept.
                        && !publishing().any(|&(i, ..)| self.rechecks_kept(batch[i]))
                    {
                        self.close_behind_files(batch.len());
                    }
                }
                let arrived = if destination.is_empty() {
                    None
                } else {
                    self.arrived_reply()?
                };
                let (group, stage, response) = if let Some(response) = arrived {
                    let (group, stage, _) = destination.pop_front().expect("pending reply");
                    (group, stage, response)
                } else if let Some(known) = known.pop_front() {
                    known
                } else {
                    let from_source = match (source.front(), destination.front()) {
                        (Some(_), Some(_)) if self.src.reply_ready() => true,
                        (Some((_, _, a)), Some((_, _, b))) => a <= b,
                        (Some(_), None) => true,
                        (None, Some(_)) => false,
                        (None, None) => {
                            debug_assert!(waiting.is_empty());
                            return Ok(());
                        }
                    };
                    if from_source {
                        let (group, stage, _) = source.pop_front().expect("pending reply");
                        (group, stage, self.src.recv()?)
                    } else {
                        let (group, stage, _) = destination.pop_front().expect("pending reply");
                        (group, stage, self.dst.recv()?)
                    }
                };
                let next = self.compare_stage(
                    &jobs,
                    &mut groups[group],
                    stage,
                    response,
                    &mut outcomes,
                    &mut streams,
                    compare_batch,
                )?;
                if let Stage::Patch = stage {
                    writes.acknowledged(groups[group].inline_bytes);
                }
                // A group with nothing to patch, as one whose files all
                // differ but may not be replaced, ends with an earlier reply.
                if next.is_none() {
                    let files = groups[group].files.iter().copied();
                    self.complete_settled(batch, files, &mut outcomes)?;
                }
                match next {
                    Some((stage @ Stage::Read, mut request)) => {
                        let (listed, policy) = (&self.opts.listed_contents, self.opts.hash_policy);
                        let early = early_contents::differing(listed, policy, &mut request);
                        if !early.is_empty() && early.iter().all(Option::is_some) {
                            let nothing_else = Response::DifferingBlocks(Vec::new());
                            known.push_back((group, stage, nothing_else));
                        } else {
                            waiting.push_back((group, request));
                        }
                        groups[group].early = early;
                    }
                    // A patch whose source was read as the copy was aborted
                    // is not sent: its files are left unfinished.
                    Some(_) if self.sched.is_aborted() => in_flight -= 1,
                    Some((stage, request)) => {
                        self.dst.send(request)?;
                        writes.sent(self, groups[group].inline_bytes);
                        destination.push_back((group, stage, std::time::Instant::now()));
                    }
                    None => in_flight -= 1,
                }
            }
        })();
        // Files whose reads were never sent, or whose replies were not looked at,
        // were not compared.
        let unread = known
            .into_iter()
            .filter(|(_, stage, _)| matches!(stage, Stage::Read))
            .map(|(group, ..)| group);
        for group in waiting.into_iter().map(|(group, _)| group).chain(unread) {
            for read in &groups[group].reads {
                outcomes[read.file] = None;
            }
        }
        // An endpoint error consumes its own reply. Drain the requests still
        // outstanding in wire order, keeping what they decided; a transport
        // error ends the drain.
        let drain = |connection: &mut Box<dyn Conn>,
                     pending: Pending,
                     groups: &mut Vec<Group>,
                     outcomes: &mut Vec<Option<Compared>>|
         -> Result<()> {
            for (group, stage, _) in pending {
                let response = connection.recv()?;
                Self::record_stage_outcomes(&mut groups[group], stage, response, outcomes);
            }
            Ok(())
        };
        let source_end = drain(&mut self.src, source, &mut groups, &mut outcomes);
        let destination_end = drain(&mut self.dst, destination, &mut groups, &mut outcomes);
        self.take_closing_reply(destination_end.is_ok());
        // The files the drained replies kept or published are complete too.
        let settled = self.complete_settled(batch, 0..batch.len(), &mut outcomes);
        let result = result.and(source_end).and(destination_end).and(settled);
        // A patch that is not streamed to its end is compared again.
        for stream in &streams {
            outcomes[stream.file] = None;
        }
        // The same worker can go on to stream the larger differences.
        drop(writes);
        let result = match result {
            Ok(()) if !streams.is_empty() && !self.sched.is_aborted() => {
                self.share_and_stream(batch, &jobs, streams, &mut outcomes)
            }
            result => result,
        };
        (outcomes, result)
    }

    /// Stream the first of a batch's patches, and leave the others for any
    /// worker that is idle; this worker takes back, as it goes, each that
    /// no other worker has taken.
    fn share_and_stream(
        &mut self,
        batch: &[usize],
        jobs: &[WorkerJob],
        mut streams: Vec<Streamed>,
        outcomes: &mut [Option<Compared>],
    ) -> Result<()> {
        // An update in place must go back to the connection whose
        // comparison guarded it. Its data is bounded by IN_PLACE_MAX_FILE.
        if streams.iter().any(|stream| jobs[stream.file].inplace) {
            return self.stream_patches(batch, jobs, streams, outcomes, None);
        }
        let shared = streams
            .split_off(1)
            .into_iter()
            .map(|stream| {
                outcomes[stream.file] = Some(Compared::Shared);
                SharedPatch {
                    idx: batch[stream.file],
                    job: jobs[stream.file].clone(),
                    patch: stream.patch.expect("a patch is shared before it begins"),
                    sent: stream.sent,
                    reused: stream.reused,
                    compared_in: stream.compared_in,
                }
            })
            .collect();
        self.sched.share_patches(shared);
        let compared_in = streams[0].compared_in;
        self.stream_patches(batch, jobs, streams, outcomes, Some(compared_in))
    }

    /// Record every final decision when the reply arrives. Neither a
    /// successful publication nor a failed update can be replayed if a
    /// later request in the same batch loses its connection.
    fn complete_settled(
        &mut self,
        batch: &[usize],
        files: impl IntoIterator<Item = usize>,
        outcomes: &mut [Option<Compared>],
    ) -> Result<()> {
        for i in files {
            // Its source is still to be checked (`recheck_kept`).
            if matches!(outcomes[i], Some(Compared::Kept(_))) && self.rechecks_kept(batch[i]) {
                continue;
            }
            if let Some(
                Compared::Kept(_)
                | Compared::Published { .. }
                | Compared::UpdateFailed(_)
                | Compared::PublishFailed(_)
                | Compared::KeepFailed(_)
                | Compared::Conflicts,
            ) = outcomes[i]
            {
                let outcome = outcomes[i].replace(Compared::Completed);
                self.complete_compared(batch[i], outcome.expect("a settled outcome"))?;
            }
        }
        Ok(())
    }

    /// Bytes of new data each piece of a streamed patch carries: whole
    /// blocks.
    fn patch_piece(&self, block: u64) -> u64 {
        let limit = if self.compact_windows || self.automatic_upload() {
            COMPACT_PATCH_BYTES
        } else {
            PATCH_PIECE_BYTES
        };
        (limit / block).max(1) * block
    }

    /// Stream each of `streams`' patches, one after another, and record
    /// their outcomes, completing each file published. The next patch begins
    /// as soon as the last has ended, and its pieces are read ahead while the
    /// last's are still sent. With `take_back`, the comparison batch of
    /// `batch`, the patches it shared that no other worker took follow, as
    /// `streams` ends.
    fn stream_patches(
        &mut self,
        batch: &[usize],
        jobs: &[WorkerJob],
        mut streams: Vec<Streamed>,
        outcomes: &mut [Option<Compared>],
        take_back: Option<u64>,
    ) -> Result<()> {
        let mut states: Vec<StreamState> = streams
            .iter()
            .map(|stream| self.stream_state(stream, &jobs[stream.file]))
            .collect();
        // Sent again, a new file replaces what may be there of it, whatever that is.
        self.can_end(jobs.iter().all(|job| {
            job.dst_entry.is_none() && matches!(job.target_condition, TargetCondition::Any)
        }));
        let result = self.stream_each(batch, jobs, &mut streams, &mut states, outcomes, take_back);
        self.can_end(false);
        // A patch that did not reach its end, as when its connection failed,
        // is compared again: its pieces no longer count.
        for (stream, state) in streams.iter().zip(&mut states) {
            self.uncount_pieces(state);
            // The initial directory listing predates this stream. On a
            // reconnect, ask Prepare for the receiver's own partial.
            if state.new_file && state.begun && outcomes[stream.file].is_none() {
                outcomes[stream.file] = Some(Compared::ComparePerFile);
            }
        }
        result
    }

    /// What streaming `stream`'s patch starts from: the ranges of its
    /// differing blocks, to read from the source.
    fn stream_state(&self, stream: &Streamed, job: &WorkerJob) -> StreamState {
        let new_file = job.dst_entry.is_none();
        let piece = if new_file {
            COMPACT_PATCH_BYTES
        } else {
            self.patch_piece(self.patch_block())
        };
        StreamState {
            new_file,
            ranges: stream
                .patch
                .as_ref()
                .map_or_else(Vec::new, |patch| differing_ranges(patch, piece)),
            ..Default::default()
        }
    }

    /// Take back a patch that the comparison batch `compared_in`, of
    /// `batch`, shared and no other worker has taken, to stream after
    /// `streams`: this connection still holds what comparing the file left
    /// there. Returns whether there was one.
    fn take_back_patch(
        &mut self,
        batch: &[usize],
        compared_in: u64,
        streams: &mut Vec<Streamed>,
        states: &mut Vec<StreamState>,
        outcomes: &mut [Option<Compared>],
    ) -> bool {
        let Some(shared) = self.sched.take_back_patch(compared_in) else {
            return false;
        };
        let Some(file) = batch.iter().position(|&i| i == shared.idx) else {
            // Not this batch's file: it stays for any worker to take.
            debug_assert!(false, "a comparison batch shared a file it did not compare");
            self.sched.share_patches(vec![*shared]);
            return false;
        };
        let SharedPatch {
            patch,
            sent,
            reused,
            compared_in,
            job,
            ..
        } = *shared;
        // Compared again unless it is streamed to its end.
        outcomes[file] = None;
        let stream = Streamed {
            file,
            patch: Some(patch),
            sent,
            reused,
            compared_in,
        };
        states.push(self.stream_state(&stream, &job));
        streams.push(stream);
        true
    }

    /// Take back the progress a streamed patch's acknowledged pieces counted.
    fn uncount_pieces(&self, state: &mut StreamState) {
        let counted = std::mem::take(&mut state.counted);
        self.progress.bytes_done.fetch_sub(counted, Relaxed);
    }

    /// Stream the patches whose states `stream_patches` prepared, and, with
    /// `take_back`, those this worker takes back as the last one's pieces
    /// have all been read.
    fn stream_each(
        &mut self,
        batch: &[usize],
        jobs: &[WorkerJob],
        streams: &mut Vec<Streamed>,
        states: &mut Vec<StreamState>,
        outcomes: &mut [Option<Compared>],
        mut take_back: Option<u64>,
    ) -> Result<()> {
        use std::collections::VecDeque;
        // An in-process source answers each read as it is sent, and its
        // piece moves on before the next is read. A remote one's reads queue
        // within its reply queue (`stream_window`) and the read-ahead
        // buffer. Sent pieces await their acknowledgments within the
        // destination's reply queue and `UNACKNOWLEDGED_PIECE_BYTES`.
        let upload = self.upload_window();
        let (buffer_limit, write_limit) = if self.minimum_download_buffers() {
            (MINIMUM_DOWNLOAD_BYTES, MINIMUM_DOWNLOAD_BYTES)
        } else if jobs.iter().all(|job| job.dst_entry.is_none()) {
            (COMPACT_STREAM_BYTES, STREAM_BUFFER_BYTES)
        } else if self.compact_windows {
            (COMPACT_STREAM_BYTES, COMPACT_STREAM_BYTES)
        } else {
            (STREAM_BUFFER_BYTES, UNACKNOWLEDGED_PIECE_BYTES)
        };
        let reads = self.src.reply_queue().map_or(1, stream_window);
        let acknowledgments = self.dst.reply_queue().map_or(COMPARE_WINDOW, stream_window);
        let mut source: VecDeque<(StreamStep, std::time::Instant)> = VecDeque::new();
        let mut destination: VecDeque<(StreamStep, std::time::Instant)> = VecDeque::new();
        // The patch whose reads are being sent, and the piece bytes read
        // and not yet sent on.
        let (mut reading, mut buffered) = (0, 0u64);
        #[cfg(debug_assertions)]
        crate::fsops::test_race_barrier(
            "SYQ_TEST_PATCH_STREAM_READY_FILE",
            "SYQ_TEST_PATCH_STREAM_CONTINUE_FILE",
            "streamed patches before their pieces are read",
        )?;
        self.begin_stream(streams, states, 0, &mut destination)?;
        loop {
            loop {
                if reading == streams.len() {
                    let Some(compared_in) = take_back else { break };
                    // A connection can have several files' worth of reads
                    // outstanding. Near the end of a new download, let a
                    // faster peer take the next file until we need it to
                    // keep this connection busy across the recheck.
                    if buffered > STREAM_READ_AHEAD_BYTES
                        && states[reading - 1].new_file
                        && self.opts.src_remote
                        && !self.opts.dst_remote
                        && self.sched.download_tail(self.gate.active())
                    {
                        break;
                    }
                    if self.sched.is_aborted()
                        || self.should_reconnect()
                        || !self.take_back_patch(batch, compared_in, streams, states, outcomes)
                    {
                        take_back = None;
                        break;
                    }
                }
                // With a synchronous reader, the recheck can be the
                // only pending reply. Claim the following patch before
                // handling it so that the recheck can start that patch.
                if source.len() >= reads {
                    break;
                }
                // The next patch's pieces are read ahead, before it begins.
                // Once the copy is aborted, no further patch begins, and
                // none is published with pieces left unread.
                let state = &mut states[reading];
                if self.sched.is_aborted() && (!state.begun || state.next < state.ranges.len()) {
                    state.failed = true;
                }
                if state.failed {
                    state.next = state.ranges.len();
                }
                let job = &jobs[streams[reading].file];
                if let Some(&(off, len)) = state.ranges.get(state.next) {
                    let after = buffered + u64::from(len);
                    if buffered > 0
                        && (after > buffer_limit
                            || (after > STREAM_READ_AHEAD_BYTES && source.len() >= COMPARE_WINDOW))
                    {
                        break;
                    }
                    self.src.send(Request::ReadRange {
                        path: job.src(),
                        source: self.source_reference(job),
                        attempt: job.attempt,
                        off,
                        len,
                    })?;
                    state.next += 1;
                    buffered += u64::from(len);
                    source.push_back((
                        StreamStep::Piece(reading, off, len),
                        std::time::Instant::now(),
                    ));
                    continue;
                }
                // Whether the source changed while it was read.
                #[cfg(debug_assertions)]
                if !state.failed {
                    // The source-recheck race removes a file after its reads
                    // have finished. On a pull the reads may still be queued
                    // at the remote helper, even when all were sent.
                    if state.new_file
                        && std::env::var_os("SYQ_TEST_SOURCE_RECHECK_READY_FILE").is_some()
                    {
                        if !source.is_empty() {
                            break;
                        }
                        crate::fsops::test_race_barrier(
                            "SYQ_TEST_SOURCE_RECHECK_READY_FILE",
                            "SYQ_TEST_SOURCE_RECHECK_CONTINUE_FILE",
                            "source recheck before publication",
                        )?;
                    }
                    crate::fsops::test_race_barrier(
                        "SYQ_TEST_PATCH_STREAM_RECHECK_READY_FILE",
                        "SYQ_TEST_PATCH_STREAM_RECHECK_CONTINUE_FILE",
                        "streamed patch before its source is checked again",
                    )?;
                }
                self.src.send(Request::StatMany {
                    paths: vec![job.src()],
                    sources: Some(vec![job.source()]),
                    follow: false,
                })?;
                source.push_back((StreamStep::Recheck(reading), std::time::Instant::now()));
                reading += 1;
            }
            let from_source = match (source.front(), destination.front()) {
                (Some(_), Some(_)) if self.src.reply_ready() => true,
                (Some(_), Some(_)) if self.dst.reply_ready() => false,
                (Some((_, a)), Some((_, b))) => a <= b,
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (None, None) => return Ok(()),
            };
            if !from_source {
                let (step, _) = destination.pop_front().expect("pending reply");
                let response = self.dst.recv()?;
                self.streamed_reply(batch, streams, states, step, response, outcomes)?;
                continue;
            }
            let (step, _) = source.pop_front().expect("pending reply");
            let response = self.src.recv()?;
            // Before anything more goes to the destination, take the replies
            // that have arrived, so that a patch the receiver has failed
            // sends no more pieces, and owe no more acknowledgments than the
            // destination's connection queues.
            self.arrived_replies(batch, streams, states, &mut destination, outcomes)?;
            // A command-restricted receiver records each piece that reaches
            // it after refusing the patch's begin, so until the begin is
            // answered, only as many follow it as sixteen requests allow.
            let (piece, stream) = match step {
                StreamStep::Piece(index, _, len) => (u64::from(len), Some(index)),
                _ => (0, None),
            };
            let restricted = self.opts.restricted_receiver;
            let unopened = |states: &[StreamState]| {
                restricted
                    && stream.is_some_and(|index| !states[index].opened && !states[index].failed)
            };
            let limit = upload
                .as_ref()
                .map_or(write_limit, |upload| write_limit.min(upload.window()));
            while destination.len() >= acknowledgments
                || unacknowledged(&destination) + piece > limit.max(piece)
                || (unopened(states) && destination.len() >= COMPARE_WINDOW)
            {
                let (step, _) = destination.pop_front().expect("pending reply");
                let reply = self.dst.recv()?;
                self.streamed_reply(batch, streams, states, step, reply, outcomes)?;
            }
            match step {
                StreamStep::Piece(index, off, len) => {
                    let state = &mut states[index];
                    buffered -= u64::from(len);
                    // Its reads may all have been sent before the copy was
                    // aborted: no further piece is sent, and the patch is
                    // not published.
                    if self.sched.is_aborted() {
                        state.failed = true;
                    }
                    let piece = match ok(response, "read streamed patch piece") {
                        Ok(Response::Block {
                            off: at,
                            data,
                            hash,
                        }) if at == off && data.len() == len as usize => Some((data, hash)),
                        Ok(Response::SparseBlock {
                            off: at,
                            len: got,
                            hash,
                            extents,
                        }) if at == off && got == len => {
                            crate::proto::validate_sparse_extents(got, &extents)?;
                            Some((crate::proto::expand_sparse(got, extents).into(), hash))
                        }
                        Ok(other) => bail!("unexpected response {other:?}"),
                        Err(_) => None,
                    };
                    match piece {
                        Some((data, hash)) if state.begun && !state.failed => {
                            self.limit(u64::from(len));
                            self.dst.send(Request::PatchData { data, hash })?;
                            destination.push_back((
                                StreamStep::Ack(index, len),
                                std::time::Instant::now(),
                            ));
                        }
                        Some(_) => {}
                        // The source may have changed: its recheck tells.
                        None => state.failed = true,
                    }
                }
                StreamStep::Recheck(index) => {
                    let now = match ok(response, "check streamed patch source") {
                        Ok(Response::Stats(mut entries)) if entries.len() == 1 => {
                            Some(entries.pop().flatten())
                        }
                        Ok(other) => bail!("unexpected response {other:?}"),
                        Err(_) => None,
                    };
                    let state = &mut states[index];
                    if !state.begun {
                        continue;
                    }
                    // A piece that could not be read, as when the source
                    // shrank, fails the patch; the source's metadata then
                    // tells whether it changed, unless reading that failed
                    // too.
                    match now {
                        Some(now)
                            if self
                                .opts
                                .source_changed(&jobs[streams[index].file].entry, now.as_ref()) =>
                        {
                            state.changed = Some(now);
                        }
                        Some(_) => {}
                        None => state.failed = true,
                    }
                    if state.refused {
                        // Nothing is open at the receiver: the patch ends
                        // here.
                        outcomes[streams[index].file] = Some(match state.changed.take() {
                            Some(now) => Compared::SourceChanged(now),
                            None => Compared::Differs,
                        });
                    } else {
                        // A copy aborted while its source was checked
                        // publishes nothing more, as on the per-file path.
                        let commit =
                            !state.failed && state.changed.is_none() && !self.sched.is_aborted();
                        self.dst.send(Request::PatchEnd { commit })?;
                        destination.push_back((
                            StreamStep::End { index, commit },
                            std::time::Instant::now(),
                        ));
                    }
                    if index + 1 < streams.len() {
                        while destination.len() >= acknowledgments {
                            let (step, _) = destination.pop_front().expect("pending reply");
                            let reply = self.dst.recv()?;
                            self.streamed_reply(batch, streams, states, step, reply, outcomes)?;
                        }
                        self.begin_stream(streams, states, index + 1, &mut destination)?;
                    }
                }
                StreamStep::Begin(_) | StreamStep::Ack(..) | StreamStep::End { .. } => {
                    unreachable!("destination steps")
                }
            }
        }
    }

    /// The destination's next reply, if it has already arrived.
    fn arrived_reply(&mut self) -> Result<Option<Response>> {
        if self.dst.reply_ready() {
            return self.dst.recv().map(Some);
        }
        self.dst
            .try_recv_with_arrival()
            .transpose()
            .map(|reply| reply.map(|(response, _)| response))
    }

    /// Act on the destination's replies that have already arrived, without
    /// waiting for more.
    fn arrived_replies(
        &mut self,
        batch: &[usize],
        streams: &[Streamed],
        states: &mut [StreamState],
        destination: &mut std::collections::VecDeque<(StreamStep, std::time::Instant)>,
        outcomes: &mut [Option<Compared>],
    ) -> Result<()> {
        while !destination.is_empty() {
            let Some(response) = self.arrived_reply()? else {
                return Ok(());
            };
            let (step, _) = destination.pop_front().expect("pending reply");
            self.streamed_reply(batch, streams, states, step, response, outcomes)?;
        }
        Ok(())
    }

    /// Send the begin of stream `index`, unless the copy was aborted. A patch
    /// that does not reach its end, as when its connection fails, keeps no
    /// outcome and is compared again.
    fn begin_stream(
        &mut self,
        streams: &mut [Streamed],
        states: &mut [StreamState],
        index: usize,
        destination: &mut std::collections::VecDeque<(StreamStep, std::time::Instant)>,
    ) -> Result<()> {
        if self.sched.is_aborted() {
            return Ok(());
        }
        let stream = &mut streams[index];
        let patch = stream.patch.take().expect("a patch begins once");
        // Even if this fails, the receiver may have got it.
        states[index].begun = true;
        self.dst.send(Request::PatchBegin {
            patch: Box::new(patch),
            data_len: stream.sent,
            compared_in: if states[index].new_file {
                NEW_FILE_STREAM
            } else {
                stream.compared_in
            },
        })?;
        destination.push_back((StreamStep::Begin(index), std::time::Instant::now()));
        Ok(())
    }

    /// Act on the destination's reply to a streamed patch's begin, piece or
    /// end. A piece the receiver acknowledges counts as progress at once; a
    /// published patch completes its file, and one that is not takes back
    /// what its pieces counted.
    fn streamed_reply(
        &mut self,
        batch: &[usize],
        streams: &[Streamed],
        states: &mut [StreamState],
        step: StreamStep,
        response: Response,
        outcomes: &mut [Option<Compared>],
    ) -> Result<()> {
        match step {
            // A begin or piece replies Ok until the patch fails; its end
            // reports why. A refused begin opened nothing.
            StreamStep::Begin(index) | StreamStep::Ack(index, _) => {
                let state = &mut states[index];
                match (&step, &response) {
                    (StreamStep::Ack(_, len), Response::Ok) => {
                        state.counted += u64::from(*len);
                        self.progress.add_bytes(u64::from(*len));
                    }
                    (StreamStep::Begin(_), Response::Ok) => state.opened = true,
                    (_, Response::Ok) => {}
                    (StreamStep::Begin(_), Response::Err(_) | Response::EndpointError(_)) => {
                        state.failed = true;
                        state.refused = true;
                    }
                    _ => state.failed = true,
                }
            }
            StreamStep::End { index, commit } => {
                let Streamed {
                    file, sent, reused, ..
                } = streams[index];
                let reply = match ok(response, "end streamed patch") {
                    Ok(Response::PatchedBatch(mut patched)) if patched.len() == 1 => patched.pop(),
                    _ => None,
                };
                let outcome = match (states[index].changed.take(), reply) {
                    (Some(now), _) => Compared::SourceChanged(now),
                    (
                        None,
                        Some(Ok(SmallPatched {
                            kept: None,
                            identity,
                            replaced,
                        })),
                    ) if commit && !states[index].failed => Compared::Published {
                        identity,
                        sent,
                        reused,
                        streamed: true,
                        replaced,
                    },
                    // A receiver that started writing the file may
                    // already have changed it. Never replay that update.
                    (
                        None,
                        Some(Err(SmallPatchError {
                            written: true,
                            error,
                            ..
                        })),
                    ) => Compared::UpdateFailed(error),
                    (
                        None,
                        Some(Err(SmallPatchError {
                            stale_condition: true,
                            ..
                        })),
                    ) => Compared::StaleCondition,
                    (None, Some(Err(SmallPatchError { error, .. })))
                        if commit && states[index].new_file && !states[index].failed =>
                    {
                        Compared::PublishFailed(error)
                    }
                    _ => Compared::Differs,
                };
                if let Compared::Published { .. } = outcome {
                    // Every piece was acknowledged, and its bytes counted.
                    let counted = std::mem::take(&mut states[index].counted);
                    debug_assert_eq!(counted, sent);
                } else {
                    self.uncount_pieces(&mut states[index]);
                }
                outcomes[file] = Some(outcome);
                self.complete_settled(batch, [file], outcomes)?;
            }
            StreamStep::Piece(..) | StreamStep::Recheck(_) => unreachable!("source steps"),
        }
        Ok(())
    }

    /// Act on one group's reply: record the outcomes it decides, and return
    /// the group's next request, if any of its files go on.
    #[allow(clippy::too_many_arguments)]
    fn compare_stage(
        &mut self,
        jobs: &[WorkerJob],
        group: &mut Group,
        stage: Stage,
        response: Response,
        outcomes: &mut [Option<Compared>],
        streams: &mut Vec<Streamed>,
        compare_batch: u64,
    ) -> Result<Option<(Stage, Request)>> {
        let block = self.patch_block();
        match stage {
            Stage::Hash => {
                let existing = match ok(response, "hash existing batch") {
                    Ok(Response::ExistingHashes(existing))
                        if existing.len() == group.files.len() =>
                    {
                        existing
                    }
                    Ok(other) => bail!("unexpected response {other:?}"),
                    // The files are copied whole, where their errors are reported.
                    Err(_) => Vec::new(),
                };
                for &i in &group.files {
                    outcomes[i] = Some(if jobs[i].dst_entry.is_none() || self.only_keeps() {
                        Compared::ComparePerFile
                    } else {
                        Compared::Differs
                    });
                }
                let mut reads = Vec::new();
                for (&i, existing) in group.files.iter().zip(existing) {
                    let job = &jobs[i];
                    let (expected, basis) = match existing {
                        Ok(ExistingHashes { partials: true, .. }) => {
                            outcomes[i] = Some(Compared::ComparePerFile);
                            continue;
                        }
                        Ok(ExistingHashes {
                            fingerprint,
                            hashes,
                            ..
                        }) if hashes.len() as u64 <= job.entry.size.div_ceil(block) => {
                            (hashes, fingerprint)
                        }
                        _ => continue,
                    };
                    if job.dst_entry.is_none() {
                        if basis.is_none() && expected.is_empty() {
                            let reuse = vec![None; job.entry.size.div_ceil(block) as usize];
                            streams.push(Streamed {
                                file: i,
                                patch: Some(self.small_patch(
                                    job,
                                    reuse,
                                    Vec::new(),
                                    [0; 32],
                                    None,
                                )),
                                sent: job.entry.size,
                                reused: 0,
                                compared_in: compare_batch,
                            });
                        }
                        continue;
                    }
                    // One that cannot be read, or is no longer the one planned
                    // for, is compared again on its own.
                    if self.only_keeps() && basis.is_none_or(|basis| basis.len != job.entry.size) {
                        continue;
                    }
                    // A comparison that sends no payload only decides
                    // whether the file is unchanged. An approved one-block
                    // file can instead return the entire change at once.
                    let compare_only = self.compare_only(job);
                    if self.needs_separate_source_read(job) {
                        if basis.is_some() && self.hashes_destination(job) {
                            outcomes[i] = Some(Compared::ComparePerFile);
                        }
                        continue;
                    }
                    // If the destination cannot be read, repeating the
                    // comparison individually would fail. Allow the usual
                    // whole replacement for a write-only file.
                    if job.inplace
                        && self.compact_windows
                        && basis.is_none()
                        && job.entry.size > COMPACT_PATCH_BYTES
                    {
                        continue;
                    }
                    reads.push(DifferingRead {
                        path: job.src(),
                        source: self.source_reference(job),
                        // The source keeps the file open under this number. On
                        // the same host the copy has to open it again: by then
                        // another file can have this name.
                        attempt: if self.compares_whole_here() {
                            u32::MAX
                        } else {
                            job.attempt
                        },
                        len: job.entry.size as u32,
                        expected: expected.clone(),
                        compare_only,
                    });
                    group.read_bytes += job.entry.size;
                    group.reads.push(PendingRead {
                        file: i,
                        expected,
                        basis,
                        compare_only,
                    });
                }
                Ok((!reads.is_empty()).then(|| {
                    let request = if self.compact_reads() {
                        Request::ReadCompactDifferingBatch { block, reads }
                    } else {
                        Request::ReadDifferingBatch { block, reads }
                    };
                    (Stage::Read, request)
                }))
            }
            Stage::Read => {
                let early = std::mem::take(&mut group.early);
                let requested = group.reads.len() - early.iter().flatten().count();
                let differing = match ok(response, "read differing batch") {
                    Ok(Response::DifferingBlocks(differing))
                        if differing.len() == requested && early.is_empty() =>
                    {
                        differing
                    }
                    Ok(Response::DifferingBlocks(differing)) if differing.len() == requested => {
                        let mut differing = differing.into_iter();
                        let merged = early.into_iter();
                        merged
                            .filter_map(|early| early.map(Ok).or_else(|| differing.next()))
                            .collect()
                    }
                    Ok(other) => bail!("unexpected response {other:?}"),
                    Err(_) => return Ok(None),
                };
                // Mixing full inline replies and streamed writes can leave
                // two sets of large buffers at the receiver. For an upload
                // with a local reader, move one more change into the stream
                // for each that already needs it. A single overflow in a
                // group of tiny files then costs at most one extra stream.
                let mut extra_streams = if self.automatic_upload() {
                    differing
                        .iter()
                        .flatten()
                        .filter(|file| file.data.is_empty() && file.matching.contains(&false))
                        .count()
                } else {
                    0
                };
                let mut patches = Vec::new();
                for (
                    PendingRead {
                        file: i,
                        expected,
                        basis,
                        compare_only,
                    },
                    differing,
                ) in std::mem::take(&mut group.reads).into_iter().zip(differing)
                {
                    let job = &jobs[i];
                    let Ok(DifferingBlocks {
                        source,
                        matching,
                        data,
                        hash,
                    }) = differing
                    else {
                        continue;
                    };
                    if self.opts.source_changed(&job.entry, source.as_ref()) {
                        // Once the batch is through, this can be out of date, and
                        // waste an attempt. So on the same host it is compared on
                        // its own, unless it has another size, which fails there.
                        let same_size = source.as_ref().is_some_and(|now| {
                            now.kind == Kind::File && now.size == job.entry.size
                        });
                        if !(same_size && self.compares_whole_here()) {
                            outcomes[i] = Some(Compared::SourceChanged(source));
                        }
                        continue;
                    }
                    if self.opts.protects_existing_contents() && matching.contains(&false) {
                        outcomes[i] = Some(Compared::Conflicts);
                        continue;
                    }
                    // The source sends none of a file of which more differs
                    // than one reply carries. A compact in-place update
                    // sends its pieces on this connection after the group.
                    let streamed = !compare_only && data.is_empty() && matching.contains(&false);
                    if matching.len() as u64 != job.entry.size.div_ceil(block) {
                        continue;
                    }
                    if compare_only && matching.contains(&false) {
                        outcomes[i] = Some(Compared::Differs);
                        continue;
                    }
                    // A streamed patch's file is not checked against an
                    // expected hash.
                    let has_expected = self.opts.has_expected_for(job);
                    if streamed && has_expected {
                        outcomes[i] = Some(Compared::ComparePerFile);
                        continue;
                    }
                    if streamed
                        && job.inplace
                        && (self.opts.restricted_receiver || !self.compact_windows)
                    {
                        outcomes[i] = Some(Compared::ComparePerFile);
                        continue;
                    }
                    let Some(reuse) = matching
                        .iter()
                        .enumerate()
                        .map(|(index, &same)| {
                            if same {
                                expected.get(index).map(|hash| Some(*hash))
                            } else {
                                Some(None)
                            }
                        })
                        .collect::<Option<Vec<_>>>()
                    else {
                        continue;
                    };
                    let reused: u64 = matching
                        .iter()
                        .enumerate()
                        .filter(|(_, same)| **same)
                        .map(|(index, _)| block.min(job.entry.size - index as u64 * block))
                        .sum();
                    let sent = job.entry.size - reused;
                    if !streamed && data.len() as u64 != sent {
                        continue;
                    }
                    // Nothing arrived inline and no block can be reused.
                    // Keep the Differs outcome so the ordinary whole-file
                    // path can use both SSH channels without comparing again.
                    if streamed
                        && reused == 0
                        && self.opts.ssh_channels.split_download.load(Relaxed)
                    {
                        continue;
                    }
                    let stream_inline = extra_streams > 0 && !data.is_empty() && !has_expected;
                    let data = if stream_inline {
                        extra_streams -= 1;
                        // Keep the original payload hash for the second read.
                        Vec::new()
                    } else {
                        data
                    };
                    let patch = self.small_patch(job, reuse, data, hash, basis);
                    if streamed || stream_inline {
                        streams.push(Streamed {
                            file: i,
                            patch: Some(patch),
                            sent,
                            reused,
                            compared_in: compare_batch,
                        });
                        continue;
                    }
                    self.limit(sent);
                    patches.push(patch);
                    group.inline_bytes += sent;
                    group.published.push((i, sent, reused));
                }
                Ok(
                    (!patches.is_empty())
                        .then(|| (Stage::Patch, Request::PatchSmallBatch(patches))),
                )
            }
            Stage::Patch => {
                Self::record_stage_outcomes(group, stage, response, outcomes);
                Ok(None)
            }
        }
    }

    pub(super) fn small_patch(
        &self,
        job: &WorkerJob,
        reuse: Vec<Option<ContentDigest>>,
        data: Vec<u8>,
        hash: ContentDigest,
        basis: Option<FileFingerprint>,
    ) -> SmallPatch {
        let block = self.patch_block();
        let mut meta = self.opts.metadata_for(job.rel_bytes(), &job.entry);
        meta.mode = self.create_mode(job);
        SmallPatch {
            path: job.dst(),
            copy_id: self.copy_id(),
            len: job.entry.size,
            block,
            reuse,
            data,
            hash,
            basis,
            meta,
            flags: self.publication_flags(job),
            unchanged_flags: self.unchanged_flags(job),
            condition: job.target_condition,
            // An existing file the planner found it could
            // update in place (`Planner::enqueue_with`).
            update_in_place: job.inplace,
            keep_only: job.dst_entry.is_some() && self.only_keeps(),
            expected_hash: self.opts.expected_hashes_for(job),
            replace: self.replaces_representative(job),
        }
    }

    /// Record what a patch reply decided without sending anything further:
    /// the files kept and published.
    fn record_stage_outcomes(
        group: &mut Group,
        stage: Stage,
        response: Response,
        outcomes: &mut [Option<Compared>],
    ) {
        let Stage::Patch = stage else {
            return;
        };
        let Ok(Response::PatchedBatch(patched)) = ok(response, "patch small batch") else {
            return;
        };
        if patched.len() != group.published.len() {
            return;
        }
        for (&(i, sent, reused), patched) in group.published.iter().zip(patched) {
            outcomes[i] = Some(match patched {
                Ok(SmallPatched {
                    kept: Some(metadata),
                    identity,
                    ..
                }) => Compared::Kept(KeptFile { identity, metadata }),
                Ok(SmallPatched {
                    identity, replaced, ..
                }) => Compared::Published {
                    identity,
                    sent,
                    reused,
                    streamed: false,
                    replaced,
                },
                Err(error) if error.retried() => match outcomes[i] {
                    // It was not found to differ (`Worker::only_keeps`).
                    Some(Compared::ComparePerFile) => Compared::ComparePerFile,
                    _ if error.stale_condition => Compared::StaleCondition,
                    _ => Compared::Differs,
                },
                Err(SmallPatchError {
                    error,
                    matched: true,
                    ..
                }) => Compared::KeepFailed(error),
                Err(SmallPatchError { error, .. }) => Compared::UpdateFailed(error),
            });
        }
    }

    fn complete_compared(&mut self, idx: usize, outcome: Compared) -> Result<()> {
        // A file the receiver replaced rather than change in place is
        // counted for why (`note_replaced`).
        if let Compared::Published {
            replaced: Some(reason),
            ..
        } = outcome
        {
            self.refuse_in_place(idx, reason);
        }
        let job = self.job(idx);
        match outcome {
            Compared::Kept(file) => {
                self.benchmark.kept_files += 1;
                self.complete_kept_small(idx, job, file)
            }
            Compared::Published {
                identity,
                sent,
                reused,
                streamed,
                ..
            } => {
                self.benchmark.patched_files += 1;
                self.benchmark.streamed_patches += u64::from(streamed);
                // A streamed patch's bytes counted as its pieces were
                // acknowledged; a file that fails counts none.
                if let Err(error) = self.record_hardlink_identity(idx, &job, identity) {
                    if streamed {
                        self.progress.bytes_done.fetch_sub(sent, Relaxed);
                    }
                    return self.file_error(idx, error);
                }
                job.done().store(job.entry.size, Relaxed);
                if !streamed {
                    self.progress.add_bytes(sent);
                }
                self.progress.bytes_unchanged.fetch_add(reused, Relaxed);
                self.progress.bytes_total.fetch_sub(reused, Relaxed);
                self.complete_file(job, None)
            }
            // The receiver reports its own confirmed failures. They are
            // final even when this reply was recovered while draining.
            Compared::KeepFailed(error) => {
                self.record_file_failure(
                    idx,
                    &ChangeFailed::replying("finish content-identical destination", error),
                );
                Ok(())
            }
            Compared::PublishFailed(error) => {
                self.record_file_failure(idx, &ChangeFailed::replying("publish new file", error));
                Ok(())
            }
            Compared::UpdateFailed(error) => {
                self.record_file_failure(idx, &ChangeFailed::replying("update in place", error));
                Ok(())
            }
            Compared::Conflicts => {
                let message = self.opts.file_difference_message(&job.dst());
                self.record_file_failure(idx, &CopyProblem::Conflict(message).into());
                Ok(())
            }
            Compared::SourceChanged(_)
            | Compared::ComparePerFile
            | Compared::Differs
            | Compared::StaleCondition => unreachable!("these files are requeued"),
            Compared::Completed => unreachable!("this file is complete"),
            Compared::Shared => unreachable!("the worker that takes its patch settles this file"),
        }
    }

    /// A small file whose destination already held its contents: as for a
    /// content-identical file on the per-file path, its bytes count as
    /// unchanged, and it is no transfer.
    fn complete_kept_small(&mut self, idx: usize, job: WorkerJob, file: KeptFile) -> Result<()> {
        if let Err(error) = self.record_hardlink_identity(idx, &job, file.identity) {
            return self.file_error(idx, error);
        }
        self.count_kept(&job);
        self.complete_file(job, Some(file.metadata))
    }
}
