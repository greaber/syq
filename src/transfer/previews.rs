//! A dry run that compares contents compares small files in groups.
//!
//! Each side hashes its own files whole and sends the hashes here, as
//! `Worker::preview_file` has it do for a single file: neither side learns
//! the other's hashes, and nothing is written. A group costs one round trip
//! instead of one for each file, and several groups are in flight at once. A
//! file that either side could not hash fails with that side's error, as on
//! its own. The files of a group that a side refused whole are previewed one
//! by one.

use super::*;
use crate::transfer_tuning::COMPARE_WINDOW;

/// Source bytes per group of up to `MAX_HASHED_FILES` files. A larger file
/// is previewed on its own: it takes longer to read than most round trips,
/// and waits for no group.
const GROUP_BYTES: u64 = 4 << 20;

impl Worker {
    /// Whether a dry run compares a file in a group. On the same host a round
    /// trip costs nothing, and more workers can share files taken one by one.
    pub(super) fn previews_in_group(&self, idx: usize) -> bool {
        if !self.opts.dry_run || self.opts.same_host || self.opts.tuning.force_ranges() {
            return false;
        }
        let jobs = self.sched.jobs.lock().unwrap();
        let job = &jobs[idx];
        // A hard link's preview waits for no comparison when its size
        // and time match.
        if self.opts.hardlinks && job.entry.nlink > 1 {
            return false;
        }
        !job.compare_per_file
            && job.entry.size <= GROUP_BYTES
            && jobs.destination(idx).is_some_and(|existing| {
                existing.kind() == Kind::File && existing.size() == job.entry.size
            })
    }

    /// Claim files near `idx` that can share its groups, and preview them.
    pub(super) fn preview_batch(&mut self, idx: usize) -> Result<()> {
        let size = self.job(idx).entry.size;
        let peers = self.sched.take_comparison_peers(
            (idx, size),
            self.gate.active(),
            self.fast_batch_files,
            GROUP_BYTES,
            2 * COMPARE_WINDOW as u64 * GROUP_BYTES,
            // A few large files can hold most of the bytes to hash.
            true,
        );
        let (peers, others): (Vec<usize>, Vec<usize>) =
            peers.into_iter().partition(|&i| self.previews_in_group(i));
        self.sched.return_comparison_peers(&others);
        let mut files = vec![idx];
        files.extend(peers);
        let claimed = files.len();
        let result = self.preview_groups(&mut files);
        // Requeue before releasing the claim, so the queue is never empty
        // while these files are still unfinished.
        for idx in files {
            self.sched.requeue(idx);
        }
        self.sched.complete_fast_batch(claimed);
        result
    }

    /// Preview `files` in pipelined groups, leaving in it those not settled:
    /// files of a refused group, marked to be previewed on their own, and
    /// those whose hashes did not arrive.
    fn preview_groups(&mut self, files: &mut Vec<usize>) -> Result<()> {
        let jobs: Vec<WorkerJob> = {
            let all = self.sched.jobs.lock().unwrap();
            files.iter().map(|&idx| all.snapshot(idx)).collect()
        };
        let mut unsent = groups(&jobs).into_iter();
        // Each connection queues the replies it owes. An in-process source
        // hashes a group as it is asked to, behind the destination's request.
        let queue = |conn: &dyn Conn| conn.reply_queue().unwrap_or(COMPARE_WINDOW);
        let window = COMPARE_WINDOW
            .min(queue(&*self.src))
            .min(queue(&*self.dst))
            .max(1);
        let mut in_flight = std::collections::VecDeque::new();
        let mut settled = vec![false; jobs.len()];
        let result = (|| -> Result<()> {
            loop {
                while in_flight.len() < window
                    && self.gate.allowed(self.id)
                    && !self.sched.is_aborted()
                {
                    let Some(group) = unsent.next() else {
                        break;
                    };
                    let request = |source: bool| {
                        let file = |job: &WorkerJob| HashedFile {
                            path: if source { job.src() } else { job.dst() },
                            source: if source {
                                self.source_reference(job)
                            } else {
                                None
                            },
                        };
                        Request::FileHashBatch(jobs[group.clone()].iter().map(file).collect())
                    };
                    let (source, destination) = (request(true), request(false));
                    self.dst.send(destination)?;
                    self.src.send(source)?;
                    in_flight.push_back(group);
                }
                let Some(group) = in_flight.pop_front() else {
                    return Ok(());
                };
                // Take both replies before acting on either.
                let source = file_hashes(self.src.recv()?, group.len())?;
                let destination = file_hashes(self.dst.recv()?, group.len())?;
                let (Some(source), Some(destination)) = (source, destination) else {
                    let mut jobs = self.sched.jobs.lock().unwrap();
                    for i in group {
                        jobs[files[i]].compare_per_file = true;
                    }
                    continue;
                };
                for (i, (source, destination)) in group.zip(source.into_iter().zip(destination)) {
                    settled[i] = true;
                    let hashed = |hash: FileHashed, what: &str| {
                        hash.map_err(|error| endpoint_error(error).context(what.to_owned()))
                    };
                    let compared = hashed(source, "hash source")
                        .and_then(|source| Ok(source == hashed(destination, "hash destination")?));
                    if let Err(error) = compared.and_then(|contents_match| {
                        self.report_preview(files[i], &jobs[i], contents_match, false)
                    }) {
                        self.record_file_failure(files[i], &error);
                    }
                }
            }
        })();
        let mut settled = settled.into_iter();
        files.retain(|_| !settled.next().unwrap());
        result
    }
}

/// Split files into groups that share a request, in order. A group also ends
/// before its files' errors, each naming its path, could overfill a reply.
fn groups(jobs: &[WorkerJob]) -> Vec<std::ops::Range<usize>> {
    let hint = |job: &WorkerJob| {
        crate::proto::failed_small_file_hint(&job.dst())
            .max(crate::proto::failed_small_file_hint(&job.src()))
    };
    let mut groups = Vec::new();
    let mut replies = crate::proto::SmallFileReplies::default();
    let (mut start, mut bytes) = (0, 0);
    for (i, job) in jobs.iter().enumerate() {
        let path = job.paths.dst_len().max(job.paths.src_len());
        if i > start
            && (i - start >= MAX_HASHED_FILES
                || bytes + job.entry.size > GROUP_BYTES
                || !replies.fits(path, || jobs[start..i].iter().map(hint).sum(), || hint(job)))
        {
            groups.push(start..i);
            (start, bytes) = (i, 0);
            replies.start();
        }
        bytes += job.entry.size;
        replies.add(path, || hint(job));
    }
    if start < jobs.len() {
        groups.push(start..jobs.len());
    }
    groups
}

/// The size and hash of a file, or why its side could not hash it.
type FileHashed = std::result::Result<(u64, ContentDigest), WireError>;

/// What a side answered for each file of a group, or none if it refused the
/// group whole.
fn file_hashes(response: Response, files: usize) -> Result<Option<Vec<FileHashed>>> {
    match response {
        Response::FileHashBatch(hashes) if hashes.len() == files => Ok(Some(hashes)),
        Response::Err(_) | Response::EndpointError(_) => Ok(None),
        other => bail!("unexpected response {other:?}"),
    }
}
