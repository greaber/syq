//! Unchanged files with an expected hash, kept in groups.
//!
//! When a file's size and time match its destination's, `try_expected_match`
//! has the receiver check the destination against the expected hash, without
//! reading the source, and then set its metadata. Here a group of files takes
//! each of these steps in one request, and groups are pipelined:
//!
//! 1. the receiver checks each destination (`ValidateDigestBatch`);
//! 2. it sets the metadata of those that passed, each only while its name
//!    still leads to the file the scan found (`Apply`);
//! 3. the source's attributes are read again, as after any copy, while later
//!    groups go on.
//!
//! A file that does not pass the first step goes to the per-file path for
//! repair. A local whole-file copy need not check that hash twice.

use super::*;
use crate::transfer_tuning::COMPARE_WINDOW;

/// Files and bytes per group, the extended attributes `Apply` carries for
/// its files included. A larger file is checked on its own.
const GROUP_FILES: usize = 256;
const GROUP_BYTES: u64 = 4 << 20;

/// A batch on this host saves requests even with four files. Each group
/// reads one file at a time, so leave nearby slow reads for other workers.
const LOCAL_FILES: usize = 4;

/// What a group in flight waits for from the destination.
enum Step {
    Validated(Vec<usize>),
    Applied(Vec<usize>),
}

/// Files whose metadata is set, with what that changed, and the reply to
/// their source check.
type Recheck = (crate::conn::PendingReply, Vec<(usize, MetadataOutcome)>);

impl Worker {
    /// Whether an expected hash can be checked by the receiver as part of a
    /// batch. The receiver checks the stage once its source has been
    /// rechecked, and `prepare_patch` checks a file it keeps.
    /// A restricted receiver checks files its grant expects a
    /// hash of only as it finalizes them one by one. A file of a resumable
    /// size, one written in place and a hard link keep the per-file path. So
    /// does one that must be new: if the reply to its publication is lost,
    /// only that path recognizes its own file at the name. On the same host
    /// `batches_expected` also requires the receiver to take the source.
    pub(super) fn verifies_in_batch(&self, job: &FileJobData) -> bool {
        if self.opts.restricted_receiver {
            return false;
        }
        if self.opts.hardlinks && job.entry.nlink > 1 {
            return false;
        }
        !job.inplace
            && job.target_condition != TargetCondition::Absent
            && job.entry.size < crate::fsops::RESUMABLE_PARTIAL_MIN
    }

    /// Whether the expected hash of a file decides, before anything else, if
    /// its destination is kept: their size and time match
    /// (`try_expected_match`). A protected file is compared first instead.
    pub(super) fn digest_decides(&self, job: &FileJobData, existing: &Destination) -> bool {
        self.opts.has_expected_for(job)
            && !job.replace
            && !job.compared
            && !job.wrote_in_place
            && !self.opts.checksum
            && !self.opts.protects_existing_contents()
            && self
                .opts
                .metadata_matches(job.rel_bytes(), &job.entry, existing)
    }

    fn digest_file_limit(&self) -> u64 {
        if self.opts.same_host {
            GROUP_BYTES / LOCAL_FILES as u64
        } else {
            GROUP_BYTES
        }
    }

    // On the same host, do this only for whole-file copies. A failed
    // check can then go straight to replacement without losing block reuse.
    pub(super) fn digest_candidate(&self, idx: usize) -> bool {
        if self.opts.mapping_expected_hashes.is_empty()
            || self.opts.dry_run
            || (self.opts.same_host && self.opts.reuses_blocks())
            || self.opts.restricted_receiver
            || self.opts.snapshots.enabled()
            || self.opts.tuning.force_ranges()
        {
            return false;
        }
        let jobs = self.sched.jobs.lock().unwrap();
        let job = &jobs[idx];
        if job.attempt != 0
            || job.compare_per_file
            || jobs.needs_digest_repair(idx)
            || (self.opts.hardlinks && job.entry.nlink > 1)
            || job.entry.size > self.digest_file_limit()
        {
            return false;
        }
        let Some(existing) = jobs.destination(idx) else {
            return false;
        };
        // A network mount can be nested below a local directory.
        // Leave its reads, and those of unknown devices, independent.
        if self.opts.same_host
            && !self.opts.local_devices.get().is_some_and(|devices| {
                devices.contains(&job.entry.dev) && devices.contains(&existing.identity().0)
            })
        {
            return false;
        }
        self.digest_decides(job, existing)
    }

    /// Claim files near `idx` whose expected hashes decide too, and keep
    /// those that pass.
    pub(super) fn keep_by_digest(&mut self, idx: usize) -> Result<()> {
        let size = self.job(idx).entry.size;
        let count = if self.opts.same_host {
            self.fast_batch_files.min(LOCAL_FILES)
        } else {
            self.fast_batch_files
        };
        let peers = self.sched.take_comparison_peers(
            (idx, size),
            self.gate.active(),
            count,
            self.digest_file_limit(),
            2 * COMPARE_WINDOW as u64 * GROUP_BYTES,
            // A few large files can hold most of the bytes to hash.
            true,
        );
        let _checks = self.sched.begin_digest_checks(idx, &peers);
        let (peers, others): (Vec<usize>, Vec<usize>) =
            peers.into_iter().partition(|&i| self.digest_candidate(i));
        self.sched.return_comparison_peers(&others);
        let mut files = vec![idx];
        files.extend(peers);
        let claimed = files.len();
        let result = self.keep_digest_groups(&mut files);
        // Requeue before releasing the claim, so the queue is never empty
        // while these files are still unfinished.
        for idx in files {
            self.sched.requeue(idx);
        }
        self.sched.complete_fast_batch(claimed);
        result
    }

    /// Keep `files` in pipelined groups, leaving in it those that go back to
    /// the queue.
    fn keep_digest_groups(&mut self, files: &mut Vec<usize>) -> Result<()> {
        let jobs: Vec<WorkerJob> = {
            let all = self.sched.jobs.lock().unwrap();
            files.iter().map(|&idx| all.snapshot(idx)).collect()
        };
        let mut unsent = groups(&jobs).into_iter();
        let window = |conn: &dyn Conn| {
            let queue = conn.reply_queue().unwrap_or(COMPARE_WINDOW);
            queue.clamp(1, COMPARE_WINDOW)
        };
        let (window, checks) = (window(&*self.dst), window(&*self.src));
        let mut in_flight = std::collections::VecDeque::new();
        let mut rechecks = std::collections::VecDeque::<Recheck>::new();
        // Files whose metadata was set or refused.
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
                    let expected = |job: &WorkerJob| {
                        let expected = self.opts.expected_hashes_for(job);
                        (job.dst(), expected.expect("a file with an expected hash"))
                    };
                    let batch = jobs[group.clone()].iter().map(expected).collect();
                    self.dst.send(Request::ValidateDigestBatch(batch))?;
                    in_flight.push_back(Step::Validated(group.collect()));
                }
                // Take each source check that has arrived, and wait for one
                // when too many are owed or nothing else is left.
                while rechecks.front().is_some_and(|(reply, _)| {
                    in_flight.is_empty()
                        || rechecks.len() >= checks
                        || self.src.reply_arrived(reply)
                }) {
                    let (reply, kept) = rechecks.pop_front().expect("a source check");
                    let response = self.src.take_reply(reply);
                    self.settle_recheck(files, &jobs, kept, response)?;
                }
                let Some(step) = in_flight.pop_front() else {
                    return Ok(());
                };
                let response = self.dst.recv()?;
                match step {
                    Step::Validated(group) => {
                        let checked = match response {
                            Response::DigestsValidated(checks) if checks.len() == group.len() => {
                                checks
                            }
                            Response::Err(_) | Response::EndpointError(_) => {
                                // The group failed. We do not know which files need repair.
                                let mut all = self.sched.jobs.lock().unwrap();
                                for i in group {
                                    all[files[i]].compare_per_file = true;
                                }
                                continue;
                            }
                            other => bail!("unexpected response {other:?}"),
                        };
                        let mut kept = group;
                        if checked.iter().any(|check| check.is_err()) {
                            let mut all = self.sched.jobs.lock().unwrap();
                            let mut results = checked.iter();
                            kept.retain(|&i| {
                                if results.next().unwrap().is_ok() {
                                    return true;
                                }
                                if self.compares_whole_here() {
                                    // As after ValidateDigest failed for this file, try
                                    // the kernel copy. Publication still checks the hash.
                                    all.failed_digest(files[i]);
                                } else {
                                    all[files[i]].compare_per_file = true;
                                }
                                false
                            });
                        }
                        // Nothing more is changed once the copy is aborted.
                        if kept.is_empty() || self.sched.is_aborted() {
                            continue;
                        }
                        let ops = kept
                            .iter()
                            .map(|&i| {
                                let existing = jobs[i].dst_entry.as_deref();
                                self.keep_by_digest_op(&jobs[i], existing.expect("a kept file"))
                            })
                            .collect();
                        self.dst.send(Request::Apply { ops })?;
                        in_flight.push_back(Step::Applied(kept));
                    }
                    Step::Applied(group) => {
                        // The change is made, or refused: neither is tried
                        // again, even if this connection fails next.
                        for &i in &group {
                            settled[i] = true;
                        }
                        let kept = self.digest_groups_applied(files, &jobs, group, response)?;
                        if kept.is_empty() {
                            continue;
                        }
                        let request = Request::StatMany {
                            paths: kept.iter().map(|&(i, _)| jobs[i].src()).collect(),
                            sources: Some(kept.iter().map(|&(i, _)| jobs[i].source()).collect()),
                            follow: false,
                        };
                        match self.src.send_pending(request) {
                            Ok(reply) => rechecks.push_back((reply, kept)),
                            Err(error) => {
                                self.settle_recheck(files, &jobs, kept, Err(error))?;
                            }
                        }
                    }
                }
            }
        })();
        // When one side fails, changes already asked of the destination are
        // still made. Take their outcomes, so that none is made twice.
        for step in in_flight {
            let Ok(response) = self.dst.recv() else {
                break;
            };
            if let Step::Applied(group) = step {
                for &i in &group {
                    settled[i] = true;
                }
                match self.digest_groups_applied(files, &jobs, group, response) {
                    Ok(kept) => {
                        for (i, outcome) in kept {
                            self.sched.requeue_finish(files[i], Some(outcome));
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        // The files whose checks are still owed are checked on the next
        // connection.
        for (idx, outcome) in rechecks.into_iter().flat_map(|(_, kept)| kept) {
            self.sched.requeue_finish(files[idx], Some(outcome));
        }
        let mut settled = settled.into_iter();
        files.retain(|_| !settled.next().unwrap());
        result
    }

    /// Act on the receiver's outcomes of setting a group's metadata: count
    /// the files kept, and return them with their outcomes.
    fn digest_groups_applied(
        &mut self,
        files: &[usize],
        jobs: &[WorkerJob],
        group: Vec<usize>,
        response: Response,
    ) -> Result<Vec<(usize, MetadataOutcome)>> {
        const WHAT: &str = "update metadata after expected digest match";
        let outcomes = match change_ok(response, WHAT) {
            Ok(Response::Applied(outcomes)) if outcomes.len() == group.len() => outcomes,
            Ok(other) => bail!("unexpected metadata response: {other:?}"),
            Err(error) => {
                for i in group {
                    self.record_file_failure(files[i], &error);
                }
                return Ok(Vec::new());
            }
        };
        let mut kept = Vec::new();
        for (i, outcome) in group.into_iter().zip(outcomes) {
            let (idx, job) = (files[i], &jobs[i]);
            match outcome {
                Ok(Applied::Metadata(outcome)) => {
                    job.done().store(job.entry.size, Relaxed);
                    self.progress
                        .bytes_unchanged
                        .fetch_add(job.entry.size, Relaxed);
                    self.progress.bytes_total.fetch_sub(job.entry.size, Relaxed);
                    kept.push((i, outcome));
                }
                Ok(Applied::Done) => bail!("receiver omitted file metadata outcome"),
                Err(error) => {
                    let error = ChangeFailed::replying(WHAT, error);
                    // The receiver would not change the file in place: it is
                    // replaced.
                    if self.replacing(idx, &error) {
                        self.sched.requeue(idx);
                    } else if self.kept_by_policy(job, &error) {
                        self.skip_kept(idx, job);
                    } else {
                        self.record_file_failure(idx, &error);
                    }
                }
            }
        }
        Ok(kept)
    }

    /// Complete files kept by their expected hashes whose sources have not
    /// changed since the scan, from the reply to their check.
    fn settle_recheck(
        &mut self,
        files: &[usize],
        jobs: &[WorkerJob],
        kept: Vec<(usize, MetadataOutcome)>,
        response: Result<Response>,
    ) -> Result<()> {
        let checked = response.and_then(|response| match ok(response, "stat")? {
            Response::Stats(entries) if entries.len() == kept.len() => Ok(entries),
            other => bail!("unexpected response {other:?}"),
        });
        let entries = match checked {
            Ok(entries) => entries,
            // Their metadata is in place: only this check is left. Each file
            // is checked on its own, so that one that cannot be fails alone.
            Err(error) => {
                for (i, outcome) in kept {
                    self.sched.requeue_finish(files[i], Some(outcome));
                }
                if self.transport_dead() || crate::conn::is_deferred_request_error(&error) {
                    return Err(error);
                }
                return Ok(());
            }
        };
        for ((i, outcome), now) in kept.into_iter().zip(entries) {
            let (idx, job) = (files[i], &jobs[i]);
            let completed = self
                .source_unchanged(idx, job, DestinationAtRecheck::Matched, now)
                .and_then(|unchanged| {
                    if unchanged {
                        self.complete_file(job.clone(), Some(outcome))?;
                    }
                    Ok(())
                });
            if let Err(error) = completed {
                self.record_file_failure(idx, &error);
            }
        }
        Ok(())
    }
}

/// Split files into groups that share a request, in order. A group also ends
/// before its files' errors, each naming its destination, could overfill a
/// reply.
fn groups(jobs: &[WorkerJob]) -> Vec<std::ops::Range<usize>> {
    let hint = |job: &WorkerJob| crate::proto::failed_small_file_hint(&job.dst());
    let mut groups = Vec::new();
    let mut replies = crate::proto::SmallFileReplies::default();
    let (mut start, mut bytes) = (0, 0);
    for (i, job) in jobs.iter().enumerate() {
        let attributes = job.entry.inode_metadata.as_ref();
        let size = job.entry.size + attributes.map_or(0, |m| m.size_hint()) as u64;
        if i > start
            && (i - start >= GROUP_FILES
                || bytes + size > GROUP_BYTES
                || !replies.fits(
                    job.paths.dst_len(),
                    || jobs[start..i].iter().map(hint).sum(),
                    || hint(job),
                ))
        {
            groups.push(start..i);
            (start, bytes) = (i, 0);
            replies.start();
        }
        bytes += size;
        replies.add(job.paths.dst_len(), || hint(job));
    }
    if start < jobs.len() {
        groups.push(start..jobs.len());
    }
    groups
}
