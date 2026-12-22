//! Overlap the last source checks for a small snapshot download. Each check
//! has its own reply and follows selection of its held donor. Only confirmed
//! misses without partials use the ordinary small-file read and write path.

use super::*;
use crate::transfer::publication::{source_recheck_reply, source_recheck_request};

/// Until settled, each file is an ordinary probe. A connection failure
/// returns exactly those probes, including misses still waiting for a read.
enum Probe {
    Lookup,
    Ready,
    Copy,
    Alone,
    Settled,
}

impl Worker {
    pub(in crate::transfer) fn snapshot_candidate(&self, idx: usize) -> bool {
        if !self.opts.snapshots.enabled()
            || self.opts.snapshots.dedupe
            || !self.opts.src_remote
            || self.opts.dst_remote
            || self.opts.same_host
            || self.opts.restricted_source
            || self.opts.restricted_receiver
            || self.opts.dry_run
            || self.opts.checksum
            || self.opts.hash_or_copy
            || self.opts.hardlinks
            || self.opts.sparse
            || self.bwlimit.is_some()
            || self.opts.tuning.force_ranges()
            || !self.src.supports_request_pipelining()
        {
            return false;
        }
        let jobs = self.sched.jobs.lock().unwrap();
        let job = &jobs[idx];
        jobs.destination(idx).is_none()
            && matches!(
                job.target_condition,
                TargetCondition::Any | TargetCondition::Absent
            )
            && !job.inplace
            && !job.compare_per_file
            && !job.replace
            && job.attempt == 0
            && !self.opts.has_expected_for(job)
            && job.entry.size < crate::fsops::RESUMABLE_PARTIAL_MIN
            && job.entry.size <= fast_file_size_limit(&self.opts, None)
    }

    pub(super) fn snapshot_batch(&mut self, idx: usize) -> Result<()> {
        // Leave room for setup and previously issued publication replies.
        let window = self
            .src
            .reply_queue()
            .unwrap_or(crate::fsops::FD_CACHE_MAX)
            .saturating_sub(self.publications.len() + 1)
            .min(crate::fsops::FD_CACHE_MAX)
            .min(self.fast_batch_files)
            .min(self.opts.tuning.pipeline_depth.unwrap_or(usize::MAX));
        let budget = self
            .opts
            .tuning
            .batch_bytes()
            .saturating_sub(self.job(idx).entry.size);
        let mut files = vec![(idx, Probe::Lookup)];
        for i in
            self.sched
                .take_probe_peers(idx, self.gate.active(), window.saturating_sub(1), budget)
        {
            if self.snapshot_candidate(i) {
                files.push((i, Probe::Lookup));
            } else {
                self.sched.return_unstarted(Item::File(i));
            }
        }
        if files.len() == 1 {
            return self.handle_file(idx).or_else(|e| self.file_error(idx, e));
        }

        let result = self.check_snapshots(&mut files);
        let mut copies = Vec::new();
        let mut alone = Vec::new();
        for (i, probe) in files {
            match probe {
                Probe::Settled => {}
                Probe::Lookup => self.sched.return_unstarted(Item::File(i)),
                _ if result.is_err() || self.sched.is_aborted() => self.sched.requeue_probed(i),
                Probe::Copy => copies.push(i),
                Probe::Alone => alone.push(i),
                _ => unreachable!("snapshot probe still pending"),
            }
        }
        result?;
        if !copies.is_empty() {
            self.sched.batch_probes(copies.len());
        }
        self.process_claimed_files(copies, alone, None)
    }

    fn check_snapshots(&mut self, files: &mut [(usize, Probe)]) -> Result<()> {
        // Do the local lookups first. Even a slow disk lookup must not
        // make an earlier source check wait for the rest of the group.
        for (position, (idx, probe)) in files.iter_mut().enumerate() {
            if self.sched.is_aborted() || !self.gate.allowed(self.id) {
                break;
            }
            let job = self.job(*idx);
            let result = self.snapshot_request(Request::TrySnapshotAhead {
                path: job.dst(),
                plan: Box::new(self.snapshot_plan(&job)),
                first: position == 0,
            });
            *probe = match result {
                Ok(SnapshotReply::Ready) => Probe::Ready,
                Ok(SnapshotReply::Unused) => Probe::Copy,
                Ok(SnapshotReply::TryAlone) => Probe::Alone,
                Ok(other) => bail!("unexpected snapshot lookup reply {other:?}"),
                Err(error) => {
                    self.snapshot_error(*idx, error)?;
                    Probe::Settled
                }
            };
        }
        #[cfg(debug_assertions)]
        crate::fsops::test_race_barrier(
            "SYQ_TEST_SNAPSHOT_READY_FILE",
            "SYQ_TEST_SNAPSHOT_CONTINUE_FILE",
            "snapshot source checks",
        )?;
        let mut pending = Vec::new();
        for (idx, probe) in files {
            if matches!(probe, Probe::Ready) && !self.sched.is_aborted() {
                let request = source_recheck_request(&self.job(*idx));
                pending.push((*idx, probe, self.src.send_pending(request)?));
            }
        }
        for (idx, probe, reply) in pending {
            // A broken stream ends this worker. An error reply belongs
            // only to its file. Drain issued checks even after cancellation.
            let response = self.src.take_reply(reply)?;
            if self.sched.is_aborted() {
                continue;
            }
            let job = self.job(idx);
            let result = source_recheck_reply(response).and_then(|now| {
                if source_changed(&job.entry, now.as_ref()) {
                    self.retry_changed_small(idx, &job, now);
                    self.sched.ranges_ready(idx, vec![]);
                    return Ok(Probe::Settled);
                }
                let reply = self.publish_snapshot(&job)?;
                if self.snapshot_linked(idx, &job, reply)? {
                    self.complete_link(idx, job)?;
                    Ok(Probe::Settled)
                } else {
                    Ok(Probe::Copy)
                }
            });
            *probe = match result {
                Ok(done) => done,
                Err(error) => {
                    self.snapshot_error(idx, error)?;
                    Probe::Settled
                }
            };
        }
        Ok(())
    }

    fn snapshot_error(&mut self, idx: usize, error: anyhow::Error) -> Result<()> {
        // On a connection failure the caller still owns this probe.
        self.file_error(idx, error)?;
        self.sched.ranges_ready(idx, vec![]);
        Ok(())
    }

    pub(super) fn snapshot_linked(
        &self,
        idx: usize,
        job: &WorkerJob,
        reply: SnapshotReply,
    ) -> Result<bool> {
        match reply {
            SnapshotReply::Linked {
                dev,
                ino,
                partials_remain,
            } => {
                if partials_remain {
                    self.progress
                        .earlier_partials
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .insert(idx);
                }
                self.record_hardlink_identity(idx, job, Some((dev, ino)))?;
                Ok(true)
            }
            SnapshotReply::Unused => Ok(false),
            other => bail!("unexpected snapshot reply {other:?}"),
        }
    }

    pub(super) fn complete_link(&self, idx: usize, job: WorkerJob) -> Result<()> {
        self.sched.ranges_ready(idx, vec![]);
        job.done().store(job.entry.size, Relaxed);
        self.progress.bytes_total.fetch_sub(job.entry.size, Relaxed);
        self.progress
            .bytes_unchanged
            .fetch_add(job.entry.size, Relaxed);
        self.complete_file(job, false)
    }
}
