//! Overlap the last source checks for a small snapshot download. Each check
//! has its own reply and follows selection of its held donor. Only confirmed
//! misses without partials can overlap their single-block reads, then
//! their checks after writing. Every file gets its own error and retry.

use super::*;
use crate::conn::PendingReply;
use crate::transfer::publication::{source_recheck_reply, source_recheck_request, SNAPSHOT_GROUP};

/// A lost connection must preserve both a rejected donor and a prepared
/// receiver stage. Only unselected files can start over at lookup.
enum Probe {
    Lookup,
    Shared((u64, u64)),
    Ready,
    Copy,
    CopyAlone,
    Prepared(u64),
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
            || self.src.tcp_socket().is_some()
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
            .saturating_sub(self.publications.len() + 2)
            .min(crate::fsops::FD_CACHE_MAX)
            .min(self.fast_batch_files)
            .min(self.opts.tuning.pipeline_depth.unwrap_or(usize::MAX));
        if window < 2 {
            return self.handle_file(idx).or_else(|e| self.file_error(idx, e));
        }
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
        let result = self
            .check_snapshots(&mut files)
            .and_then(|()| self.copy_misses(&mut files));
        for (i, probe) in files {
            match probe {
                Probe::Settled => {}
                Probe::Prepared(size) => {
                    // The receiver already owns the stage. Retry the same
                    // single block, as for an interrupted individual read.
                    let range = self.sched.ranges_ready(i, vec![(0, size)]).unwrap();
                    self.sched.retry_range(&range, 0);
                }
                Probe::Ready | Probe::Copy | Probe::CopyAlone => {
                    // A worker can retire between selection and Prepare.
                    // Never let its replacement select a different donor.
                    self.sched.jobs.lock().unwrap()[i].compare_per_file = true;
                    self.sched.requeue_probed(i);
                }
                // Discovery has neither selected nor rejected a donor. A
                // parked worker can leave the entire lookup to its peer.
                Probe::Lookup | Probe::Shared(_) | Probe::Alone => self.sched.requeue_probed(i),
            }
        }
        result
    }

    fn copy_misses(&mut self, files: &mut [(usize, Probe)]) -> Result<()> {
        // A whole block cannot be split or stolen on a reconnect.
        let block = self
            .sched
            .block
            .min(self.transfer_block())
            .min(COMPACT_PATCH_BYTES);
        let mut copies = Vec::new();
        for file in files.iter_mut() {
            if matches!(file.1, Probe::Copy) {
                let size = self.job(file.0).entry.size;
                if size == 0 || size > block || self.opts.ssh_channels.split_download.load(Relaxed)
                {
                    file.1 = Probe::CopyAlone;
                } else {
                    copies.push(file);
                }
            }
        }
        // A trailing read can travel with earlier checks. With no such
        // overlap, a lone file keeps ordinary deferred publication.
        let overlap = self.id < self.opts.snapshot_overlap_workers && copies.len() > SNAPSHOT_GROUP;
        if !overlap && copies.len() % SNAPSHOT_GROUP == 1 {
            copies.pop().unwrap().1 = Probe::CopyAlone;
        }
        if !copies.is_empty() {
            self.settle_publications(true)?;
            self.copy_snapshot_groups(&mut copies, overlap)?;
        }
        for (idx, probe) in files {
            if matches!(probe, Probe::Alone | Probe::CopyAlone)
                && !self.sched.is_aborted()
                && self.gate.allowed(self.id)
            {
                // Never look up a donor again after a failed validation.
                let checked = matches!(probe, Probe::CopyAlone);
                *probe = Probe::Settled;
                self.handle_with_hash(*idx, &mut None, checked)
                    .or_else(|e| self.file_error(*idx, e))?;
            }
        }
        Ok(())
    }

    fn copy_snapshot_groups(
        &mut self,
        copies: &mut [&mut (usize, Probe)],
        overlap: bool,
    ) -> Result<()> {
        let mut reads = Vec::new();
        let mut prepared = Vec::new();
        for group in copies.chunks_mut(SNAPSHOT_GROUP) {
            // The previous reads are in flight. Prepare before starting
            // their checks so no local setup delays publication.
            let previous = !reads.is_empty();
            for (idx, probe) in group.iter_mut().map(|p| &mut **p) {
                if self.sched.is_aborted() || !self.gate.allowed(self.id) {
                    break;
                }
                let job = self.job(*idx);
                let size = job.entry.size;
                match self.prepare_file(*idx, &job, true) {
                    Ok(prepared) if prepared.partial_size.is_some() || prepared.has_candidates => {
                        *probe = Probe::CopyAlone;
                        continue;
                    }
                    Ok(_) => *probe = Probe::Prepared(size),
                    Err(error)
                        if previous
                            && ChangeFailed::is(&error)
                            && capacity_os_kind(os_kind_of(&error)) =>
                    {
                        // This Prepare would normally follow the previous
                        // publications. Finish only those already issued,
                        // then report the confirmed error and abort even
                        // if the connection failed while settling them.
                        let result = self
                            .write_snapshot_reads(&mut reads)
                            .and_then(|()| self.settle_publications(true));
                        self.record_file_failure(*idx, &error);
                        self.sched.ranges_ready(*idx, vec![]);
                        *probe = Probe::Settled;
                        return result;
                    }
                    Err(error) => {
                        self.snapshot_error(*idx, error)?;
                        *probe = Probe::Settled;
                        continue;
                    }
                }
                if previous {
                    prepared.push((*idx, probe, job));
                } else {
                    let reply = self.read_snapshot_miss(&job)?;
                    reads.push((*idx, probe, job, reply));
                }
            }
            if previous {
                self.write_snapshot_reads(&mut reads)?;
            }
            // Queue the next reads *behind* the checks. The checks can
            // now travel with them, without waiting for any new payload.
            for (idx, probe, job) in prepared.drain(..) {
                if self.sched.is_aborted() {
                    break;
                }
                let reply = self.read_snapshot_miss(&job)?;
                reads.push((idx, probe, job, reply));
            }
            if !overlap {
                self.write_snapshot_reads(&mut reads)?;
            }
            self.settle_publications(true)?;
        }
        if !reads.is_empty() {
            self.write_snapshot_reads(&mut reads)?;
            self.settle_publications(true)?;
        }
        Ok(())
    }

    fn read_snapshot_miss(&mut self, job: &WorkerJob) -> Result<PendingReply> {
        let size = job.entry.size;
        let reply = self.src.send_pending(Request::ReadRange {
            path: job.src(),
            source: self.source_reference(job),
            attempt: job.attempt,
            off: 0,
            len: size as u32,
        })?;
        self.benchmark.range_requests += 1;
        self.benchmark.max_request_bytes = self.benchmark.max_request_bytes.max(size);
        Ok(reply)
    }

    fn write_snapshot_reads(
        &mut self,
        reads: &mut Vec<(usize, &mut Probe, WorkerJob, PendingReply)>,
    ) -> Result<()> {
        for (idx, probe, job, reply) in reads.drain(..) {
            let response = self.src.take_reply(reply)?;
            if self.sched.is_aborted() {
                continue;
            }
            let write = ok(response, "read").and_then(|block| {
                let bytes = job.entry.size;
                let request = self.range_write_request(&job, 0, bytes, block)?;
                self.send_range_write(request)?;
                change_ok(self.dst.recv()?, "write")?;
                job.done().store(bytes, Relaxed);
                self.progress.add_bytes(bytes);
                Ok(())
            });
            if let Err(error) = write {
                self.snapshot_error(idx, error)?;
                *probe = Probe::Settled;
                continue;
            }
            self.sched.ranges_ready(idx, vec![]);
            *probe = Probe::Settled;
            self.begin_publication(idx, None)?;
        }
        Ok(())
    }

    fn check_snapshots(&mut self, files: &mut [(usize, Probe)]) -> Result<()> {
        let mut first = true;
        // A reservation covers selection through publication. Never wait for
        // a peer while holding another reservation. Contended names get a
        // fresh lookup in the next group, after dropping every reservation.
        loop {
            let mut held = Vec::new();
            let mut deferred = false;
            for (idx, probe) in files.iter_mut() {
                if self.sched.is_aborted() || !self.gate.allowed(self.id) {
                    break;
                }
                let reserved = match *probe {
                    Probe::Lookup => None,
                    Probe::Shared(key) => {
                        let Some(guard) = self.sched.reserve_donor(key, held.is_empty()) else {
                            deferred = true;
                            continue;
                        };
                        held.push(guard);
                        Some(key)
                    }
                    _ => continue,
                };
                let job = self.job(*idx);
                let result = self.snapshot_request(Request::TrySnapshotAhead {
                    path: job.dst(),
                    plan: Box::new(self.snapshot_plan(&job)),
                    first,
                    reserved,
                });
                first = false;
                *probe = match result {
                    Ok(SnapshotReply::Ready) => Probe::Ready,
                    Ok(SnapshotReply::Unused) => Probe::Copy,
                    Ok(SnapshotReply::TryAlone) => Probe::Alone,
                    Ok(SnapshotReply::Shared(key)) if reserved.is_none() => {
                        deferred = true;
                        Probe::Shared(key)
                    }
                    Ok(other) => bail!("unexpected snapshot lookup reply {other:?}"),
                    Err(error) => {
                        self.snapshot_error(*idx, error)?;
                        Probe::Settled
                    }
                };
            }
            self.recheck_links(files)?;
            if !deferred || self.sched.is_aborted() || !self.gate.allowed(self.id) {
                return Ok(());
            }
            // A wait for a shared donor can span many round trips. Finish
            // earlier publications before waiting, between donor groups.
            self.settle_publications(true)?;
            first = true;
        }
    }

    fn recheck_links(&mut self, files: &mut [(usize, Probe)]) -> Result<()> {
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
                    // Same as try_snapshot: copy the file and let its
                    // post-write check drive any source-change retry.
                    return Ok(false);
                }
                let reply = self.publish_snapshot(&job)?;
                self.snapshot_linked(idx, &job, reply)
            });
            match result {
                Ok(true) => {
                    *probe = Probe::Settled;
                    self.complete_link(idx, job)?;
                }
                Ok(false) => *probe = Probe::Copy,
                Err(error) => {
                    self.snapshot_error(idx, error)?;
                    *probe = Probe::Settled;
                }
            }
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
        self.complete_file(job, None)
    }
}
