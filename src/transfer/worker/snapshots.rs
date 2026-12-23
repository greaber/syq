//! Small round-trip counts for a download with `--link-dest`. A worker looks
//! up many files at once in the earlier snapshots, which are on its own
//! machine, and holds the ones that match open. Then it checks all their
//! sources again with one request, and links them. The files without a match
//! are copied as they would be without `--link-dest`.
//!
//! The order for each file is that of `Worker::try_snapshot`: choose and hold
//! a snapshot file, check the source again, then link if neither has changed.

use super::*;
use crate::hashing::Digest;
use crate::transfer::publication::{source_recheck_reply, source_recheck_request};

/// What is known of a claimed file.
enum Probe {
    /// Not looked up yet.
    Lookup,
    /// Its snapshot file has other names, one of which is being linked.
    Shared((u64, u64)),
    /// Its snapshot file matches, but for the contents. Hash the source.
    NeedsHash,
    /// Its snapshot file is held open, ready to link.
    Ready,
    /// Copy it: there is no snapshot file to link.
    Copy,
    /// It needs its own look at the destination, as for an earlier partial.
    Alone,
    /// Linked, failed or skipped.
    Settled,
}

struct Claimed {
    idx: usize,
    probe: Probe,
    /// The source's hash, where a link needs equal contents.
    hash: Option<Digest>,
}

impl Worker {
    /// Whether to look the file up together with others. One whose existing
    /// destination is compared before looking for a snapshot file, or is
    /// replaced for its metadata, keeps the per-file path.
    pub(in crate::transfer) fn snapshot_candidate(&self, idx: usize) -> bool {
        if !self.opts.snapshots.enabled()
            || !self.opts.src_remote
            || self.opts.dst_remote
            || self.opts.same_host
            || self.opts.restricted_receiver
            || self.opts.dry_run
            || !self.src.supports_request_pipelining()
        {
            return false;
        }
        let jobs = self.sched.jobs.lock().unwrap();
        let job = &jobs[idx];
        !jobs.has_looked_up_snapshot(idx)
            && !matches!(
                job.target_condition,
                TargetCondition::MatchesFingerprint { .. }
            )
            && (jobs.destination(idx).is_none()
                || !(self.opts.checksum || self.opts.protects_existing_contents()))
            && !job.inplace
            && !job.compare_per_file
            && !job.replace
            && job.attempt == 0
            && !self.opts.has_expected_for(job)
    }

    /// Whether an earlier snapshot no longer matters to how the file is
    /// copied: there is none, or it has nothing to link. `--dedupe` still
    /// has to share the finished file's contents with a snapshot file, which
    /// only the per-file path does.
    pub(super) fn past_snapshots(&self, jobs: &crate::sched::Jobs, idx: usize) -> bool {
        !self.opts.snapshots.enabled()
            || (jobs.has_looked_up_snapshot(idx) && !self.opts.snapshots.dedupe)
    }

    /// Claim files near `idx`, link those with a match in a snapshot, and
    /// copy the small ones among the others.
    pub(super) fn snapshot_batch(&mut self, idx: usize) -> Result<()> {
        let size = self.job(idx).entry.size;
        let batch_bytes = self.opts.tuning.batch_bytes();
        // Lookups move no data, so a batch needs no limit on its bytes
        // unless they are hashed.
        let max_bytes = if self.opts.checksum || self.opts.hash_or_copy {
            batch_bytes
        } else {
            u64::MAX
        };
        let siblings = self.sched.take_comparison_peers(
            (idx, size),
            self.gate.active(),
            self.fast_batch_files,
            max_bytes,
            max_bytes,
            false,
        );
        let (siblings, others): (Vec<_>, Vec<_>) = siblings
            .into_iter()
            .partition(|&i| self.snapshot_candidate(i));
        self.sched.return_comparison_peers(&others);
        let mut files: Vec<_> = std::iter::once(idx)
            .chain(siblings)
            .map(|idx| Claimed {
                idx,
                probe: Probe::Lookup,
                hash: None,
            })
            .collect();
        // No later request on these connections may come between holding a
        // snapshot file and linking it.
        let mut result = self.settle_publications(true);
        for group in files.chunks_mut(crate::proto::MAX_HELD_SNAPSHOTS) {
            if result.is_err() || self.stopping() {
                break;
            }
            result = self.link_snapshots(group);
        }

        let go_on = result.is_ok() && !self.stopping();
        let (mut fast, mut alone) = (Vec::new(), Vec::new());
        let (mut done, mut bytes) = (0, 0u64);
        for Claimed { idx, probe, .. } in files {
            match probe {
                Probe::Alone if go_on => {
                    alone.push(idx);
                    continue;
                }
                // Under a bandwidth limit the size of a batch depends on it.
                Probe::Copy if go_on && self.bwlimit.is_none() && self.fast_eligible(idx) => {
                    let size = self.job(idx).entry.size;
                    if fast.is_empty() || bytes.saturating_add(size) <= batch_bytes {
                        bytes += size;
                        fast.push(idx);
                        continue;
                    }
                    self.sched.requeue(idx);
                }
                Probe::Settled => {}
                // Another worker, or this one, copies the file its own way,
                // or looks it up if that has not been done.
                _ => self.sched.requeue(idx),
            }
            done += 1;
        }
        self.sched
            .leave_fast_batch(done, alone.len(), fast.is_empty());
        result?;
        self.copy_claimed(fast, alone, None)
    }

    /// Whether to start nothing further: the copy failed, or the tuner
    /// parked this worker.
    fn stopping(&self) -> bool {
        self.sched.is_aborted() || !self.gate.allowed(self.id)
    }

    /// Look `files` up, and link those that match.
    fn link_snapshots(&mut self, files: &mut [Claimed]) -> Result<()> {
        loop {
            let mut first = true;
            let unknown = files
                .iter_mut()
                .filter(|file| matches!(file.probe, Probe::Lookup));
            self.look_up(unknown.map(|file| (file, None)).collect(), &mut first)?;

            // The names of one file are linked in turn, by whichever worker
            // holds its reservation, from choosing the file through linking
            // it. Look the file up again under the reservation.
            let mut held = Vec::new();
            let mut reserved = Vec::new();
            let mut contended = None;
            let ready = files.iter().any(|file| matches!(file.probe, Probe::Ready));
            for file in files.iter_mut() {
                let Probe::Shared(key) = file.probe else {
                    continue;
                };
                if self.stopping() {
                    break;
                }
                match self.sched.reserve_donor(key, false) {
                    Some(guard) => {
                        held.push(guard);
                        reserved.push((file, Some(key)));
                    }
                    None if contended.is_none() => contended = Some((file, key)),
                    None => {}
                }
            }
            // Wait for another worker only while holding nothing.
            if let (Some((file, key)), true, false) = (contended, held.is_empty(), ready) {
                if let Some(guard) = self.sched.reserve_donor(key, true) {
                    held.push(guard);
                    reserved.push((file, Some(key)));
                }
            }
            self.look_up(reserved, &mut first)?;

            self.recheck_links(files)?;
            drop(held);
            let unfinished = files.iter().any(|file| {
                matches!(
                    file.probe,
                    Probe::Lookup | Probe::Shared(_) | Probe::NeedsHash
                )
            });
            if !unfinished || self.stopping() {
                return Ok(());
            }
            self.hash_sources(files)?;
        }
    }

    /// Look files up, with the reservations held for them. The receiver
    /// keeps those that match open with the ones it already holds, unless
    /// this is the `first` request of a group.
    fn look_up(
        &mut self,
        mut files: Vec<(&mut Claimed, Option<(u64, u64)>)>,
        first: &mut bool,
    ) -> Result<()> {
        let mut ready = !*first;
        while !files.is_empty() && !self.stopping() {
            let mut lookups = Vec::new();
            let mut bytes = 0usize;
            for (file, reserved) in &files {
                let job = self.job(file.idx);
                let mut plan = self.snapshot_plan(&job);
                plan.hash = file.hash.clone();
                let lookup = SnapshotLookup {
                    path: job.dst(),
                    plan,
                    reserved: *reserved,
                };
                bytes = bytes.saturating_add(lookup.size_hint());
                if bytes > SOURCE_BATCH_PATH_BYTES && !lookups.is_empty() {
                    break;
                }
                lookups.push(lookup);
            }
            let count = lookups.len();
            let request = Request::TrySnapshots {
                files: lookups,
                first: std::mem::take(first),
            };
            let replies = self.snapshot_requests(request, count)?;
            for ((file, reserved), reply) in files.drain(..count).zip(replies) {
                file.probe = match reply {
                    Ok(SnapshotReply::Ready) => {
                        ready = true;
                        self.looked_up(file.idx);
                        Probe::Ready
                    }
                    Ok(SnapshotReply::Unused) => {
                        self.looked_up(file.idx);
                        Probe::Copy
                    }
                    Ok(SnapshotReply::TryAlone) => Probe::Alone,
                    Ok(SnapshotReply::NeedsHash) if file.hash.is_none() => Probe::NeedsHash,
                    Ok(SnapshotReply::Shared(key)) if reserved.is_none() => Probe::Shared(key),
                    // Its turn comes once the files held now are linked.
                    Ok(SnapshotReply::Full) if ready => continue,
                    Ok(other) => bail!("unexpected snapshot lookup reply {other:?}"),
                    Err(error) => {
                        self.file_error(file.idx, error)?;
                        Probe::Settled
                    }
                };
            }
        }
        Ok(())
    }

    fn looked_up(&self, idx: usize) {
        self.sched.jobs.lock().unwrap().looked_up_snapshot(idx);
    }

    /// Hash the source of each file whose snapshot file matches so far. It
    /// is then looked up again, to compare the contents.
    fn hash_sources(&mut self, files: &mut [Claimed]) -> Result<()> {
        let window = self
            .src
            .reply_queue()
            .map_or(usize::MAX, |queue| queue.saturating_sub(2).max(1));
        let mut files: Vec<_> = files
            .iter_mut()
            .filter(|file| matches!(file.probe, Probe::NeedsHash))
            .collect();
        for files in files.chunks_mut(window) {
            let mut pending = Vec::with_capacity(files.len());
            for file in files.iter() {
                let request = self.snapshot_hash_request(&self.job(file.idx));
                pending.push(self.src.send_pending(request)?);
            }
            for (file, reply) in files.iter_mut().zip(pending) {
                let response = self.src.take_reply(reply)?;
                match self.snapshot_source_hash(&self.job(file.idx), response) {
                    Ok(Some(hash)) => {
                        file.hash = Some(hash);
                        file.probe = Probe::Lookup;
                    }
                    Ok(None) => {
                        self.looked_up(file.idx);
                        file.probe = Probe::Copy;
                    }
                    Err(error) => {
                        self.file_error(file.idx, error)?;
                        file.probe = Probe::Settled;
                    }
                }
            }
        }
        Ok(())
    }

    /// Check the sources of the files that are ready again, and link those
    /// that have not changed.
    fn recheck_links(&mut self, files: &mut [Claimed]) -> Result<()> {
        #[cfg(debug_assertions)]
        crate::fsops::test_race_barrier(
            "SYQ_TEST_SNAPSHOT_READY_FILE",
            "SYQ_TEST_SNAPSHOT_CONTINUE_FILE",
            "snapshot source checks",
        )?;
        let mut groups: Vec<(Vec<&mut Claimed>, Vec<WorkerJob>)> = Vec::new();
        let mut bytes = usize::MAX;
        for file in files {
            if !matches!(file.probe, Probe::Ready) {
                continue;
            }
            let job = self.job(file.idx);
            // The reply carries the metadata that the copy preserves.
            let metadata = job.entry.inode_metadata.as_ref();
            let size = job_source_request_bytes(&job)
                .saturating_add(256)
                .saturating_add(metadata.map_or(0, |metadata| metadata.size_hint()));
            bytes = bytes.saturating_add(size);
            if bytes > SOURCE_BATCH_PATH_BYTES {
                bytes = size;
                groups.push(Default::default());
            }
            let (files, jobs) = groups.last_mut().expect("a group was started");
            files.push(file);
            jobs.push(job);
        }
        if self.sched.is_aborted() {
            return Ok(());
        }
        let mut pending = Vec::with_capacity(groups.len());
        for (_, jobs) in &groups {
            pending.push(self.src.send_pending(source_recheck_request(jobs))?);
        }
        for ((files, jobs), reply) in groups.into_iter().zip(pending) {
            // A broken connection ends this worker. Read the replies of the
            // requests already sent even after the copy is aborted.
            let response = self.src.take_reply(reply)?;
            if self.sched.is_aborted() {
                continue;
            }
            let found = match source_recheck_reply(response, jobs.len()) {
                Ok(entries) => entries.into_iter().map(Ok).collect(),
                Err(error) if jobs.len() == 1 => vec![Err(error)],
                // One source that cannot be checked fails the request. Ask
                // for each, to learn which.
                Err(_) => self.recheck_each(&jobs)?,
            };
            let mut unchanged = Vec::new();
            for ((file, job), found) in files.into_iter().zip(jobs).zip(found) {
                match found {
                    // Copying it finds the change again, and retries.
                    Ok(now) if source_changed(&job.entry, now.as_ref()) => {
                        file.probe = Probe::Copy;
                    }
                    Ok(_) => unchanged.push((file, job)),
                    Err(error) => {
                        self.file_error(file.idx, error)?;
                        file.probe = Probe::Settled;
                    }
                }
            }
            if unchanged.is_empty() {
                continue;
            }
            let links = unchanged
                .iter()
                .map(|(_, job)| self.snapshot_link(job))
                .collect();
            let replies =
                self.snapshot_requests(Request::PublishSnapshots(links), unchanged.len())?;
            for ((file, job), reply) in unchanged.into_iter().zip(replies) {
                match reply.and_then(|reply| self.snapshot_linked(file.idx, &job, reply)) {
                    Ok(true) => {
                        file.probe = Probe::Settled;
                        self.complete_link(job)?;
                    }
                    Ok(false) => file.probe = Probe::Copy,
                    Err(error) => {
                        self.file_error(file.idx, error)?;
                        file.probe = Probe::Settled;
                    }
                }
            }
        }
        Ok(())
    }

    fn recheck_each(&mut self, jobs: &[WorkerJob]) -> Result<Vec<Result<Option<Entry>>>> {
        let mut found = Vec::with_capacity(jobs.len());
        let window = self.src.reply_queue().unwrap_or(jobs.len()).max(3) - 2;
        for jobs in jobs.chunks(window) {
            let mut pending = Vec::with_capacity(jobs.len());
            for job in jobs {
                let request = source_recheck_request(std::slice::from_ref(job));
                pending.push(self.src.send_pending(request)?);
            }
            for reply in pending {
                let response = self.src.take_reply(reply)?;
                found.push(
                    source_recheck_reply(response, 1)
                        .map(|mut entries| entries.pop().expect("one entry")),
                );
            }
        }
        Ok(found)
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

    pub(super) fn complete_link(&self, job: WorkerJob) -> Result<()> {
        job.done().store(job.entry.size, Relaxed);
        self.progress.bytes_total.fetch_sub(job.entry.size, Relaxed);
        self.progress
            .bytes_unchanged
            .fetch_add(job.entry.size, Relaxed);
        self.complete_file(job, None)
    }
}
