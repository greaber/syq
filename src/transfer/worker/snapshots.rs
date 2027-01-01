//! Few requests for a copy with `--link-dest`. A worker looks up many files
//! at once in the earlier snapshots on the receiver, and holds
//! the ones that match open. Then it checks all their sources again with one
//! request, which for a download is one round trip, and links them. The files
//! without a match are copied as they would be without `--link-dest`.
//!
//! The order for each file is that of `Worker::try_snapshot`: choose and hold
//! a snapshot file, check the source again, then link if neither has changed.

use super::*;
use crate::hashing::Digest;
use crate::transfer::publication::{source_recheck_reply, source_recheck_request};

/// How many files a worker of a local copy claims at once. More requests cost
/// little there, but on slow storage the last worker with many files would keep
/// the others waiting for seconds.
const LOCAL_GROUP_FILES: usize = 64;

/// How often to look again after the source or snapshot file changed just
/// before the link. A change to the snapshot itself also requires comparing
/// contents. After that the file is copied.
pub(super) const SNAPSHOT_RETRIES: usize = 3;

/// Wait while matching snapshot files are held, for a test to change them.
#[cfg(debug_assertions)]
pub(super) fn hold_with_snapshot_files_for_test() -> Result<()> {
    crate::fsops::test_race_barrier(
        "SYQ_TEST_SNAPSHOT_HELD_FILE",
        "SYQ_TEST_SNAPSHOT_LINK_FILE",
        "held snapshot files",
    )
}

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
    /// Linked, failed, skipped or queued to be copied.
    Settled,
}

struct Claimed {
    idx: usize,
    probe: Probe,
    /// The source fingerprint used for the most recent lookup.
    source: FileFingerprint,
    /// Earlier copies may have left partials of it.
    partials: bool,
    /// Snapshot files that were reserved for it and did not match after all.
    ruled_out: Vec<(u64, u64)>,
    /// How often either file changed just before the link.
    changes: usize,
    /// The source's hash, where a link needs equal contents.
    hash: Option<Digest>,
}

impl Worker {
    /// Whether to look the file up together with others. One whose existing
    /// destination may be kept without looking for a snapshot file, or is
    /// replaced for its metadata, keeps the per-file path.
    pub(in crate::transfer) fn snapshot_candidate(&self, idx: usize) -> bool {
        if !self.opts.snapshots.enabled()
            || self.opts.restricted_receiver
            || self.opts.dry_run
            || self.opts.src_remote && !self.src.supports_request_pipelining()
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
            && jobs.destination(idx).is_none_or(|existing| {
                !self.opts.checksum
                    && !self.opts.protects_existing_contents()
                    && !self.keeps_unread(job, existing)
            })
            && !job.inplace
            && !job.compare_per_file
            && !job.replace
            && job.attempt == 0
            && !self.opts.has_expected_for(job)
    }

    /// Whether an earlier snapshot no longer matters to how the file is
    /// copied. Only the per-file path can share extents with an older
    /// version, but a lookup that found no blocks leaves nothing to share.
    pub(super) fn past_snapshots(&self, jobs: &crate::sched::Jobs, idx: usize) -> bool {
        !self.opts.snapshots.enabled()
            || (jobs.has_looked_up_snapshot(idx)
                && (!self.opts.snapshots.dedupe
                    || !(jobs.has_older_snapshot(idx) || jobs.has_changed_snapshot(idx))))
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
        let max_files = if self.opts.same_host {
            self.fast_batch_files.min(LOCAL_GROUP_FILES)
        } else {
            self.fast_batch_files
        };
        let siblings = self.sched.take_comparison_peers(
            (idx, size),
            self.gate.active(),
            max_files,
            max_bytes,
            max_bytes,
            false,
        );
        let (siblings, others): (Vec<_>, Vec<_>) = siblings
            .into_iter()
            .partition(|&i| self.snapshot_candidate(i));
        self.sched.return_comparison_peers(&others);
        // The receiver opens the directory of files that follow each other once.
        let mut files: Vec<_> = std::iter::once(idx).chain(siblings).collect();
        let mut files: Vec<_> = {
            let jobs = self.sched.jobs.lock().unwrap();
            files.sort_by_cached_key(|&idx| jobs[idx].dst());
            files
                .into_iter()
                .map(|idx| Claimed {
                    idx,
                    source: jobs[idx].entry.fingerprint(),
                    probe: Probe::Lookup,
                    partials: false,
                    ruled_out: Vec::new(),
                    changes: 0,
                    hash: None,
                })
                .collect()
        };
        // No later request on these connections may come between holding a
        // snapshot file and linking it.
        let mut result = self.settle_publications(true);
        let (mut fast, mut bytes) = (Vec::new(), 0u64);
        let mut files = files.as_mut_slice();
        while !files.is_empty() {
            let group = files.len().min(crate::proto::MAX_HELD_SNAPSHOTS);
            let (group, rest) = std::mem::take(&mut files).split_at_mut(group);
            files = rest;
            let mut passes = 0;
            while result.is_ok() && !self.stopping() {
                match self.link_snapshots(group) {
                    Ok(true) => passes += 1,
                    Ok(false) => break,
                    Err(error) => result = Err(error),
                }
                // Comparing contents takes two passes. Many names of one
                // snapshot file, or few descriptors, can take far more, each
                // a round trip. Let others copy what has no match meanwhile.
                if passes >= 2 {
                    self.queue_misses(&mut fast, group);
                    bytes = 0;
                }
            }
            let go_on = result.is_ok() && !self.stopping();
            let mut done = 0;
            for file in group {
                let idx = file.idx;
                self.keep_basis_in_mind(file);
                // Under a bandwidth limit the size of a batch depends on it.
                if matches!(file.probe, Probe::Copy)
                    && go_on
                    && self.bwlimit.is_none()
                    && self.fast_eligible(idx)
                {
                    let size = self.job(idx).entry.size;
                    if fast.is_empty() || bytes.saturating_add(size) <= batch_bytes {
                        bytes += size;
                        fast.push(idx);
                        continue;
                    }
                }
                // Any worker copies the others, or looks up those that have
                // not been, or whose match was not linked before the
                // connection was lost.
                if !matches!(file.probe, Probe::Settled) {
                    self.sched.requeue(idx);
                }
                done += 1;
            }
            let ends = files.is_empty() && fast.is_empty();
            self.sched.leave_fast_batch(done, ends);
        }
        if result.is_err() && !fast.is_empty() {
            for &idx in &fast {
                self.sched.requeue(idx);
            }
            self.sched.complete_fast_batch(fast.len());
            return result;
        }
        result?;
        self.copy_claimed(fast, Vec::new(), None, None)
    }

    /// Queue the files known to have no match for any worker: `fast`, which
    /// leaves the batch, and those of `group`, which stays claimed.
    fn queue_misses(&self, fast: &mut Vec<usize>, group: &mut [Claimed]) {
        if !fast.is_empty() {
            let done = fast.len();
            for idx in fast.drain(..) {
                self.sched.requeue(idx);
            }
            self.sched.leave_fast_batch(done, false);
        }
        for file in group {
            if matches!(file.probe, Probe::Copy) {
                self.keep_basis_in_mind(file);
                self.sched.requeue(file.idx);
                file.probe = Probe::Settled;
            }
        }
    }

    /// A file without a match that may have earlier partials needs a look at
    /// the destination of its own, to resume from them or remove them. So does
    /// one that starts from its older version in a snapshot.
    fn keep_basis_in_mind(&self, file: &Claimed) {
        if !matches!(file.probe, Probe::Copy) {
            return;
        }
        let mut jobs = self.sched.jobs.lock().unwrap();
        if file.partials || self.starts_from_snapshot(&jobs, file.idx, &jobs[file.idx]) {
            jobs[file.idx].compare_per_file = true;
        }
    }

    /// Whether to start nothing further: the copy failed, or the tuner
    /// parked this worker.
    fn stopping(&self) -> bool {
        self.sched.is_aborted() || !self.gate.allowed(self.id)
    }

    /// Look `files` up, and link those that match, in one pass that waits for
    /// at most one check of the sources. Returns whether some need another
    /// pass: they wait for a name of the same snapshot file or for others to
    /// be linked first, or their contents are still to be compared.
    fn link_snapshots(&mut self, files: &mut [Claimed]) -> Result<bool> {
        let mut first = true;
        let unknown = files
            .iter_mut()
            .filter(|file| matches!(file.probe, Probe::Lookup));
        self.look_up(unknown.map(|file| (file, None)).collect(), &mut first)?;

        // The names of one snapshot file are linked in turn, by whichever
        // worker holds its reservation, from choosing the file through
        // linking it. Look it up again under the reservation.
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
        if unfinished && !self.stopping() {
            self.hash_sources(files)?;
        }
        Ok(unfinished)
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
        let mut full = false;
        while !files.is_empty() && !full && !self.stopping() {
            let mut lookups = Vec::new();
            let mut bytes = 0usize;
            for (file, reserved) in &files {
                let job = self.job(file.idx);
                let mut plan = self.snapshot_plan(file.idx, &job, file.source);
                plan.hash = file.hash.clone();
                let lookup = SnapshotLookup {
                    path: job.dst(),
                    plan,
                    reserved: *reserved,
                    ruled_out: file.ruled_out.clone(),
                };
                // The reply can name every file in an error.
                bytes = bytes
                    .saturating_add(lookup.size_hint())
                    .saturating_add(crate::proto::failed_small_file_hint(&lookup.path));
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
                    Ok(SnapshotReply::Changed) => {
                        self.look_again(file);
                        continue;
                    }
                    Ok(SnapshotReply::Ready { partials }) => {
                        ready = true;
                        file.partials = partials;
                        Probe::Ready
                    }
                    Ok(SnapshotReply::Unused { partials, older }) => {
                        file.partials = partials;
                        self.note_older_snapshot(file.idx, older);
                        self.looked_up(file.idx);
                        Probe::Copy
                    }
                    Ok(SnapshotReply::NeedsHash) if file.hash.is_none() => Probe::NeedsHash,
                    // Another than the one reserved, which turned out to have
                    // other contents.
                    Ok(SnapshotReply::Shared(key))
                        if reserved != Some(key) && !file.ruled_out.contains(&key) =>
                    {
                        file.ruled_out.extend(reserved);
                        Probe::Shared(key)
                    }
                    // Its turn comes once the files held now are linked.
                    Ok(SnapshotReply::Full) if ready => {
                        full = true;
                        continue;
                    }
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

    /// The snapshot file of `file` changed: look at it again, or copy the file
    /// after a few times.
    fn look_again(&self, file: &mut Claimed) {
        self.sched.jobs.lock().unwrap().snapshot_changed(file.idx);
        file.changes += 1;
        if file.changes <= SNAPSHOT_RETRIES {
            file.probe = Probe::Lookup;
        } else {
            // The lookup ended before it could tell.
            file.partials = true;
            self.looked_up(file.idx);
            file.probe = Probe::Copy;
        }
    }

    fn note_older_snapshot(&self, idx: usize, found: bool) {
        if found {
            self.sched.jobs.lock().unwrap().found_older_snapshot(idx);
        }
    }

    /// Whether to start the copy of a new file from its older version in a
    /// snapshot, and send only the blocks that differ. For less than this, the
    /// comparison is not worth its round trips.
    pub(super) fn starts_from_snapshot(
        &self,
        jobs: &crate::sched::Jobs,
        idx: usize,
        job: &FileJobData,
    ) -> bool {
        jobs.has_older_snapshot(idx)
            && self.opts.reuses_blocks()
            && jobs.destination(idx).is_none()
            && !job.inplace
            && job.entry.size >= crate::fsops::RESUMABLE_PARTIAL_MIN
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
            if self.stopping() {
                break;
            }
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
                        // The lookup ended before it could tell.
                        file.partials = true;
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
        #[cfg(debug_assertions)]
        if files.iter().any(|file| matches!(file.probe, Probe::Ready)) {
            hold_with_snapshot_files_for_test()?;
        }
        let mut groups: Vec<(Vec<&mut Claimed>, Vec<WorkerJob>)> = Vec::new();
        let mut bytes = usize::MAX;
        for file in files {
            if !matches!(file.probe, Probe::Ready) {
                continue;
            }
            let job = self.job(file.idx);
            // The source's reply carries the metadata that the copy
            // preserves, and the receiver's can name every file in an error.
            let metadata = job.entry.inode_metadata.as_ref();
            let size = job_source_request_bytes(&job)
                .saturating_add(256)
                .saturating_add(metadata.map_or(0, |metadata| metadata.size_hint()))
                .max(crate::proto::failed_small_file_hint(&job.dst()));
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
            let found = match source_recheck_reply(response, jobs.len()) {
                Ok(entries) => entries.into_iter().map(Ok).collect(),
                Err(error) if jobs.len() == 1 => vec![Err(error)],
                Err(_) if self.sched.is_aborted() => continue,
                // One source that cannot be checked fails the request. Ask
                // for each, to learn which.
                Err(_) => self.recheck_each(&jobs)?,
            };
            if self.sched.is_aborted() {
                continue;
            }
            let mut unchanged = Vec::new();
            for ((file, job), found) in files.into_iter().zip(jobs).zip(found) {
                match found.map(|now| self.snapshot_source(&job, now, &mut file.source)) {
                    Ok(SnapshotSource::Unchanged) => unchanged.push((file, job)),
                    Ok(SnapshotSource::LookAgain) if file.changes < SNAPSHOT_RETRIES => {
                        file.changes += 1;
                        file.hash = None;
                        file.ruled_out.clear();
                        file.probe = Probe::Lookup;
                    }
                    // Copy it separately. The held file can still supply blocks.
                    Ok(_) => {
                        self.note_older_snapshot(file.idx, true);
                        self.looked_up(file.idx);
                        file.probe = Probe::Copy;
                    }
                    Err(error) => {
                        self.file_error(file.idx, error)?;
                        file.probe = Probe::Settled;
                    }
                }
            }
            // An error above can have ended the copy.
            if unchanged.is_empty() || self.sched.is_aborted() {
                continue;
            }
            let links = unchanged
                .iter()
                .map(|(_, job)| self.snapshot_link(job))
                .collect();
            let replies =
                self.snapshot_requests(Request::PublishSnapshots(links), unchanged.len())?;
            for ((file, job), reply) in unchanged.into_iter().zip(replies) {
                if matches!(reply, Ok(SnapshotReply::Changed)) {
                    self.look_again(file);
                    continue;
                }
                match reply.and_then(|reply| self.snapshot_linked(file.idx, &job, reply)) {
                    Ok(true) => {
                        file.probe = Probe::Settled;
                        self.complete_link(job)?;
                    }
                    // It cannot be linked here.
                    Ok(false) => {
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

    /// What is now at each source, or why that can't be told.
    pub(super) fn recheck_each(
        &mut self,
        jobs: &[WorkerJob],
    ) -> Result<Vec<Result<Option<Entry>>>> {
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
            SnapshotReply::Unused { older, .. } => {
                self.note_older_snapshot(idx, older);
                Ok(false)
            }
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
