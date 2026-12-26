//! Publishing a file without waiting for its round trips.
//!
//! A file whose contents are complete at the destination is published in two
//! steps: the source is checked again (a stat after its last read), and only
//! if it is unchanged does the destination publish it (`Finalize`). A file
//! the destination already matched needs only the first.
//! Each step is a round trip. Rather than wait for them, a worker sends the
//! step's request and starts its next file; its next requests travel behind
//! it on the same connection, so their round trips overlap. The worker
//! settles each publication, in the order the publications began, once its
//! reply has arrived: after the next file's `Prepare` reply, which follows
//! it, between items, and before it waits for work, is parked, or leaves.
//!
//! The end of a file written in place goes the same way (`proto::last_range_start`): it
//! is read with the check, before it, and sent with `Finalize`.
//!
//! Nothing a publication guarantees changes. Its source is still checked
//! after every read of the file has completed, and the destination publishes
//! it only after that check, which a change still sends back to be copied
//! again. Its success, failure and result record are reported as before,
//! once its reply arrives. The copy's later work (hard links, deletion,
//! directory metadata) waits for every worker to leave, so for every
//! publication. A worker whose connection drops finishes the publications
//! whose `Finalize` reply it has already read, and queues the rest again, as
//! a lost `Finalize` reply already is.

use super::*;
use crate::conn::PendingReply;

/// Publications a worker may have in flight while it starts further work.
/// Two let a publication that waits on both connections (a remote source's
/// check, then a remote destination's `Finalize`) overlap the next file's
/// work in each.
pub(super) const DEFERRED_PUBLICATIONS: usize = 2;

/// A match retains no stage. Each consumed hash reply can give its slot
/// to the final metadata check. Leave one slot for the current hash so
/// the last comparison starts before waiting for any of those checks.
pub(super) const DEFERRED_MATCHES: usize = crate::transfer_tuning::COMPARE_WINDOW - 1;

/// A file whose publication is in flight.
pub(super) struct Publication {
    idx: usize,
    job: WorkerJob,
    /// The destination already holds the file's contents and metadata: only
    /// the source check remains.
    matched: Option<MetadataOutcome>,
    earlier_partials: bool,
    stage: Stage,
    _guard: crate::sched::PublicationGuard,
}

enum Stage {
    /// Waiting for the source's attributes after its last read, and first for what
    /// follows the offset where the end of a file written in place was held back.
    Rechecking(PendingReply, Option<(u64, PendingReply)>),
    /// Waiting for the destination's reply to `Finalize`, which had so many bytes of
    /// the file with it.
    Finalizing(PendingReply, u64),
}

/// The request that checks the sources of `jobs` again before publication.
pub(super) fn source_recheck_request(jobs: &[WorkerJob]) -> Request {
    Request::StatMany {
        paths: jobs.iter().map(|job| job.src()).collect(),
        sources: Some(jobs.iter().map(|job| job.source()).collect()),
        follow: false,
    }
}

/// What that found of each of the `count` sources.
pub(super) fn source_recheck_reply(response: Response, count: usize) -> Result<Vec<Option<Entry>>> {
    match ok(response, "stat")? {
        Response::Stats(entries) if entries.len() == count => Ok(entries),
        other => bail!("unexpected response {other:?}"),
    }
}

/// The same for the only source checked.
pub(super) fn single_recheck_reply(response: Response) -> Result<Option<Entry>> {
    Ok(source_recheck_reply(response, 1)?.pop().flatten())
}

impl Worker {
    /// Publish the file at `idx`, whose contents are complete at the
    /// destination, without waiting for the round trips: check its source
    /// again and, unless `matched` (its contents and metadata are already
    /// in place), `Finalize` it. A failure of this file is reported here;
    /// an error returned means this worker's connection failed, and the
    /// file is queued to be published again.
    pub(super) fn publish(&mut self, idx: usize, matched: Option<MetadataOutcome>) -> Result<()> {
        let guard = self.sched.begin_publication(idx);
        self.publish_with(idx, matched, guard)
    }

    pub(super) fn publish_with(
        &mut self,
        idx: usize,
        matched: Option<MetadataOutcome>,
        guard: crate::sched::PublicationGuard,
    ) -> Result<()> {
        let room = self.settle_publications(false).and_then(|()| {
            let limit = if matched.is_some()
                && self.overlaps_source_hashes()
                && self.publications.iter().all(|p| p.matched.is_some())
            {
                DEFERRED_MATCHES
            } else {
                DEFERRED_PUBLICATIONS
            };
            while self.publications.len() >= limit {
                self.settle_oldest_publication()?;
            }
            Ok(())
        });
        if let Err(error) = room {
            let res = self.publication_failed(idx, matched, error);
            drop(guard);
            return res;
        }
        self.begin_publication_with(idx, matched, guard)
    }

    /// The caller has made room for this publication.
    fn begin_publication_with(
        &mut self,
        idx: usize,
        matched: Option<MetadataOutcome>,
        guard: crate::sched::PublicationGuard,
    ) -> Result<()> {
        let begun = self
            .publication_checks(idx, matched.is_some())
            .and_then(|checked| {
                let Some((job, earlier_partials, held_back)) = checked else {
                    return Ok(None);
                };
                let last = held_back
                    .map(|from| Ok::<_, anyhow::Error>((from, self.read_last_range(&job, from)?)))
                    .transpose()?;
                let stat = self
                    .src
                    .send_pending(source_recheck_request(std::slice::from_ref(&job)))?;
                Ok(Some((job, earlier_partials, Stage::Rechecking(stat, last))))
            });
        match begun {
            Ok(Some((job, earlier_partials, stage))) => self.publications.push_back(Publication {
                idx,
                job,
                matched,
                earlier_partials,
                stage,
                _guard: guard,
            }),
            Ok(None) => return Ok(()),
            Err(error) => {
                let res = self.publication_failed(idx, matched, error);
                drop(guard);
                return res;
            }
        }
        // A local source has already answered: send Finalize now, so that
        // it shares its round trip with the next file's first request.
        self.settle_publications(false)
    }

    /// The file at `idx`, whether earlier copies left partials of it, and where its end
    /// starts if that is held back, when it is still to be published.
    pub(super) fn publication_checks(
        &mut self,
        idx: usize,
        matched: bool,
    ) -> Result<Option<(WorkerJob, bool, Option<u64>)>> {
        if matched {
            if self.sched.is_failed(idx) {
                return Ok(None);
            }
            return Ok(Some((self.job(idx), false, None)));
        }
        if self.sched.is_failed(idx) || self.sched.is_aborted() {
            return Ok(None);
        }
        let (job, earlier_partials, held_back) = {
            let jobs = self.sched.jobs.lock().unwrap();
            let (earlier, held_back) = (jobs.has_earlier_partials(idx), jobs.held_back(idx));
            (jobs.snapshot(idx), earlier, held_back)
        };
        let earlier_partials =
            earlier_partials && !self.progress.partials_may_be_payload.load(Relaxed);
        if job.done().load(Relaxed) != held_back.unwrap_or(job.entry.size) {
            if job.attempt == 0 && self.opts.ssh_channels.split_download.load(Relaxed) {
                let now = single_recheck_reply(
                    self.src
                        .call(source_recheck_request(std::slice::from_ref(&job)))?,
                )?;
                let error = self
                    .opts
                    .ssh_channels
                    .download_read_error
                    .lock()
                    .unwrap()
                    .take();
                if let Some(error) = error {
                    let missing = job.entry.size.saturating_sub(job.done().load(Relaxed));
                    if !self.source_unchanged(idx, &job, DestinationAtRecheck::Unpublished, now)? {
                        self.progress.bytes_total.fetch_sub(missing, Relaxed);
                        return Ok(None);
                    }
                    return Err(error);
                }
            }
            bail!("refusing to publish an incomplete file");
        }
        #[cfg(debug_assertions)]
        crate::fsops::test_race_barrier(
            "SYQ_TEST_SOURCE_RECHECK_READY_FILE",
            "SYQ_TEST_SOURCE_RECHECK_CONTINUE_FILE",
            "source recheck before publication",
        )?;
        Ok(Some((job, earlier_partials, held_back)))
    }

    /// Settle publications in the order they began: each whose reply has
    /// arrived, or, when `wait`, every one.
    pub(super) fn settle_publications(&mut self, wait: bool) -> Result<()> {
        while let Some(oldest) = self.publications.front() {
            let arrived = match &oldest.stage {
                Stage::Rechecking(reply, _) => self.src.reply_arrived(reply),
                Stage::Finalizing(reply, _) => self.dst.reply_arrived(reply),
            };
            if !(arrived || wait) {
                break;
            }
            self.settle_oldest_publication()?;
        }
        Ok(())
    }

    /// Settle publications between items, as work that the tuner waits for:
    /// those whose replies have arrived, or, when `wait`, every one, as this
    /// worker does before it waits, parks or leaves.
    pub(super) fn settle_between_items(&mut self, wait: bool) -> Result<()> {
        if self.publications.is_empty() {
            return Ok(());
        }
        let _work = self.gate.work(self.id);
        let progress = self.progress.clone();
        let _copying = progress.copying_interval();
        self.settle_publications(wait)
    }

    /// Take the oldest publication one step, waiting for its reply.
    fn settle_oldest_publication(&mut self) -> Result<()> {
        let Publication {
            idx,
            job,
            matched,
            earlier_partials,
            stage,
            _guard: guard,
        } = self
            .publications
            .pop_front()
            .expect("a publication in flight");
        match self.advance_publication(idx, job, matched, earlier_partials, stage) {
            Ok(Some((job, earlier_partials, stage))) => {
                self.publications.push_front(Publication {
                    idx,
                    job,
                    matched,
                    earlier_partials,
                    stage,
                    _guard: guard,
                });
                Ok(())
            }
            Ok(None) => Ok(()),
            Err(error) => {
                let res = self.publication_failed(idx, matched, error);
                drop(guard);
                res
            }
        }
    }

    fn advance_publication(
        &mut self,
        idx: usize,
        job: WorkerJob,
        matched: Option<MetadataOutcome>,
        earlier_partials: bool,
        stage: Stage,
    ) -> Result<Option<(WorkerJob, bool, Stage)>> {
        match stage {
            Stage::Rechecking(reply, last) => {
                let last = last
                    .map(|(from, read)| Ok::<_, anyhow::Error>((from, self.src.take_reply(read)?)))
                    .transpose()?;
                let response = self.src.take_reply(reply)?;
                // A copy that failed or was cancelled meanwhile publishes
                // nothing more, as one that ended before the check.
                if self.sched.is_failed(idx) || (matched.is_none() && self.sched.is_aborted()) {
                    return Ok(None);
                }
                let now = single_recheck_reply(response)?;
                let destination = if matched.is_some() {
                    DestinationAtRecheck::Matched
                } else if job.inplace {
                    DestinationAtRecheck::WrittenInPlace
                } else {
                    DestinationAtRecheck::Unpublished
                };
                let with_it = last.as_ref().map_or(0, |(from, _)| job.entry.size - from);
                if !self.source_unchanged(idx, &job, destination, now)? {
                    // The next attempt counts the whole file again.
                    self.progress.bytes_total.fetch_sub(with_it, Relaxed);
                    return Ok(None);
                }
                if matched.is_some() {
                    self.complete_file(job, matched)?;
                    return Ok(None);
                }
                let last = last
                    .map(|(from, read)| self.last_range(&job, from, read))
                    .transpose()?;
                let request = self.finalize_request(&job, earlier_partials, last);
                let reply = self.dst.send_pending(request)?;
                Ok(Some((
                    job,
                    earlier_partials,
                    Stage::Finalizing(reply, with_it),
                )))
            }
            Stage::Finalizing(reply, with_it) => {
                let response = self.dst.take_reply(reply)?;
                self.finalized(idx, job, earlier_partials, with_it, response)?;
                Ok(None)
            }
        }
    }

    /// Report a failure to publish the file at `idx`, queuing it to be
    /// published again when this worker's connection failed.
    fn publication_failed(
        &mut self,
        idx: usize,
        matched: Option<MetadataOutcome>,
        error: anyhow::Error,
    ) -> Result<()> {
        // The receiver's answer that the destination no longer meets the
        // existing-file policy is final, even read just before this
        // connection failed: the receiver let the file go, so publishing it
        // again could only fail.
        let job = self.job(idx);
        if self.kept_by_policy(&job, &error) {
            self.skip_kept(idx, &job);
            return Ok(());
        }
        if self.transport_dead() {
            self.sched.requeue_finish(idx, matched);
        }
        self.file_error(idx, error)
    }

    /// This worker is leaving after `error`. When its connection failed,
    /// finish the publications whose Finalize reply has already arrived and
    /// queue the rest again; after another error, which cancels the copy,
    /// collect the replies of those already sent, unless a malformed reply
    /// makes its connections unusable.
    pub(super) fn abandon_publications(&mut self, error: &anyhow::Error) {
        if self.publications.is_empty() {
            return;
        }
        let malformed = error.is::<RangeReplyMismatch>();
        if malformed {
            // Nothing more is read from these connections.
        } else if self.transport_dead() {
            // A reply already read needs no connection. A publication still
            // checking its source is never ahead of one being finalized.
            while self.publications.front().is_some_and(|oldest| {
                matches!(&oldest.stage, Stage::Finalizing(reply, _) if self.dst.reply_arrived(reply))
            }) {
                // A failure queues the publication it concerns again.
                if self.settle_oldest_publication().is_err() {
                    break;
                }
            }
        } else {
            // A failure here queues the publication it concerns again.
            let _ = self.settle_publications(true);
        }
        for publication in std::mem::take(&mut self.publications) {
            if !malformed {
                self.sched
                    .requeue_finish(publication.idx, publication.matched);
            }
        }
    }
}
