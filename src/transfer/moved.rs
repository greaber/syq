//! Reusing contents that moved inside a file, as after an insertion near its
//! start: block comparisons only match at the same offsets, and find nothing
//! once everything after a change has shifted.
//!
//! Both machines cut their version into content-defined chunks (`chunks`),
//! this one compares the two lists, the destination copies what it has to
//! where it belongs now, and only the rest crosses the network.

use super::*;
use crate::chunks::{self, Chunk, Piece, Reuse, Sizes};
use std::collections::VecDeque;

/// Requests sent to a connection before its first reply.
const REQUESTS_AHEAD: usize = 8;
/// Blocks of a large file to look at first.
const PROBES: u64 = 8;
/// Bytes in their old place that are worth a clone of the file.
const CLONED: u64 = 4 << 20;
const LEAST_CHUNK: u32 = 1 << 10;
const SEEDS_AHEAD: usize = 4;
/// Up to this much is sent on this connection, as a changed file is that was
/// compared in a group. Of more, only the ranges up to `PIECE` are.
const SENT_HERE: u64 = 64 << 20;
const PIECE: u64 = 256 << 10;
const PIECES_AHEAD: usize = 16;

/// Within a machine room the network can be faster than both ends read, cut
/// and hash their files.
const NEAR: std::time::Duration = std::time::Duration::from_millis(1);
/// Unless its link is known to be no faster than this.
const SLOW_LINK_MBPS: u32 = 2500;

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Link {
    pub round_trip: Option<std::time::Duration>,
    /// The lowest speed that an interface used for the copy advertises.
    pub speed_mbps: Option<u32>,
}

impl Link {
    pub fn new(round_trip: Option<std::time::Duration>, endpoints: [&Endpoint; 2]) -> Self {
        let speeds = endpoints
            .into_iter()
            .filter_map(real_remote_spec)
            .filter_map(|spec| spec.diagnostics().tcp_probe)
            .flat_map(|probe| probe.candidates)
            .filter(|candidate| candidate.selected && candidate.speed_mbps > 0)
            .map(|candidate| candidate.speed_mbps);
        Self {
            round_trip,
            speed_mbps: speeds.min(),
        }
    }

    fn slower_than_searching(self) -> bool {
        self.round_trip.is_some_and(|time| time >= NEAR)
            || self.speed_mbps.is_some_and(|speed| speed <= SLOW_LINK_MBPS)
    }
}

/// What `Worker::reuse_moved` leaves to do.
pub(super) struct Rest {
    /// The ranges still to send.
    pub ranges: Vec<(u64, u64)>,
    /// Bytes it has sent.
    pub sent: u64,
}

/// Requests to put pieces in place that await replies, by their first piece.
#[derive(Default)]
struct Seeding {
    waiting: VecDeque<usize>,
    /// Pieces that no longer held what was listed.
    changed: Vec<usize>,
    failed: Option<anyhow::Error>,
}

impl Worker {
    /// Whether this copy can look for contents that moved in `job`.
    pub(super) fn may_find_moved(&self, job: &FileJobData, existing: &Destination) -> bool {
        existing.kind() == Kind::File
            && !self.opts.same_host
            && self.link.slower_than_searching()
            && self.opts.reuses_blocks()
            && !self.opts.restricted_source
            && !self.opts.restricted_receiver
            && !self.opts.block_explicit
            && self.opts.tuning == Default::default()
            && !self.opts.sparse
            && !self.opts.protects_existing_contents()
            && !self.opts.snapshots.enabled()
            && !self.opts.dry_run
            && !self.opts.has_expected_for(job)
            && !job.inplace
            && !job.compared
            && job.attempt == 0
            && matches!(job.target_condition, TargetCondition::Any)
            // With the same size, it was more likely changed in place.
            && existing.size() != job.entry.size
            && existing.size().min(job.entry.size) >= chunks::LEAST_MOVED
    }

    /// Whether a few blocks near the old end of a file too large to compare in
    /// a group show that its contents seem to have moved.
    pub(super) fn finds_moved(&mut self, job: &WorkerJob, existing: &Destination) -> Result<bool> {
        if !self.may_find_moved(job, existing) || job.entry.size <= self.compare_group_limits().0 {
            return Ok(false);
        }
        let block = crate::proto::MIN_HASH_BLOCK_BYTES;
        let held = existing.size().min(job.entry.size) / block;
        let step = (held / chunks::END / PROBES).max(1);
        let requests = |path: PathBytes, source: Option<RegisteredPath>| -> Vec<Request> {
            (0..PROBES)
                .map_while(|i| (held - 1).checked_sub(i * step))
                .map(|index| Request::HashBlocks {
                    off: index * block,
                    path: path.clone(),
                    source: source.clone(),
                    which: Which::Final,
                    copy_id: self.copy_id(),
                    block,
                    len: block,
                    attempt: job.attempt,
                })
                .collect()
        };
        let ours = requests(job.src(), self.source_reference(job));
        let theirs = requests(job.dst(), None);
        let (new, old) = match self.ask_both(ours, theirs) {
            Ok(replies) => replies,
            // What cannot be read now fails, or is replaced, as without this.
            Err(error) if self.transport_dead() => return Err(error),
            Err(_) => return Ok(false),
        };
        for (new, old) in new.into_iter().zip(old) {
            if Self::hashes(new)? == Self::hashes(old)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Have the destination put what it has in place, and send it the many
    /// short ranges that it lacks.
    pub(super) fn reuse_moved(
        &mut self,
        idx: usize,
        job: &WorkerJob,
        old_size: u64,
    ) -> Result<Rest> {
        let size = job.entry.size;
        // A source on another machine sees which of its chunks are asked for.
        // It learns nothing about smaller parts of a file here than a block
        // comparison would tell it.
        let least = if self.opts.src_remote {
            crate::proto::MIN_HASH_BLOCK_BYTES as u32
        } else {
            LEAST_CHUNK
        };
        let sizes = Sizes::for_file(size.max(old_size), least);
        let (old, new) = match self.list_both(job, old_size, sizes) {
            Ok(Some(lists)) => lists,
            Err(error) if self.transport_dead() => return Err(error),
            // Nothing is written yet. Send the file as if it were new.
            Ok(None) | Err(_) => {
                self.prepare_file(idx, job, true)?;
                return Ok(Rest {
                    ranges: vec![(0, size)],
                    sent: 0,
                });
            }
        };
        let mut reuse = chunks::find(&old, &new, sizes.least);
        let listed: u64 = new.iter().map(|chunk| u64::from(chunk.len)).sum();
        // A source that changed is noticed before publication.
        if listed < size {
            chunks::add_range(&mut reuse.missing, listed, size);
        }
        ensure!(listed <= size, "source listed more than its size");
        let reused: u64 = reuse.lens.iter().sum();
        if crate::output::debug() {
            crate::output::emit_diagnostic(format_args!(
                "reusing {reused} of {size} bytes in {} pieces, sending {} ranges",
                reuse.pieces.len(),
                reuse.missing.len()
            ));
        }
        // Where the filesystem clones, what stayed in its place need not be
        // written again.
        let mut starts = Vec::with_capacity(old.len());
        let mut at = 0;
        for chunk in &old {
            starts.push(at);
            at += u64::from(chunk.len);
        }
        let stayed: u64 = reuse
            .pieces
            .iter()
            .zip(&reuse.lens)
            .filter(|(piece, _)| starts[piece.first as usize] == piece.to)
            .map(|(_, len)| len)
            .sum();
        self.receiver_holds(idx);
        let mut seeding = self.start_seeding(job, &reuse, stayed >= CLONED)?;
        // Other workers can help with much. Otherwise send all here, with the
        // short ranges together so that they compress together.
        let lacking: u64 = reuse.missing.iter().map(|(start, end)| end - start).sum();
        let (here, mut ranges): (Vec<_>, Vec<_>) = reuse
            .missing
            .iter()
            .copied()
            .partition(|(start, end)| lacking <= SENT_HERE || end - start <= PIECE);
        let mut sent = 0;
        // Requests on one connection are carried out in order, so there is no
        // need to wait for the destination to put its pieces in place.
        let result = self
            .send_pieces(job, &here, &mut seeding, &mut sent)
            .and_then(|unsent| self.finish_seeding(&reuse, &mut seeding).map(|()| unsent));
        match result {
            Ok(unsent) => ranges.extend(unsent),
            Err(error) => {
                self.progress.bytes_done.fetch_sub(sent, Relaxed);
                return Err(error);
            }
        }
        // What changed meanwhile did not get in.
        ranges.extend(seeding.changed.into_iter().map(|i| {
            let to = reuse.pieces[i].to;
            (to, to + reuse.lens[i])
        }));
        ranges.sort_unstable();
        Ok(Rest { ranges, sent })
    }

    /// Returns the ranges it did not send, because the copy ended or the
    /// source could not be read. The ordinary way of sending ranges finds
    /// out which, and whether the source has changed.
    fn send_pieces(
        &mut self,
        job: &WorkerJob,
        ranges: &[(u64, u64)],
        seeding: &mut Seeding,
        sent: &mut u64,
    ) -> Result<Vec<(u64, u64)>> {
        let mut batches: Vec<(Vec<(u64, u32)>, u64)> = Vec::new();
        let whole = ranges.iter().flat_map(|&(start, end)| {
            (start..end)
                .step_by(chunks::PIECES_BYTES as usize)
                .map(move |at| (at, end.min(at + chunks::PIECES_BYTES)))
        });
        for (start, end) in whole {
            let len = end - start;
            match batches.last_mut() {
                Some((batch, bytes))
                    if *bytes + len <= chunks::PIECES_BYTES && batch.len() < chunks::PIECES =>
                {
                    batch.push((start, len as u32));
                    *bytes += len;
                }
                _ => batches.push((vec![(start, len as u32)], len)),
            }
        }
        let reads_ahead = if self.src.supports_request_pipelining() {
            PIECES_AHEAD
        } else {
            1
        };
        let mut batches = batches.into_iter();
        let mut reads: VecDeque<(Vec<(u64, u32)>, u64)> = VecDeque::new();
        let mut writes: VecDeque<u64> = VecDeque::new();
        let mut unsent = Vec::new();
        let mut stopped = false;
        let mut failed = None;
        // Consume every reply before returning.
        loop {
            stopped |= failed.is_some() || self.sched.is_aborted();
            while !stopped && reads.len() < reads_ahead {
                let Some((batch, bytes)) = batches.next() else {
                    break;
                };
                self.limit(bytes);
                self.src.send(Request::ReadPieces {
                    path: job.src(),
                    source: self.source_reference(job),
                    attempt: job.attempt,
                    ranges: batch.clone(),
                })?;
                reads.push_back((batch, bytes));
            }
            if !reads.is_empty() && (stopped || writes.len() < PIECES_AHEAD) {
                let (batch, bytes) = reads.pop_front().expect("checked above");
                match ok(self.src.recv()?, "read pieces") {
                    Ok(Response::Pieces { hash, data }) if !stopped => {
                        ensure!(data.len() as u64 == bytes, "source sent other pieces");
                        self.dst.send(Request::WritePieces {
                            path: job.dst(),
                            copy_id: self.copy_id(),
                            attempt: job.attempt,
                            ranges: batch,
                            hash,
                            data,
                        })?;
                        writes.push_back(bytes);
                    }
                    Ok(Response::Pieces { .. }) | Err(_) => {
                        stopped = true;
                        unsent.extend(batch);
                    }
                    Ok(other) => bail!("unexpected response {other:?}"),
                }
                continue;
            }
            if writes.is_empty() {
                break;
            }
            if let Err(error) = self.take_seeded(seeding) {
                failed = failed.or(Some(error));
            }
            let bytes = writes.pop_front().expect("checked above");
            match change_ok(self.dst.recv()?, "write pieces") {
                Ok(_) => {
                    self.progress.add_bytes(bytes);
                    *sent += bytes;
                }
                Err(error) => failed = failed.or(Some(error)),
            }
        }
        unsent.extend(batches.flat_map(|(batch, _)| batch));
        let unsent = unsent.into_iter();
        failed.map_or_else(
            || Ok(unsent.map(|(at, len)| (at, at + u64::from(len))).collect()),
            Err,
        )
    }

    /// The chunks of the old and the new file. None if both are large and have
    /// nothing in common at first: the file was most likely written anew.
    fn list_both(
        &mut self,
        job: &WorkerJob,
        old_size: u64,
        sizes: Sizes,
    ) -> Result<Option<(Vec<Chunk>, Vec<Chunk>)>> {
        let requests = |path: PathBytes, source: Option<RegisteredPath>, hold, size: u64| {
            (0..size)
                .step_by(chunks::WINDOW as usize)
                .map(move |off| Request::ListChunks {
                    path: path.clone(),
                    source: source.clone(),
                    hold,
                    off,
                    len: chunks::WINDOW.min(size - off),
                    sizes,
                })
        };
        let list = |replies: Vec<Response>, list: &mut Vec<Chunk>| {
            for reply in replies {
                let Response::Chunks(chunks) = reply else {
                    bail!("unexpected response {reply:?}");
                };
                list.extend(chunks);
            }
            Ok(())
        };
        let mut ours = requests(job.src(), self.source_reference(job), false, job.entry.size);
        let mut theirs = requests(job.dst(), None, true, old_size);
        let (mut old, mut new) = (Vec::new(), Vec::new());
        if old_size.min(job.entry.size) > chunks::WINDOW {
            let replies = self.ask_both(ours.next(), theirs.next())?;
            list(replies.0, &mut new)?;
            list(replies.1, &mut old)?;
            if chunks::find(&old, &new, sizes.least).pieces.is_empty() {
                return Ok(None);
            }
        }
        let replies = self.ask_both(ours, theirs)?;
        list(replies.0, &mut new)?;
        list(replies.1, &mut old)?;
        Ok(Some((old, new)))
    }

    /// Have both ends work at the same time. The destination is asked first,
    /// as a source in this process answers before anything else goes on.
    /// Every reply is consumed before a failure is reported.
    fn ask_both(
        &mut self,
        source: impl IntoIterator<Item = Request>,
        destination: impl IntoIterator<Item = Request>,
    ) -> Result<(Vec<Response>, Vec<Response>)> {
        let ahead = |conn: &dyn Conn| {
            if conn.supports_request_pipelining() {
                REQUESTS_AHEAD
            } else {
                1
            }
        };
        let (source_ahead, destination_ahead) = (ahead(&*self.src), ahead(&*self.dst));
        let (mut ours, mut theirs) = (source.into_iter(), destination.into_iter());
        let (mut reading, mut awaited) = (0, 0);
        let (mut new, mut old) = (Vec::new(), Vec::new());
        let mut failed = None;
        loop {
            while failed.is_none() && awaited < destination_ahead {
                let Some(request) = theirs.next() else {
                    break;
                };
                self.dst.send(request)?;
                awaited += 1;
            }
            while failed.is_none() && reading < source_ahead {
                let Some(request) = ours.next() else {
                    break;
                };
                self.src.send(request)?;
                reading += 1;
            }
            let (reply, replies, what) = if reading > 0 {
                reading -= 1;
                (self.src.recv()?, &mut new, "look for moved contents")
            } else if awaited > 0 {
                awaited -= 1;
                (self.dst.recv()?, &mut old, "look for contents to reuse")
            } else {
                break;
            };
            match ok(reply, what) {
                Ok(reply) => replies.push(reply),
                Err(error) => failed = failed.or(Some(error)),
            }
        }
        failed.map_or(Ok((new, old)), Err)
    }

    /// Ask the destination to put its pieces in place.
    fn start_seeding(&mut self, job: &WorkerJob, reuse: &Reuse, clone: bool) -> Result<Seeding> {
        let mut requests: VecDeque<(usize, Vec<Piece>)> = VecDeque::from([(0, Vec::new())]);
        let mut bytes = 0;
        for (i, (piece, len)) in reuse.pieces.iter().zip(&reuse.lens).enumerate() {
            if bytes > 0 && bytes + len > chunks::WINDOW {
                requests.push_back((i, Vec::new()));
                bytes = 0;
            }
            bytes += len;
            requests.back_mut().expect("never empty").1.push(*piece);
        }
        let mut seeding = Seeding::default();
        let mut create = Some(clone);
        while let Some((start, pieces)) = requests.pop_front() {
            // An error is reported once all replies are here.
            if seeding.waiting.len() >= SEEDS_AHEAD {
                self.take_one_seeded(&mut seeding)?;
            }
            self.dst.send(Request::SeedMoved {
                path: job.dst(),
                copy_id: self.copy_id(),
                len: job.entry.size,
                attempt: job.attempt,
                create: create.take(),
                last: requests.is_empty(),
                pieces,
            })?;
            seeding.waiting.push_back(start);
        }
        Ok(seeding)
    }

    fn take_one_seeded(&mut self, seeding: &mut Seeding) -> Result<()> {
        let Some(start) = seeding.waiting.pop_front() else {
            return Ok(());
        };
        match change_ok(self.dst.recv()?, "reuse moved contents") {
            Ok(Response::MovedSeeded(pieces)) => seeding
                .changed
                .extend(pieces.into_iter().map(|i| start + i as usize)),
            Ok(other) => bail!("unexpected response {other:?}"),
            Err(error) => seeding.failed = seeding.failed.take().or(Some(error)),
        }
        Ok(())
    }

    fn take_seeded(&mut self, seeding: &mut Seeding) -> Result<()> {
        while !seeding.waiting.is_empty() {
            self.take_one_seeded(seeding)?;
        }
        seeding.failed.take().map_or(Ok(()), Err)
    }

    fn finish_seeding(&mut self, reuse: &Reuse, seeding: &mut Seeding) -> Result<()> {
        self.take_seeded(seeding)?;
        ensure!(
            seeding.changed.iter().all(|&i| i < reuse.pieces.len()),
            "destination named an unknown piece"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fast_network_nearby_is_not_worth_searching_for() {
        let link = |micros: Option<u64>, speed_mbps| Link {
            round_trip: micros.map(std::time::Duration::from_micros),
            speed_mbps,
        };
        for (micros, speed, searches) in [
            (Some(200), None, false),
            (Some(200), Some(10_000), false),
            (Some(200), Some(1000), true),
            (None, None, false),
            (Some(5000), None, true),
            (Some(5000), Some(10_000), true),
        ] {
            assert_eq!(link(micros, speed).slower_than_searching(), searches);
        }
    }
}
