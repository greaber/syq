//! Reusing contents that moved inside a file, as after an insertion near its
//! start: block comparisons only match at the same offsets, and find nothing
//! once everything after a change has shifted.
//!
//! This is another way to settle a range of a staged file, beside `comparing`.
//! It takes the range one window at a time. Both machines cut their version
//! into content-defined chunks (`chunks`), this one compares the two lists, and
//! the destination puts what it has into the window. Short ranges that it lacks
//! are sent here, together. Longer ones join the other ranges of the file, for
//! any worker, which compares them at their own offsets as usual.
//!
//! While windows are settled, the next ones are listed. Of the old file, that
//! is what lies around the same place, as far as contents have shifted so far,
//! and one window more. What moved further than that is not found.
//!
//! A window begins and ends where a comparison block may. So whatever is left
//! of the range can go to the usual way at any time: when the search brings
//! little and the other workers wait for something to send, when one of the
//! files is not what it was, or when the connection is lost.

use super::*;
use crate::chunks::{self, Chunk, Reuse, Sizes, Table};
use crate::sched::RangeSplit;
use std::collections::VecDeque;

const UNIT: u64 = crate::proto::MIN_HASH_BLOCK_BYTES;
const LEAST_CHUNK: u32 = 1 << 10;
/// Windows listed ahead of the one being settled, at first and after one that
/// brought little, and after one that was worth it.
const WINDOWS_AHEAD: u64 = 1;
const MORE_WINDOWS_AHEAD: u64 = 3;
const LEAST_WINDOW: u64 = 4 << 20;
/// Most that sizes may differ for all between to be listed: windows.
const NEAR_WINDOWS: i64 = 4;
/// Most chunks of the old file to keep: 16 GiB of a large one.
const MOST_CHUNKS: usize = 256 << 10;
/// Shorter ranges are sent here.
const LONG_RANGE: u64 = 512 << 10;
/// Most bytes of pieces read, and written, that await replies.
const PIECES_AHEAD: u64 = 16 << 20;
/// Windows to judge the search by, and the part that has to be found in them.
const JUDGED: usize = 4;
const WORTHWHILE: u64 = 4;
/// Blocks of a large file to look at: over all of it, and near its old end.
const PROBES: u64 = 16;
const END_PROBES: u64 = 4;
/// Smaller old files have too little to offer.
const LEAST_SHARE: u64 = 16;

/// Within a machine room the network can be faster than both ends read, cut
/// and hash their files.
const NEAR: std::time::Duration = std::time::Duration::from_millis(1);
/// Unless its link is known to be no faster than this.
const SLOW_LINK_MBPS: u32 = 2500;
/// At any distance, one that is this fast is.
const FAST_LINK_MBPS: u32 = 20_000;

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
        match self.speed_mbps {
            Some(speed) if speed <= SLOW_LINK_MBPS => true,
            Some(speed) if speed >= FAST_LINK_MBPS => false,
            _ => self.round_trip.is_some_and(|time| time >= NEAR),
        }
    }
}

/// Starts and ends.
type Ranges = Vec<(u64, u64)>;

/// How far one version of the file has been listed.
#[derive(Default)]
struct Listing {
    /// Asked for.
    asked: u64,
    /// Received, without a gap from where the list began.
    known: u64,
    /// The next request says where to begin.
    begins: Option<u64>,
}

/// A window whose requests await replies.
struct Unit {
    start: u64,
    end: u64,
    /// Parts of it that went to the other ranges of the file.
    given: Ranges,
    waiting: usize,
    reused: u64,
    sent: u64,
    /// Some of it was not sent: do the window again in the usual way.
    again: bool,
}

impl Unit {
    /// What the search has to answer for.
    fn own(&self) -> Ranges {
        let mut own = Vec::new();
        let mut at = self.start;
        for &(start, end) in &self.given {
            if at < start {
                own.push((at, start));
            }
            at = end;
        }
        if at < self.end {
            own.push((at, self.end));
        }
        own
    }
}

enum FromSource {
    List,
    Pieces {
        unit: u64,
        ranges: Vec<(u64, u32)>,
        bytes: u64,
    },
}

enum FromDestination {
    Staged,
    List { to: u64 },
    Seeded { unit: u64, found: Ranges },
    Written { unit: u64, bytes: u64 },
}

struct Search {
    size: u64,
    old_size: u64,
    sizes: Sizes,
    /// Windows end at multiples of this.
    window: u64,
    /// The file is small enough for one connection, so that all it lacks is
    /// sent here.
    alone: bool,
    clear: bool,
    new: Listing,
    old: Listing,
    /// Chunks of the new file from the window to settle on.
    chunks: VecDeque<(u64, Chunk)>,
    table: Table,
    /// How much further on in the old file contents were found last.
    shift: i64,
    jumped: bool,
    /// Found bytes and all bytes of the last windows.
    judged: VecDeque<(u64, u64)>,
    units: VecDeque<Unit>,
    /// The number of the first of these.
    first_unit: u64,
    source: VecDeque<FromSource>,
    destination: VecDeque<FromDestination>,
    reading: u64,
    writing: u64,
    /// Nothing more is asked for, and what still comes from the source is
    /// dropped.
    stopped: bool,
    holds: bool,
}

impl Search {
    fn new(from: u64, size: u64, old_size: u64, least: u32) -> Self {
        let window = (size - from)
            .checked_next_power_of_two()
            .map_or(chunks::WINDOW, |n| n.clamp(LEAST_WINDOW, chunks::WINDOW));
        let listing = |from| Listing {
            asked: from,
            known: from,
            begins: Some(from),
        };
        // If this goes on with a search, something may have been inserted
        // before, and shifted what is here.
        let before = size
            .saturating_sub(old_size)
            .min(window * NEAR_WINDOWS as u64);
        let old_from = from.min(old_size).saturating_sub(before) / UNIT * UNIT;
        Self {
            size,
            old_size,
            sizes: Sizes::for_file(size.max(old_size.min(size.saturating_mul(4))), least),
            window,
            alone: false,
            clear: false,
            new: listing(from),
            old: listing(old_from),
            chunks: VecDeque::new(),
            table: Table::default(),
            shift: 0,
            jumped: false,
            judged: VecDeque::new(),
            units: VecDeque::new(),
            first_unit: 0,
            source: VecDeque::new(),
            destination: VecDeque::new(),
            reading: 0,
            writing: 0,
            stopped: false,
            holds: false,
        }
    }

    /// Where the window ends that holds `at`.
    fn window_end(&self, at: u64) -> u64 {
        (at / self.window + 1)
            .saturating_mul(self.window)
            .min(self.size)
    }

    /// How much longer the old file is.
    fn longer(&self) -> i64 {
        self.old_size as i64 - self.size as i64
    }

    fn near(&self) -> i64 {
        self.window as i64 * NEAR_WINDOWS
    }

    /// How far the old file has to be listed for a window that ends at `end`.
    fn old_needed(&self, end: u64) -> u64 {
        // What follows the last change is as much further on as the file was
        // longer. Look there if that is not far.
        let ahead = if self.longer() <= self.near() {
            self.longer().max(0)
        } else {
            0
        };
        let end = end + self.window;
        end.saturating_add_signed(self.shift.max(ahead))
            .min(self.old_size)
    }

    /// Whether to go on at the place that contents behind a large removal had.
    fn jump(&self, start: u64, found: u64, len: u64) -> Option<u64> {
        let to = start.saturating_add_signed(self.longer() - self.window as i64) / UNIT * UNIT;
        (!self.jumped && self.longer() > self.near() && found * 2 < len && to > self.old.asked)
            .then_some(to)
    }

    /// What the last windows brought is too little to go on for.
    fn brings_little(&self) -> bool {
        let (found, all) = self
            .judged
            .iter()
            .fold((0, 0), |sum, window| (sum.0 + window.0, sum.1 + window.1));
        self.judged.len() >= JUDGED && found * WORTHWHILE < all
    }

    fn windows_ahead(&self) -> u64 {
        match self.judged.back() {
            Some((found, all)) if found * WORTHWHILE >= *all => MORE_WINDOWS_AHEAD,
            _ => WINDOWS_AHEAD,
        }
    }

    /// Nobody knows yet how the file is staged.
    fn staging(&self) -> bool {
        self.destination
            .iter()
            .any(|reply| matches!(reply, FromDestination::Staged))
    }

    fn unit(&mut self, number: u64) -> &mut Unit {
        let at = (number - self.first_unit) as usize;
        &mut self.units[at]
    }

    /// The first chunk of the old file that a later window may use.
    fn keep_from(&self, start: u64) -> u64 {
        let back = self.shift.min(self.longer()).min(0) - self.window as i64;
        let near = start.saturating_add_signed(back);
        let most = if self.table.len() > MOST_CHUNKS {
            self.table.last(MOST_CHUNKS).unwrap_or(0)
        } else {
            0
        };
        near.max(most)
    }
}

/// Divide what a window lacks into short ranges to send here and long ones,
/// which begin and end where a comparison block may.
fn divide(missing: &[(u64, u64)], size: u64) -> (Ranges, Ranges) {
    let (mut short, mut long) = (Vec::new(), Vec::new());
    for &(start, end) in missing {
        let inner = start.next_multiple_of(UNIT);
        let stop = if end == size { end } else { end / UNIT * UNIT };
        if stop < inner || stop - inner < LONG_RANGE {
            short.push((start, end));
            continue;
        }
        long.push((inner, stop));
        short.extend((start < inner).then_some((start, inner)));
        short.extend((stop < end).then_some((stop, end)));
    }
    (short, long)
}

/// Requests for short ranges, each of a bounded size.
fn batches(ranges: &[(u64, u64)]) -> Vec<(Vec<(u64, u32)>, u64)> {
    let mut batches: Vec<(Vec<(u64, u32)>, u64)> = Vec::new();
    let parts = ranges.iter().flat_map(|&(start, end)| {
        (start..end)
            .step_by(chunks::PIECES_BYTES as usize)
            .map(move |at| (at, chunks::PIECES_BYTES.min(end - at)))
    });
    for (at, len) in parts {
        match batches.last_mut() {
            Some((batch, bytes))
                if *bytes + len <= chunks::PIECES_BYTES && batch.len() < chunks::PIECES =>
            {
                batch.push((at, len as u32));
                *bytes += len;
            }
            _ => batches.push((vec![(at, len as u32)], len)),
        }
    }
    batches
}

fn malformed(what: &'static str) -> anyhow::Error {
    anyhow::Error::new(RangeReplyMismatch).context(what)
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
            && existing.size() >= job.entry.size / LEAST_SHARE
            && existing.size().min(job.entry.size) >= chunks::LEAST_MOVED
    }

    /// Whether a few blocks of a file too large to compare in a group show that
    /// its contents seem to have moved, and from where on. Before that, blocks
    /// still match at their offsets.
    pub(super) fn finds_moved(
        &mut self,
        job: &WorkerJob,
        existing: &Destination,
    ) -> Result<Option<u64>> {
        if !self.may_find_moved(job, existing) || job.entry.size <= self.compare_group_limits().0 {
            return Ok(None);
        }
        let held = existing.size().min(job.entry.size) / UNIT;
        let step = (held / chunks::END / END_PROBES).max(1);
        let mut blocks: Vec<u64> = (0..PROBES).map(|i| held * i / PROBES).collect();
        let last_part = held - held / chunks::END;
        blocks.retain(|&block| block < last_part);
        blocks.extend((0..END_PROBES).rev().map(|i| held - 1 - i * step));
        blocks.dedup();
        let requests = |path: PathBytes, source: Option<RegisteredPath>| -> VecDeque<Request> {
            let request = |&index: &u64| Request::HashBlocks {
                off: index * UNIT,
                path: path.clone(),
                source: source.clone(),
                which: Which::Final,
                copy_id: self.copy_id(),
                block: UNIT,
                len: UNIT,
                attempt: job.attempt,
            };
            blocks.iter().map(request).collect()
        };
        let mut ours = requests(job.src(), self.source_reference(job));
        let theirs = requests(job.dst(), None);
        let count = theirs.len();
        for request in theirs {
            self.dst.send(request)?;
        }
        let mut new = Vec::new();
        let ahead = if self.src.supports_request_pipelining() {
            count
        } else {
            1
        };
        while !ours.is_empty() {
            let some: Vec<_> = ours.drain(..ahead.min(ours.len())).collect();
            let sent = some.len();
            for request in some {
                self.src.send(request)?;
            }
            for _ in 0..sent {
                new.push(self.src.recv()?);
            }
        }
        let old = (0..count)
            .map(|_| self.dst.recv())
            .collect::<Result<Vec<_>>>()?;
        let mut matching = Vec::new();
        for (new, old) in new.into_iter().zip(old) {
            let hash = |reply| match reply {
                Response::Hashes(hashes) => Ok(Some(hashes)),
                Response::Err(_) | Response::EndpointError(_) => Ok(None),
                _ => Err(malformed("invalid reply to a request for a hash")),
            };
            let (Some(new), Some(old)) = (hash(new)?, hash(old)?) else {
                // What cannot be read now fails, or is replaced, as without
                // the search.
                return Ok(None);
            };
            matching.push(new.len() == 1 && new == old);
        }
        let end = matching.iter().rev().take_while(|&&same| !same).count();
        Ok((end as u64 >= END_PROBES).then(|| {
            let last = matching.iter().rposition(|&same| same);
            last.map_or(0, |i| (blocks[i] + 1) * UNIT)
        }))
    }

    pub(super) fn transfer_searching_range(
        &mut self,
        job: &WorkerJob,
        handle: &RangeHandle,
    ) -> Result<()> {
        let (idx, from) = {
            let range = handle.lock().unwrap();
            (range.idx, range.pos)
        };
        let Some(existing) = job.dst_entry.as_deref() else {
            bail!("nothing to search for moved contents");
        };
        // A source on another machine sees which of its chunks are asked for.
        // It learns nothing about smaller parts of a file here than a block
        // comparison would tell it.
        let least = if self.opts.src_remote {
            UNIT as u32
        } else {
            LEAST_CHUNK
        };
        let mut search = Search::new(from, job.entry.size, existing.size(), least);
        search.alone = job.entry.size <= self.compare_group_limits().0;
        let result = self
            .search_range(job, handle, idx, &mut search)
            .and_then(|()| self.end_search(job, idx, &mut search));
        if let Err(error) = &result {
            if error.is::<RangeReplyMismatch>() {
                return result;
            }
            if !self.transport_dead() {
                // A failure of the file. Read what is still to come.
                search.stopped = true;
                let drained = self.drain_search(job, idx, &mut search);
                if drained
                    .as_ref()
                    .is_err_and(|e| e.is::<RangeReplyMismatch>())
                {
                    return drained;
                }
            }
        }
        if self.transport_dead() {
            self.hand_back(job, handle, idx, from, &mut search);
        }
        result
    }

    fn search_range(
        &mut self,
        job: &WorkerJob,
        handle: &RangeHandle,
        idx: usize,
        search: &mut Search,
    ) -> Result<()> {
        if job.comparison == RangeComparison::Off {
            if self.opts.src_remote {
                self.stage_comparison(idx, job, true)?;
            } else {
                // Nothing here depends on what the stage starts from.
                self.receiver_holds(idx);
                self.dst.send(Request::StageBasis {
                    path: job.dst(),
                    copy_id: self.copy_id(),
                    len: job.entry.size,
                    block: self.opts.block,
                    allow_final: true,
                    attempt: job.attempt,
                })?;
                search.destination.push_back(FromDestination::Staged);
            }
        }
        // A clone holds old contents, and a source could have some of them
        // hashed among its own if it chose where these end.
        search.clear = self.opts.src_remote && self.job(idx).comparison == RangeComparison::Staged;
        loop {
            if matches!(
                self.sched.range_work(idx, None),
                crate::sched::RangeWork::Cancelled
            ) {
                search.stopped = true;
                return Ok(());
            }
            if self.hands_back_ranges() {
                self.release_range(job, handle, idx, search, Some(RangeSplit::SEARCHED))?;
            }
            let (start, stop) = {
                let range = handle.lock().unwrap();
                (range.pos, range.end)
            };
            if start >= stop {
                return Ok(());
            }
            while let Some(reply) = self.dst.try_recv_with_arrival() {
                self.take_destination(job, idx, search, reply?.0)?;
            }
            let left = self.sched.queued_bytes_of(idx, chunks::WINDOW);
            if !search.stopped && left > 2 * chunks::WINDOW {
                self.help_sending(job, idx, search)?;
                continue;
            }
            if search.stopped || (search.brings_little() && left < chunks::WINDOW / 2) {
                // The usual way does the rest, with all the workers it wants.
                return self.release_range(job, handle, idx, search, None);
            }
            // A part of a window that is searched again ends where it does.
            let end = search.window_end(start).min(stop);
            self.ask_for_lists(job, search, end)?;
            if search.new.known < end {
                self.take_source(job, idx, search)?;
            } else if search.old.known < search.old_needed(end) {
                self.take_next_destination(job, idx, search)?;
            } else {
                self.settle_window(job, handle, idx, search, (start, end))?;
            }
        }
    }

    /// Leave the rest of the range to others at once, before the lists that
    /// were asked for ahead have come.
    fn release_range(
        &mut self,
        job: &WorkerJob,
        handle: &RangeHandle,
        idx: usize,
        search: &mut Search,
        split: Option<RangeSplit>,
    ) -> Result<()> {
        while search.staging() {
            self.take_next_destination(job, idx, search)?;
        }
        handle.lock().unwrap().split = split;
        self.sched.release_rest(handle);
        handle.lock().unwrap().split = Some(RangeSplit::SEARCHED);
        Ok(())
    }

    /// Ask for the lists that the window ending at `end` needs, and for those of
    /// the next ones.
    fn ask_for_lists(&mut self, job: &WorkerJob, search: &mut Search, end: u64) -> Result<()> {
        let ahead = end.saturating_add(search.windows_ahead() * search.window);
        // The destination first, so that it works while a source in this
        // process does.
        let needed = search.old_needed(ahead.min(search.size));
        while search.old.asked < needed {
            let to = (search.old.asked / search.window + 1) * search.window;
            self.dst.send(Request::ListChunks {
                path: job.dst(),
                source: None,
                hold: true,
                from: search.old.begins.take(),
                to,
                sizes: search.sizes,
            })?;
            search.holds = true;
            search.old.asked = to;
            search.destination.push_back(FromDestination::List { to });
        }
        // It answers at once, and nothing would be read ahead.
        let ahead = if self.src.supports_request_pipelining() {
            ahead
        } else {
            end
        };
        while search.new.asked < ahead.min(search.size) {
            let to = (search.new.asked / search.window + 1) * search.window;
            self.src.send(Request::ListChunks {
                path: job.src(),
                source: self.source_reference(job),
                hold: false,
                from: search.new.begins.take(),
                to,
                sizes: search.sizes,
            })?;
            search.new.asked = to;
            search.source.push_back(FromSource::List);
        }
        Ok(())
    }

    /// Claim the next window of the range and settle it, or find that more of
    /// the old file has to be listed first.
    fn settle_window(
        &mut self,
        job: &WorkerJob,
        handle: &RangeHandle,
        idx: usize,
        search: &mut Search,
        window: (u64, u64),
    ) -> Result<()> {
        let len = window.1 - window.0;
        let Reuse {
            pieces,
            found,
            missing,
            shift,
        } = chunks::find(
            &search.table,
            search
                .chunks
                .iter()
                .take_while(|(at, _)| *at < window.1)
                .cloned(),
            window,
            search.sizes.least,
        );
        let reused = chunks::bytes(&found);
        if let Some(to) = search.jump(window.0, reused, len) {
            search.jumped = true;
            search.shift = search.longer();
            search.old = Listing {
                asked: to,
                known: to,
                begins: Some(to),
            };
            return Ok(());
        }
        search.shift = shift.unwrap_or(search.shift);
        search.judged.push_back((reused, len));
        if search.judged.len() > JUDGED {
            search.judged.pop_front();
        }
        while search
            .chunks
            .front()
            .is_some_and(|(at, chunk)| at + u64::from(chunk.len) <= window.1)
        {
            search.chunks.pop_front();
        }
        let (short, long) = if search.alone {
            (missing, Vec::new())
        } else {
            divide(&missing, search.size)
        };
        if crate::output::debug() {
            crate::output::emit_diagnostic(format_args!(
                "found {reused} of {len} bytes at {} in {} pieces, {} short and {} long ranges to send",
                window.0,
                pieces.len(),
                short.len(),
                long.len()
            ));
        }
        self.benchmark.range_requests += long.len() as u64;
        // From here on, the unit answers for the window if the connection is
        // lost.
        handle.lock().unwrap().pos = window.1;
        let number = search.first_unit + search.units.len() as u64;
        search.units.push_back(Unit {
            start: window.0,
            end: window.1,
            given: Vec::new(),
            // One for this function.
            waiting: 2,
            reused: 0,
            sent: 0,
            again: false,
        });
        let keep_from = search.keep_from(window.1);
        // Whoever publishes the file may need the old one's room.
        let last = window.1 == handle.lock().unwrap().end;
        self.dst.send(Request::SeedMoved {
            path: job.dst(),
            copy_id: self.copy_id(),
            attempt: job.attempt,
            window,
            clear: search.clear,
            pieces,
            keep_from,
            last,
        })?;
        search.holds = !last;
        search.table.forget(keep_from);
        search.destination.push_back(FromDestination::Seeded {
            unit: number,
            found,
        });
        // The usual way writes these on other connections, after the clear.
        if search.clear && !long.is_empty() {
            while !search.destination.is_empty() {
                self.take_next_destination(job, idx, search)?;
            }
        }
        self.sched.add_ranges(idx, &long, None);
        search.unit(number).given = long;
        self.send_pieces(job, idx, search, number, &short)?;
        self.unit_done(search, number);
        Ok(())
    }

    /// Requests on one connection are carried out in order, so there is no need
    /// to wait for the destination to put its pieces in place first.
    fn send_pieces(
        &mut self,
        job: &WorkerJob,
        idx: usize,
        search: &mut Search,
        unit: u64,
        ranges: &[(u64, u64)],
    ) -> Result<()> {
        let mut batches = batches(ranges).into_iter();
        for (ranges, bytes) in batches.by_ref() {
            while search.reading > 0 && search.reading + bytes > PIECES_AHEAD {
                self.take_source(job, idx, search)?;
            }
            if search.stopped {
                search.unit(unit).again = true;
                break;
            }
            self.limit(bytes);
            self.src.send(Request::ReadPieces {
                path: job.src(),
                source: self.source_reference(job),
                attempt: job.attempt,
                ranges: ranges.clone(),
            })?;
            search.reading += bytes;
            search.unit(unit).waiting += 1;
            search.source.push_back(FromSource::Pieces {
                unit,
                ranges,
                bytes,
            });
            if !self.src.supports_request_pipelining() {
                self.take_source(job, idx, search)?;
            }
        }
        Ok(())
    }

    fn take_source(&mut self, job: &WorkerJob, idx: usize, search: &mut Search) -> Result<()> {
        let expected = search.source.pop_front();
        let reply = self.src.recv()?;
        let failed = matches!(reply, Response::Err(_) | Response::EndpointError(_));
        match (expected, reply) {
            // The usual way finds out why, and reports it.
            (Some(FromSource::List), _) if failed => search.stopped = true,
            (Some(FromSource::List), Response::Chunks { start, chunks }) => {
                let end = start + chunks.iter().map(|c| u64::from(c.len)).sum::<u64>();
                // The end of the last chunk is where the list went on. One that
                // stops short saw another version of the file.
                let to = search.window_end(search.new.known);
                if start != search.new.known || end < to || end > search.size {
                    search.stopped = true;
                    return Ok(());
                }
                let mut at = start;
                for chunk in chunks {
                    let len = u64::from(chunk.len);
                    search.chunks.push_back((at, chunk));
                    at += len;
                }
                search.new.known = end;
            }
            (
                Some(FromSource::Pieces {
                    unit,
                    ranges,
                    bytes,
                }),
                reply,
            ) => {
                search.reading -= bytes;
                let (hash, data) = match reply {
                    Response::Pieces { hash, data } if data.len() as u64 == bytes => (hash, data),
                    _ if failed => {
                        search.stopped = true;
                        search.unit(unit).again = true;
                        self.unit_done(search, unit);
                        return Ok(());
                    }
                    _ => return Err(malformed("invalid reply to a request for pieces")),
                };
                if search.stopped {
                    search.unit(unit).again = true;
                    self.unit_done(search, unit);
                    return Ok(());
                }
                while search.writing > 0 && search.writing + bytes > PIECES_AHEAD {
                    self.take_next_destination(job, idx, search)?;
                }
                self.dst.send(Request::WritePieces {
                    path: job.dst(),
                    copy_id: self.copy_id(),
                    attempt: job.attempt,
                    ranges,
                    hash,
                    data,
                })?;
                search.writing += bytes;
                search
                    .destination
                    .push_back(FromDestination::Written { unit, bytes });
            }
            _ => return Err(malformed("invalid list of source chunks")),
        }
        Ok(())
    }

    fn take_next_destination(
        &mut self,
        job: &WorkerJob,
        idx: usize,
        search: &mut Search,
    ) -> Result<()> {
        let reply = self.dst.recv()?;
        self.take_destination(job, idx, search, reply)
    }

    fn take_destination(
        &mut self,
        job: &WorkerJob,
        idx: usize,
        search: &mut Search,
        reply: Response,
    ) -> Result<()> {
        let expected = search
            .destination
            .pop_front()
            .ok_or_else(|| malformed("unexpected reply while searching"))?;
        match expected {
            FromDestination::Staged => match change_ok(reply, "stage comparison basis")? {
                Response::BasisStaged { compare_final } => {
                    self.sched.jobs.lock().unwrap()[idx].comparison =
                        RangeComparison::from_basis(compare_final);
                    self.sched.request_direct_fallback(idx);
                }
                _ => return Err(malformed("invalid staging reply")),
            },
            FromDestination::List { to } => match reply {
                Response::Err(_) | Response::EndpointError(_) => search.stopped = true,
                Response::Chunks { start, chunks } => {
                    let end = start + chunks.iter().map(|c| u64::from(c.len)).sum::<u64>();
                    // A list asked for before a jump is no part of the chain.
                    if start == search.old.known {
                        search.old.known = end;
                    } else if !search.jumped {
                        search.stopped = true;
                    }
                    if end < to {
                        // It ends here, whatever was found before.
                        search.old_size = search.old_size.min(end);
                    }
                    search.table.add(start, &chunks);
                }
                _ => return Err(malformed("invalid list of destination chunks")),
            },
            FromDestination::Seeded { unit, found } => {
                let changed = match change_ok(reply, "reuse moved contents")? {
                    Response::MovedSeeded(changed) => changed,
                    _ => return Err(malformed("invalid reply to a request to reuse contents")),
                };
                // Each part lies within one that was to be reused, and none
                // comes twice.
                let mut after = 0;
                for &(start, end) in &changed {
                    let known = found.iter().any(|part| part.0 <= start && end <= part.1);
                    if start >= end || start < after || !known {
                        return Err(malformed("destination named unknown contents"));
                    }
                    after = end;
                }
                let reused = chunks::bytes(&found) - chunks::bytes(&changed);
                let (mut credited, mut matched) = (0, 0);
                Self::acknowledge_comparison(
                    &self.progress,
                    job,
                    reused,
                    true,
                    &mut credited,
                    &mut matched,
                );
                search.unit(unit).reused += reused;
                if !changed.is_empty() {
                    if search.stopped {
                        search.unit(unit).again = true;
                    } else {
                        self.send_pieces(job, idx, search, unit, &changed)?;
                    }
                }
                self.unit_done(search, unit);
            }
            FromDestination::Written { unit, bytes } => {
                search.writing -= bytes;
                if !matches!(change_ok(reply, "write pieces")?, Response::Ok) {
                    return Err(malformed("invalid reply to written pieces"));
                }
                let (mut credited, mut matched) = (0, 0);
                Self::acknowledge_comparison(
                    &self.progress,
                    job,
                    bytes,
                    false,
                    &mut credited,
                    &mut matched,
                );
                search.unit(unit).sent += bytes;
                self.unit_done(search, unit);
            }
        }
        Ok(())
    }

    /// One of a window's requests has been answered.
    fn unit_done(&self, search: &mut Search, unit: u64) {
        search.unit(unit).waiting -= 1;
        while search
            .units
            .front()
            .is_some_and(|unit| unit.waiting == 0 && !unit.again)
        {
            search.units.pop_front();
            search.first_unit += 1;
        }
    }

    /// Other workers cannot keep up with what the search leaves them, so the
    /// network is slower than the search. Send some of it here meanwhile.
    fn help_sending(&mut self, job: &WorkerJob, idx: usize, search: &mut Search) -> Result<()> {
        self.drain_search(job, idx, search)?;
        while !search.stopped && self.sched.queued_bytes_of(idx, chunks::WINDOW) > chunks::WINDOW {
            let Some(handle) = self.sched.take_range_of(idx, chunks::WINDOW) else {
                break;
            };
            let start = handle.lock().unwrap().pos;
            let mut credited = 0;
            let result = self.transfer_range(&handle, &mut credited);
            if result.is_err() && self.transport_dead() {
                self.retry_credited_range(&handle, start, credited);
            } else {
                // The searched range is still in flight, so this cannot be the
                // last one.
                self.sched.range_done(&handle);
            }
            result?;
        }
        Ok(())
    }

    /// Read every reply that is still to come.
    fn drain_search(&mut self, job: &WorkerJob, idx: usize, search: &mut Search) -> Result<()> {
        let mut failed = None;
        while !search.source.is_empty() || !search.destination.is_empty() {
            let taken = if search.source.is_empty() {
                self.take_next_destination(job, idx, search)
            } else {
                self.take_source(job, idx, search)
            };
            if let Err(error) = taken {
                if error.is::<RangeReplyMismatch>() || self.transport_dead() {
                    return Err(error);
                }
                search.stopped = true;
                failed = failed.or(Some(error));
            }
        }
        failed.map_or(Ok(()), Err)
    }

    /// Settle everything, let go of the old file, and leave windows that could
    /// not be finished to the usual way.
    fn end_search(&mut self, job: &WorkerJob, idx: usize, search: &mut Search) -> Result<()> {
        self.drain_search(job, idx, search)?;
        if search.holds {
            let released = self.dst.call(Request::SeedMoved {
                path: job.dst(),
                copy_id: self.copy_id(),
                attempt: job.attempt,
                window: (0, 0),
                clear: false,
                pieces: Vec::new(),
                keep_from: 0,
                last: true,
            })?;
            match change_ok(released, "end the search")? {
                Response::MovedSeeded(changed) if changed.is_empty() => search.holds = false,
                _ => return Err(malformed("invalid reply to the end of a search")),
            }
        }
        self.redo_units(idx, search);
        Ok(())
    }

    /// Give windows with something left to do to the usual way.
    fn redo_units(&mut self, idx: usize, search: &mut Search) {
        for unit in search.units.drain(..) {
            self.undo_progress(idx, unit.sent);
            self.undo_reuse(idx, unit.reused);
            self.sched.add_ranges(idx, &unit.own(), None);
        }
    }

    fn undo_reuse(&self, idx: usize, reused: u64) {
        self.sched
            .jobs
            .lock()
            .unwrap()
            .done(idx)
            .fetch_sub(reused, Relaxed);
        self.progress.bytes_unchanged.fetch_sub(reused, Relaxed);
        self.progress.bytes_total.fetch_add(reused, Relaxed);
    }

    /// The connection is lost, and with it what its last requests did.
    fn hand_back(
        &mut self,
        job: &WorkerJob,
        handle: &RangeHandle,
        idx: usize,
        from: u64,
        search: &mut Search,
    ) {
        // If that was the source's, the destination may have finished windows
        // meanwhile.
        search.stopped = true;
        while !search.destination.is_empty()
            && !self.dst.is_dead()
            && self.take_next_destination(job, idx, search).is_ok()
        {}
        if search.staging() {
            // Nobody knows whether there is a stage. Nothing was confirmed.
            handle.lock().unwrap().pos = from;
            search.units.clear();
            return;
        }
        // Search again what these windows had not given to the other ranges.
        let (mut searched, mut short) = (Vec::new(), Vec::new());
        for unit in search.units.drain(..) {
            self.undo_progress(idx, unit.sent);
            self.undo_reuse(idx, unit.reused);
            for (start, end) in unit.own() {
                if end - start < LEAST_WINDOW {
                    short.push((start, end));
                } else {
                    chunks::add_range(&mut searched, start, end);
                }
            }
        }
        self.sched
            .add_ranges(idx, &searched, Some(RangeSplit::SEARCHED));
        self.sched.add_ranges(idx, &short, None);
    }
}

#[cfg(test)]
mod tests;
