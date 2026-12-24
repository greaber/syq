//! Reusing contents that moved inside a file, as after an insertion near its
//! start: block comparisons only match at the same offsets, and find nothing
//! once everything after a change has shifted.
//!
//! The search only prepares. It fills the staged file with what is probably
//! right, and then the usual comparison (`comparing`) looks at every block of
//! it and sends what differs, as when an interrupted copy goes on. A search
//! that is wrong, out of date or cut short costs bytes, never correctness.
//!
//! One worker takes the range window by window. Both machines list the
//! content-defined chunks (`chunks`) of their version, this one compares the
//! lists, and the destination copies what it has to its new place. Then the
//! window joins the queue, for any worker. The search begins at the end of the
//! file: what follows the last change moved by as much as the file grew. Where
//! little is found, as in a large part that is new, it soon gives up, and
//! begins again at the front. What is left goes to the usual comparison.
//!
//! When enough is queued, the worker leaves the search and does such work
//! itself. The next worker without any goes on with it. Neither end keeps
//! anything between requests, so a search can move to another connection.
//!
//! A file that was compared in a group is searched at once, before anything is
//! staged for it. If little is found, it goes back into a group.

use super::*;
use crate::chunks::{self, Part, Piece, Sizes, SEGMENT};
use crate::sched::RangeSplit;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::AtomicU32;
use std::time::Duration;

const UNIT: u64 = chunks::BLOCK;
const LEAST_CHUNK: u32 = 1 << 10;
/// What is searched at a time: at first, and once something was found.
const FIRST_WINDOW: u64 = 16 << 20;
const WINDOW: u64 = 64 << 20;
/// Windows whose lists are asked for at a time, once the search goes well.
const WINDOWS_AHEAD: usize = 3;
/// How much farther than the last contents the next ones may have moved.
const MARGIN: u64 = 32 << 20;
/// The part of a window that has to be found to go on, and to use it.
const WORTHWHILE: u64 = 4;
const USEFUL: u64 = 16;
/// Windows of new contents that a search which went well goes on over.
const MOST_CREDIT: u32 = 4;
/// Bytes of the file in the queue that are enough for the other workers.
const QUEUED: u64 = 256 << 20;
/// Files in a row that were searched for little before the copy stops it.
const POOR_FILES: u32 = 3;
/// Blocks of a large file to look at: over all of it, and near its old end.
const PROBES: u64 = 16;
const END_PROBES: u64 = 4;
/// Smaller old files have too little to offer.
const LEAST_SHARE: u64 = 16;

/// Within a machine room the network can be faster than both ends read, cut
/// and hash their files, unless its link is known to be no faster than this.
const NEAR: Duration = Duration::from_millis(1);
const SLOW_LINK_MBPS: u32 = 2500;

/// What the workers of a copy share about searches.
#[derive(Default)]
pub(super) struct Moves {
    /// Files in a row in which little was found.
    poor: AtomicU32,
    /// Numbers the requests to fill a staged file.
    numbers: AtomicU32,
    /// Files with such requests that may still be carried out, though the
    /// connection was lost.
    lost: Mutex<HashSet<usize>>,
    /// Those that wait in the queue, by file.
    left: Mutex<HashMap<usize, Search>>,
    /// Files searched since they were last published.
    searched: Mutex<HashSet<usize>>,
}

impl Moves {
    pub fn begin(&self, idx: usize) {
        self.searched.lock().unwrap().insert(idx);
    }

    pub fn searched(&self, idx: usize) -> bool {
        self.searched.lock().unwrap().contains(&idx)
    }

    /// `searched`, before the file is published or copied again.
    pub fn end(&self, idx: usize) -> bool {
        self.searched.lock().unwrap().remove(&idx)
    }

    /// A file was searched, and it was worth it or not.
    fn note(&self, worthwhile: bool) {
        if worthwhile {
            self.poor.store(0, Relaxed);
        } else {
            self.poor.fetch_add(1, Relaxed);
        }
    }
}

/// Whether the link between these can be slow enough for a search to pay.
pub(super) fn may_pay(round_trip: Option<Duration>, endpoints: [&Endpoint; 2]) -> bool {
    let slowest = endpoints
        .into_iter()
        .filter_map(real_remote_spec)
        .filter_map(|spec| spec.diagnostics().tcp_probe)
        .flat_map(|probe| probe.candidates)
        .filter(|candidate| candidate.selected && candidate.speed_mbps > 0)
        .map(|candidate| candidate.speed_mbps)
        .min();
    slower_than_searching(round_trip, slowest)
}

fn slower_than_searching(round_trip: Option<Duration>, speed_mbps: Option<u32>) -> bool {
    round_trip.is_some_and(|time| time >= NEAR)
        || speed_mbps.is_some_and(|speed| speed <= SLOW_LINK_MBPS)
}

/// A start and an end.
type Span = (u64, u64);

/// What a search knows, whichever worker goes on with it.
struct Search {
    old_size: u64,
    sizes: Sizes,
    least: u32,
    begin: u64,
    backward: bool,
    /// Windows that may still bring little before this direction is given up.
    credit: u32,
    /// How much farther on in the old file contents were found last, and the
    /// place there up to which it went.
    shift: i64,
    near: u64,
    /// The chunks of each segment of the old file, if they have arrived.
    old: BTreeMap<u64, Option<Part>>,
    found: u64,
    searched: u64,
}

impl Search {
    fn new(from: u64, size: u64, old_size: u64, least: u32) -> Self {
        Self {
            old_size,
            sizes: Sizes::for_file(size, least),
            least,
            begin: from,
            backward: true,
            credit: 1,
            shift: old_size as i64 - size as i64,
            near: old_size,
            old: BTreeMap::new(),
            found: 0,
            searched: 0,
        }
    }

    /// Take the next window from what is left.
    fn next(&self, left: &mut Span) -> Option<Span> {
        let (start, end) = *left;
        if self.credit == 0 || start >= end {
            return None;
        }
        let len = if end - start <= FIRST_WINDOW {
            end - start
        } else if self.credit == 1 {
            FIRST_WINDOW
        } else {
            WINDOW.min(end - start)
        };
        // Windows begin where a block does.
        let at = (end - len) / UNIT * UNIT;
        Some(if self.backward {
            left.1 = at.max(start);
            (left.1, end)
        } else {
            left.0 = start + len;
            (start, left.0)
        })
    }

    /// The segments of the old file to look for a window in.
    fn segments(&self, (start, end): Span) -> std::ops::Range<u64> {
        let low = start.saturating_add_signed(self.shift).min(self.near);
        let high = end.saturating_add_signed(self.shift).max(self.near);
        let high = high.saturating_add(MARGIN).min(self.old_size);
        low.saturating_sub(MARGIN) / SEGMENT..high.div_ceil(SEGMENT)
    }

    /// Whether to use what was found in a window.
    fn judge(&mut self, (start, end): Span, pieces: &[Piece]) -> bool {
        let found = pieces.iter().map(|piece| piece.len).sum::<u64>();
        self.found += found;
        self.searched += end - start;
        let worthwhile = found * WORTHWHILE >= end - start;
        self.credit = if worthwhile {
            (self.credit + 1).min(MOST_CREDIT)
        } else {
            self.credit - 1
        };
        if let Some(longest) = pieces.iter().max_by_key(|piece| piece.len) {
            // Otherwise it can be a chunk that occurs anywhere.
            if worthwhile || longest.len >= chunks::LEAST_MOVED {
                self.shift = longest.from as i64 - longest.to as i64;
                self.near = longest.from + if self.backward { 0 } else { longest.len };
            }
        }
        found * USEFUL >= end - start
    }

    /// Begin again at the front, where nothing has moved yet.
    fn turn(&mut self) -> bool {
        let turns = self.credit == 0 && self.backward;
        if turns {
            (self.backward, self.credit) = (false, 1);
            (self.shift, self.near) = (0, self.begin.min(self.old_size));
        }
        turns
    }
}

struct Window {
    span: Span,
    asked: bool,
    new: Option<Vec<Part>>,
}

enum Awaited {
    /// The chunks of these segments of the old file.
    Old(std::ops::Range<u64>),
    /// The window is filled.
    Seeded(Span),
}

/// What a worker has under way for a search.
struct Flow {
    /// What no window has been taken from yet.
    left: Span,
    windows: VecDeque<Window>,
    awaited: VecDeque<Awaited>,
    /// One end refused something: the usual comparison does the rest.
    refused: bool,
    /// The file failed, or the copy ended.
    cancelled: bool,
}

/// How much was found, which `SYQ_DEBUG` shows.
fn report((start, end): Span, pieces: &[Piece]) -> u64 {
    let found = pieces.iter().map(|piece| piece.len).sum();
    if crate::output::debug() {
        crate::output::emit_diagnostic(format_args!(
            "found {found} of {} bytes at {start} in {} pieces",
            end - start,
            pieces.len(),
        ));
    }
    found
}

fn malformed(what: &'static str) -> anyhow::Error {
    anyhow::Error::new(RangeReplyMismatch).context(what)
}

impl Worker {
    /// Whether searches in this copy can be worth it.
    pub(super) fn goes_on_searching(&self) -> bool {
        self.searches && self.moves.poor.load(Relaxed) < POOR_FILES
    }

    /// Whether this copy can look for contents that moved in `job`.
    pub(super) fn may_find_moved(&self, job: &FileJobData, existing: &Destination) -> bool {
        existing.kind() == Kind::File
            && !self.opts.same_host
            && self.goes_on_searching()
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
            && job.comparison != RangeComparison::SearchedInVain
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
        blocks.retain(|&block| block < held - held / chunks::END);
        blocks.extend((0..END_PROBES).rev().map(|i| held - 1 - i * step));
        blocks.dedup();
        let request = |block: u64, path, source| Request::HashBlocks {
            off: block * UNIT,
            path,
            source,
            which: Which::Final,
            copy_id: self.copy_id(),
            block: UNIT,
            len: UNIT,
            attempt: job.attempt,
        };
        let theirs: Vec<_> = blocks
            .iter()
            .map(|&b| request(b, job.dst(), None))
            .collect();
        let ours: Vec<_> = blocks
            .iter()
            .map(|&b| request(b, job.src(), self.source_reference(job)))
            .collect();
        for request in theirs {
            self.dst.send(request)?;
        }
        let pipelines = self.src.supports_request_pipelining();
        let mut new = Vec::new();
        for request in ours {
            self.src.send(request)?;
            if !pipelines {
                new.push(self.src.recv()?);
            }
        }
        while new.len() < blocks.len() {
            new.push(self.src.recv()?);
        }
        let mut same = Vec::new();
        for new in new {
            // What cannot be read now fails, or is replaced, as without this.
            same.push(match (new, self.dst.recv()?) {
                (Response::Hashes(new), Response::Hashes(old)) => new.len() == 1 && new == old,
                _ => true,
            });
        }
        let differing = same.iter().rev().take_while(|&&same| !same).count() as u64;
        Ok((differing >= END_PROBES).then(|| {
            let last = same.iter().rposition(|&same| same);
            last.map_or(0, |i| (blocks[i] + 1) * UNIT)
        }))
    }

    fn search(&self, job: &WorkerJob, from: u64) -> Result<Search> {
        let old = job.dst_entry.as_deref().context("no file to search")?;
        // A source on another machine sees which of its chunks are here. It
        // learns nothing about smaller parts of a file than a block comparison
        // would tell it.
        let least = if self.opts.src_remote {
            UNIT as u32
        } else {
            LEAST_CHUNK
        };
        Ok(Search::new(from, job.entry.size, old.size(), least))
    }

    /// Before a file is compared, see to it that nothing is written any more
    /// that a search asked for on a connection that was lost.
    pub(super) fn end_lost_searches(&mut self, idx: usize, job: &WorkerJob) -> Result<()> {
        if self.moves.lost.lock().unwrap().contains(&idx) {
            let nothing = self.seed(job, (0, 0), Vec::new());
            if !matches!(self.dst.call(nothing)?, Response::Ok) {
                bail!("could not go on with a file after a connection was lost");
            }
            self.moves.lost.lock().unwrap().remove(&idx);
        }
        Ok(())
    }

    /// Search a file that was compared in a group all at once. If that is worth
    /// it, stage the file with what was found, to be compared as it is.
    pub(super) fn search_small(&mut self, idx: usize, job: &WorkerJob) -> Result<bool> {
        if !self.goes_on_searching() {
            return Ok(false);
        }
        let search = self.search(job, 0)?;
        let window = (0, job.entry.size);
        let old = search.segments(window);
        let old = (
            old.start * SEGMENT,
            (old.end * SEGMENT).min(search.old_size),
        );
        let list = |(from, to): Span, old, path, source| Request::ListChunks {
            path,
            source,
            attempt: job.attempt,
            old,
            from,
            to,
            sizes: search.sizes,
        };
        self.dst.send(list(old, true, job.dst(), None))?;
        self.src
            .send(list(window, false, job.src(), self.source_reference(job)))?;
        let (new, old) = (self.src.recv()?, self.dst.recv()?);
        let (Response::Chunks(new), Response::Chunks(old)) = (new, old) else {
            // The usual comparison finds out why, and reports it.
            return Ok(false);
        };
        let pieces = chunks::find(old.iter(), &new, window, search.least);
        let found = report(window, &pieces);
        let worthwhile = found * WORTHWHILE >= job.entry.size;
        self.moves.note(worthwhile);
        if !worthwhile {
            return Ok(false);
        }
        self.moves.begin(idx);
        self.stage_comparison(idx, job, true)?;
        // What is asked for below needs the stage's kind.
        let job = self.job(idx);
        let filled = self.dst.call(self.seed(&job, window, pieces));
        if self.dst.is_dead() {
            self.moves.lost.lock().unwrap().insert(idx);
            // It goes on with the stage, not in a group.
            self.sched.jobs.lock().unwrap()[idx].compare_per_file = true;
        }
        // Whatever this did, it is compared.
        filled.map(|_| true)
    }

    pub(super) fn transfer_searching_range(
        &mut self,
        job: &WorkerJob,
        handle: &RangeHandle,
    ) -> Result<()> {
        let (idx, left) = {
            let range = handle.lock().unwrap();
            (range.idx, (range.pos, range.end))
        };
        let earlier = self.moves.left.lock().unwrap().remove(&idx);
        let mut search = match earlier {
            Some(search) => search,
            None => self.search(job, left.0)?,
        };
        let mut flow = Flow {
            left,
            windows: VecDeque::new(),
            awaited: VecDeque::new(),
            refused: false,
            cancelled: false,
        };
        let mut result = self
            .end_lost_searches(idx, job)
            .and_then(|()| self.search_windows(job, handle, idx, &mut search, &mut flow));
        // Read every reply that is still to come. Each is given up before it is
        // waited for, so this ends whatever the connection says.
        while !flow.awaited.is_empty() && !self.dst.is_dead() {
            result = result.and(self.take_destination(handle, &mut search, &mut flow));
        }
        while !self.src.is_dead() && flow.windows.iter().any(|w| w.asked && w.new.is_none()) {
            result = result.and(self.take_source(&mut flow));
        }
        if self.transport_dead() {
            self.moves.lost.lock().unwrap().insert(idx);
            search.old.retain(|_, part| part.is_some());
            self.moves.left.lock().unwrap().insert(idx, search);
            return result.and_then(|()| bail!("a connection was lost while searching"));
        }
        result?;
        if flow.cancelled {
            return Ok(());
        }
        let rest = {
            let range = handle.lock().unwrap();
            range.pos < range.end
        };
        if rest && search.credit > 0 && !flow.refused {
            // Another worker goes on with it, or this one after other work.
            self.moves.left.lock().unwrap().insert(idx, search);
        } else {
            handle.lock().unwrap().split = None;
            self.moves
                .note(search.found * WORTHWHILE >= search.searched);
        }
        self.sched.release_rest(handle);
        Ok(())
    }

    fn search_windows(
        &mut self,
        job: &WorkerJob,
        handle: &RangeHandle,
        idx: usize,
        search: &mut Search,
        flow: &mut Flow,
    ) -> Result<()> {
        loop {
            flow.cancelled = matches!(
                self.sched.range_work(idx, None),
                crate::sched::RangeWork::Cancelled
            );
            if flow.cancelled || flow.refused {
                return Ok(());
            }
            let goes_on = !self.hands_back_ranges() && self.sched.queued_bytes_of(idx) < QUEUED;
            self.ask_for_chunks(job, search, flow, goes_on)?;
            let Some(window) = flow.windows.front() else {
                return Ok(());
            };
            let segments = search.segments(window.span);
            let missing = search.old.range(segments).any(|(_, part)| part.is_none());
            if window.new.is_none() {
                self.take_source(flow)?;
            } else if missing {
                self.take_destination(handle, search, flow)?;
            } else {
                self.settle_window(job, handle, search, flow)?;
            }
        }
    }

    fn ask_for_chunks(
        &mut self,
        job: &WorkerJob,
        search: &mut Search,
        flow: &mut Flow,
        goes_on: bool,
    ) -> Result<()> {
        let most = if search.credit > 2 { WINDOWS_AHEAD } else { 1 };
        while goes_on && flow.windows.len() < most {
            let Some(span) = search.next(&mut flow.left) else {
                break;
            };
            flow.windows.push_back(Window {
                span,
                asked: false,
                new: None,
            });
        }
        let request = |(from, to): Span, old: bool, path, source| Request::ListChunks {
            path,
            source,
            attempt: job.attempt,
            old,
            from,
            to,
            sizes: search.sizes,
        };
        // The destination first, so that it works while a source in this
        // process does.
        for window in &flow.windows {
            let mut segments = search.segments(window.span);
            while let Some(first) = segments.find(|segment| !search.old.contains_key(segment)) {
                let mut end = first + 1;
                while end < segments.end && !search.old.contains_key(&end) {
                    end += 1;
                }
                segments.start = end;
                let span = (first * SEGMENT, (end * SEGMENT).min(search.old_size));
                self.dst.send(request(span, true, job.dst(), None))?;
                search
                    .old
                    .extend((first..end).map(|segment| (segment, None)));
                flow.awaited.push_back(Awaited::Old(first..end));
            }
        }
        // One in this process answers at once, and nothing would be ready
        // sooner.
        let most = if self.src.supports_request_pipelining() {
            most
        } else {
            1
        };
        for window in flow.windows.iter_mut().take(most) {
            if !window.asked {
                let source = self.source_reference(job);
                self.src
                    .send(request(window.span, false, job.src(), source))?;
                window.asked = true;
            }
        }
        Ok(())
    }

    fn take_source(&mut self, flow: &mut Flow) -> Result<()> {
        let window = flow.windows.iter_mut().find(|window| window.new.is_none());
        let new = &mut window.expect("a list was asked for").new;
        *new = Some(Vec::new());
        match self.src.recv()? {
            Response::Chunks(parts) => *new = Some(parts),
            // The usual comparison finds out why, and reports it.
            Response::Err(_) | Response::EndpointError(_) => flow.refused = true,
            _ => return Err(malformed("invalid list of source chunks")),
        }
        Ok(())
    }

    fn take_destination(
        &mut self,
        handle: &RangeHandle,
        search: &mut Search,
        flow: &mut Flow,
    ) -> Result<()> {
        let awaited = flow.awaited.pop_front().expect("a reply is awaited");
        match (awaited, self.dst.recv()?) {
            // The file can have become shorter than it was.
            (Awaited::Old(segments), Response::Chunks(parts)) => {
                let parts = parts
                    .into_iter()
                    .chain(std::iter::repeat_with(Part::default));
                let parts = segments.zip(parts.map(Some));
                search.old.extend(parts);
            }
            (Awaited::Old(_), Response::Err(_) | Response::EndpointError(_)) => {
                flow.refused = true;
            }
            (Awaited::Seeded(span), Response::Ok) => {
                self.sched.give_part(handle, span, Some(RangeSplit::SEEDED));
            }
            (Awaited::Seeded(span), Response::Err(_) | Response::EndpointError(_)) => {
                flow.refused = true;
                self.sched.give_part(handle, span, None);
            }
            _ => return Err(malformed("invalid reply to a search")),
        }
        Ok(())
    }

    /// Fill a window whose lists have arrived with what was found, or leave it
    /// as it is.
    fn settle_window(
        &mut self,
        job: &WorkerJob,
        handle: &RangeHandle,
        search: &mut Search,
        flow: &mut Flow,
    ) -> Result<()> {
        let window = flow.windows.pop_front().expect("a window to settle");
        let segments = search.segments(window.span);
        let old = search.old.range(segments.clone());
        let new = window.new.expect("its chunks are listed");
        let pieces = chunks::find(
            old.filter_map(|(_, part)| part.as_ref()),
            &new,
            window.span,
            search.least,
        );
        report(window.span, &pieces);
        let useful = search.judge(window.span, &pieces);
        // What the next windows need is near this.
        let near = segments.start.saturating_sub(WINDOW / SEGMENT)..segments.end + WINDOW / SEGMENT;
        search
            .old
            .retain(|segment, part| near.contains(segment) || part.is_none());
        if useful {
            self.dst.send(self.seed(job, window.span, pieces))?;
            flow.awaited.push_back(Awaited::Seeded(window.span));
        } else {
            // In order, so that the range stays in one piece.
            while flow.awaited.iter().any(|a| matches!(a, Awaited::Seeded(_))) {
                self.take_destination(handle, search, flow)?;
            }
            self.sched.give_part(handle, window.span, None);
        }
        if search.turn() {
            while flow.windows.iter().any(|w| w.asked && w.new.is_none()) {
                self.take_source(flow)?;
            }
            if let Some(window) = flow.windows.front() {
                flow.left.1 = window.span.1;
            }
            flow.windows.clear();
        }
        Ok(())
    }

    fn seed(&self, job: &WorkerJob, window: Span, pieces: Vec<Piece>) -> Request {
        Request::SeedMoved {
            path: job.dst(),
            copy_id: self.copy_id(),
            attempt: job.attempt,
            search: self.moves.numbers.fetch_add(1, Relaxed) + 1,
            window,
            // Otherwise the staged file began as a clone.
            fill: job.comparison == RangeComparison::Final,
            pieces,
        }
    }
}

#[cfg(test)]
mod tests;
