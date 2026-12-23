//! Source-page preparation for already-owned read ranges. No transport or
//! payload queue lives here. Dropping a range fences all its advisory work
//! and frees the helper for other transfers.
use std::fs::File;
use std::ops::Range;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::JoinHandle;

pub(crate) const BLOCK: u64 = 1 << 20;
// Above this size, prefer parallel ranges on NFS when memory permits.
pub(crate) const NFS_PARALLEL_THRESHOLD: u64 = 144 << 20;
const LOOKAHEAD: u64 = 4 * BLOCK;
pub(crate) const ADVICE_BYTES: u64 = 128 << 10;
// Recheck long cached reads occasionally in case the next region needs I/O.
const PROBE_INTERVAL: u64 = 64 * BLOCK;

struct Budget {
    active: AtomicUsize,
    limit: usize,
}

impl Budget {
    fn acquire(self: &Arc<Self>) -> Option<Permit> {
        self.active
            .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |active| {
                (active < self.limit).then_some(active + 1)
            })
            .ok()
            .map(|_| Permit(self.clone()))
    }
}

struct Permit(Arc<Budget>);
impl Drop for Permit {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Release);
    }
}

fn budget() -> &'static Arc<Budget> {
    static BUDGET: OnceLock<Arc<Budget>> = OnceLock::new();
    BUDGET.get_or_init(|| {
        Arc::new(Budget {
            active: AtomicUsize::new(0),
            // Scale helpers with available CPUs, with at least one for I/O
            // overlap. Eight helpers can advise up to 64 MiB on NFS.
            limit: (std::thread::available_parallelism().map_or(1, usize::from) / 2).clamp(1, 8),
        })
    })
}

struct Window {
    nfs: bool,
    source: Arc<File>,
    copied: u64,
    offset: u64,
    end: u64,
}

impl Window {
    fn next_advice(&mut self) -> Option<(Arc<File>, u64, u64)> {
        self.offset = self.offset.max(self.copied);
        // One reader can leave a fast, distant NFS mount idle. Keep a
        // second window in flight. Larger files use this reader only
        // when there is too little memory for parallel ranges.
        let ahead = if self.nfs && self.end <= NFS_PARALLEL_THRESHOLD {
            2 * LOOKAHEAD
        } else {
            LOOKAHEAD
        };
        let end = self.end.min(self.copied.saturating_add(ahead));
        let remaining = end.saturating_sub(self.offset);
        if remaining == 0 || (remaining < ADVICE_BYTES && end < self.end) {
            return None;
        }
        let ask = advice_len(self.nfs, self.offset, remaining);
        let request = (self.source.clone(), self.offset, ask);
        self.offset += ADVICE_BYTES.min(remaining);
        Some(request)
    }
}

// An aligned request lets NFS combine pages in a larger READ. Still step
// by 128 KiB so a smaller mount or kernel limit leaves no gaps.
fn advice_len(nfs: bool, offset: u64, remaining: u64) -> u64 {
    let len = if nfs && offset.is_multiple_of(BLOCK) {
        BLOCK
    } else if nfs && offset.is_multiple_of(4 * ADVICE_BYTES) {
        4 * ADVICE_BYTES
    } else if nfs && offset.is_multiple_of(2 * ADVICE_BYTES) {
        2 * ADVICE_BYTES
    } else {
        ADVICE_BYTES
    };
    remaining.min(len)
}

#[derive(Default)]
struct State {
    window: Option<Window>,
    #[cfg(debug_assertions)]
    in_flight: bool,
    stopped: bool,
    waiting: bool,
}

struct Worker {
    shared: Arc<(Mutex<State>, Condvar)>,
    thread: Option<JoinHandle<()>>,
    _permit: Permit,
}

impl Worker {
    fn start(
        permit: Permit,
        observation: Option<Arc<crate::transfer_observations::Actor>>,
    ) -> std::io::Result<Self> {
        struct EndObservation(Option<Arc<crate::transfer_observations::Actor>>);
        impl Drop for EndObservation {
            fn drop(&mut self) {
                if let Some(actor) = &self.0 {
                    actor.finish_thread();
                }
            }
        }
        let end_observation = EndObservation(observation.clone());
        let observing = observation.clone();
        Self::start_with(permit, move |fd, offset, len| {
            let _keep_until_thread_exit = &end_observation;
            let span = observing
                .as_ref()
                .map(|a| a.span(crate::transfer_observations::Stage::PrefetchAdvice));
            if let Some(span) = &span {
                span.bytes(len);
            }
            // SAFETY: the caller holds the authorized descriptor and a checked
            // off_t range until this advisory operation returns.
            unsafe {
                libc::posix_fadvise(
                    fd,
                    offset as libc::off_t,
                    len as libc::off_t,
                    libc::POSIX_FADV_WILLNEED,
                )
            }
        })
    }

    fn start_with(
        permit: Permit,
        advise: impl Fn(i32, u64, u64) -> i32 + Send + 'static,
    ) -> std::io::Result<Self> {
        let shared = Arc::new((Mutex::new(State::default()), Condvar::new()));
        let background = shared.clone();
        let thread = std::thread::Builder::new()
            .name("syq-read-ahead".into())
            .spawn(move || {
                let (lock, wake) = &*background;
                let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
                loop {
                    if state.stopped {
                        break;
                    }
                    let request = state.window.as_mut().and_then(Window::next_advice);
                    let Some((source, offset, len)) = request else {
                        state.waiting = true;
                        state = wake.wait(state).unwrap_or_else(|e| e.into_inner());
                        state.waiting = false;
                        continue;
                    };
                    #[cfg(debug_assertions)]
                    {
                        state.in_flight = true;
                    }
                    drop(state);
                    let error = advise(source.as_raw_fd(), offset, len);
                    drop(source);
                    state = lock.lock().unwrap_or_else(|e| e.into_inner());
                    if error != 0 {
                        state.window = None;
                    }
                    #[cfg(debug_assertions)]
                    {
                        state.in_flight = false;
                        wake.notify_all();
                    }
                }
            })?;
        Ok(Self {
            shared,
            thread: Some(thread),
            _permit: permit,
        })
    }

    fn begin(&self, source: File, copied: u64, end: u64, nfs: bool) {
        let (lock, wake) = &*self.shared;
        let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
        #[cfg(debug_assertions)]
        debug_assert!(state.window.is_none() && !state.in_flight);
        state.window = Some(Window {
            nfs,
            source: Arc::new(source),
            copied,
            offset: copied,
            end,
        });
        wake.notify_one();
    }

    fn advance(&self, copied: u64) {
        let (lock, wake) = &*self.shared;
        let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(window) = &mut state.window {
            window.copied = copied;
            if state.waiting {
                wake.notify_one();
            }
        }
    }

    /// Wait until the helper has advised the window that `begin` opened at
    /// `copied`, or has given it up. Tests that observe the helper use this:
    /// otherwise a starved helper may first run once the reader has passed
    /// the whole range.
    #[cfg(debug_assertions)]
    fn wait_for_first_advice(&self, copied: u64) {
        let (lock, wake) = &*self.shared;
        let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
        while state.in_flight
            || state
                .window
                .as_ref()
                .is_some_and(|window| window.offset == copied)
        {
            state = wake.wait(state).unwrap_or_else(|e| e.into_inner());
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let (lock, wake) = &*self.shared;
        lock.lock().unwrap_or_else(|e| e.into_inner()).stopped = true;
        wake.notify_one();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// A helper owns a permit only for the lifetime of its range. An idle
/// connection keeps the observation state but has no helper thread.
#[derive(Default)]
pub(crate) struct ReadAhead {
    worker: Option<Worker>,
    stream: Option<Stream>,
    bytes_until_probe: u64,
    // The reader keeps its source descriptors cached across consecutive reads.
    next_read: Option<(RawFd, u64)>,
    #[cfg(test)]
    test_budget: Option<Arc<Budget>>,
    observation: Option<Arc<crate::transfer_observations::Actor>>,
    helper_observation: Option<Arc<crate::transfer_observations::Actor>>,
}

struct Stream {
    range: Range<u64>,
    active: bool,
    attempted: bool,
}

impl ReadAhead {
    pub(crate) fn observed(
        registry: Arc<crate::transfer_observations::Registry>,
        operation: Arc<crate::transfer_observations::Actor>,
    ) -> Self {
        Self {
            observation: Some(operation),
            helper_observation: Some(registry.actor("prefetch")),
            ..Self::default()
        }
    }
    /// The caller already owns this interval. Demand may survive individual
    /// reads, but must be fenced before the stream stops or releases a suffix.
    pub(crate) fn begin_stream(&mut self, range: Range<u64>) {
        self.end_stream();
        self.bytes_until_probe = 0;
        self.stream = Some(Stream {
            range,
            active: false,
            attempted: false,
        });
    }

    pub(crate) fn shrink_stream(&mut self, end: u64) {
        if let Some(stream) = &mut self.stream {
            if end < stream.range.end {
                stream.range.end = end;
                stream.active = false;
                stream.attempted = false;
                self.stop_worker();
                self.bytes_until_probe = 0;
            }
        }
    }

    pub(crate) fn end_stream(&mut self) {
        self.stream = None;
        self.stop_worker();
    }

    fn stop_worker(&mut self) {
        if let Some(worker) = self.worker.take() {
            let _wait = self
                .observation
                .as_ref()
                .map(|a| a.span(crate::transfer_observations::Stage::PrefetchFence));
            drop(worker);
        }
    }

    pub(crate) fn range<'a>(
        &'a mut self,
        source: &'a File,
        range: Range<u64>,
    ) -> PreparedRange<'a> {
        PreparedRange {
            preparation: self,
            source,
            range,
            active: false,
            attempted: false,
            preserve: false,
        }
    }

    /// Read into the caller's existing payload buffer. A physical input or a
    /// voluntary wait during the read admits preparation of its remaining
    /// bytes. The latter also covers filesystems such as NFS whose reads may
    /// not charge ru_inblock. No socket/hash/writer time enters this sample.
    pub(crate) fn read_exact_at(
        &mut self,
        source: &File,
        data: &mut [u8],
        off: u64,
    ) -> std::io::Result<()> {
        let observation = self.observation.clone();
        self.read_exact_at_with(source, data, off, Activity::sample, |chunk, copied| {
            let read = observation
                .as_ref()
                .map(|a| a.span(crate::transfer_observations::Stage::SourceRead));
            source.read_exact_at(chunk, copied)?;
            if let Some(read) = read {
                read.bytes(chunk.len() as u64);
            }
            Ok(())
        })
    }

    fn read_exact_at_with(
        &mut self,
        source: &File,
        mut data: &mut [u8],
        off: u64,
        mut sample: impl FnMut() -> Activity,
        mut read: impl FnMut(&mut [u8], u64) -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        let end = off
            .checked_add(data.len() as u64)
            .filter(|end| *end <= i64::MAX as u64)
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "source range exceeds file offsets",
                )
            })?;
        let fd = source.as_raw_fd();
        if self.next_read.take() != Some((fd, off)) {
            self.bytes_until_probe = 0;
        }
        let mut range = if let Some(stream) = &self.stream {
            let (bounds, active, attempted) =
                (stream.range.clone(), stream.active, stream.attempted);
            PreparedRange {
                preparation: self,
                source,
                range: bounds,
                active,
                attempted,
                preserve: false,
            }
        } else {
            self.range(source, off..end)
        };
        let mut copied = off;
        let mut sampled = false;
        while !data.is_empty() {
            let block = data.len().min(BLOCK as usize);
            // The first request of a file can be exactly one block.
            // Sample halfway through it so the remaining bytes still
            // belong to this range when preparation starts. Keep short
            // reads and subsequent full-block requests in one syscall.
            let sample_len = if copied == 0
                && (BLOCK..2 * BLOCK).contains(&range.range.end)
                && block == BLOCK as usize
            {
                block / 2
            } else {
                block
            };
            let probe = !sampled
                && range.needs_observation()
                && range.preparation.bytes_until_probe == 0
                && copied + (sample_len as u64) < range.range.end;
            // A short first read can start prefetch before the rest of the
            // request. Once cached, issue full reads between samples. Active
            // readers advance by blocks so the helper can replenish ahead.
            let len = if probe {
                sample_len
            } else if range.active {
                block
            } else {
                data.len()
            };
            let (chunk, remaining) = data.split_at_mut(len);
            let before = probe.then(&mut sample);
            read(chunk, copied)?;
            copied += len as u64;
            let prepare = before.is_some_and(|before| sample().read_wait_since(before));
            range.advance(copied, prepare);
            if probe {
                sampled = true;
                if !prepare && !range.active {
                    range.preparation.bytes_until_probe = PROBE_INTERVAL;
                }
            }
            range.preparation.bytes_until_probe = range
                .preparation
                .bytes_until_probe
                .saturating_sub(len as u64);
            data = remaining;
        }
        range.preparation.next_read = Some((fd, end));
        range.preserve_stream();
        Ok(())
    }
}

pub(crate) struct PreparedRange<'a> {
    preparation: &'a mut ReadAhead,
    source: &'a File,
    range: Range<u64>,
    active: bool,
    attempted: bool,
    preserve: bool,
}

impl PreparedRange<'_> {
    fn preserve_stream(&mut self) {
        if let Some(stream) = &mut self.preparation.stream {
            stream.active = self.active;
            stream.attempted = self.attempted;
            self.preserve = true;
        }
    }

    pub(crate) fn needs_observation(&self) -> bool {
        !self.active && !self.attempted
    }
    pub(crate) fn advance(&mut self, copied: u64, should_prepare: bool) {
        self.advance_copy(copied, should_prepare, false);
    }

    pub(crate) fn advance_copy(&mut self, copied: u64, should_prepare: bool, nfs: bool) {
        if copied < self.range.start || copied >= self.range.end || self.range.end > i64::MAX as u64
        {
            return;
        }
        if self.active {
            self.preparation.worker.as_ref().unwrap().advance(copied);
            return;
        }
        #[cfg(debug_assertions)]
        let should_prepare =
            should_prepare || std::env::var_os("SYQ_TEST_LOCAL_READ_AHEAD").is_some();
        if self.attempted || !should_prepare {
            return;
        }
        let helper_budget = budget();
        #[cfg(test)]
        let helper_budget = self
            .preparation
            .test_budget
            .as_ref()
            .unwrap_or(helper_budget);
        let Some(permit) = helper_budget.acquire() else {
            return;
        };
        self.attempted = true;
        let Ok(source) = self.source.try_clone() else {
            return;
        };
        let Ok(worker) = Worker::start(permit, self.preparation.helper_observation.clone()) else {
            return;
        };
        worker.begin(source, copied, self.range.end, nfs);
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_READ_AHEAD_FIRST_ADVICE").is_some() {
            worker.wait_for_first_advice(copied);
        }
        self.preparation.worker = Some(worker);
        self.active = true;
        if crate::output::debug() {
            crate::output::diagnostic!(
                "syq: source read-ahead started: {copied}..{}",
                self.range.end
            );
        }
    }
}

impl Drop for PreparedRange<'_> {
    fn drop(&mut self) {
        if !self.preserve {
            if self.active {
                self.preparation.stop_worker();
            }
            if let Some(stream) = &mut self.preparation.stream {
                stream.active = false;
                stream.attempted = false;
            }
        }
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct Activity {
    input: Option<libc::c_long>,
    waits: Option<libc::c_long>,
}
impl Activity {
    pub(crate) fn sample() -> Self {
        let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
        // SAFETY: getrusage initializes usage on success.
        if unsafe { libc::getrusage(libc::RUSAGE_THREAD, usage.as_mut_ptr()) } != 0 {
            return Self::default();
        }
        let usage = unsafe { usage.assume_init() };
        Self {
            input: Some(usage.ru_inblock),
            waits: Some(usage.ru_nvcsw),
        }
    }
    pub(crate) fn input_since(self, before: Self) -> bool {
        before.input.zip(self.input).is_some_and(|(a, b)| b > a)
    }
    pub(crate) fn read_wait_since(self, before: Self) -> bool {
        self.input_since(before) || before.waits.zip(self.waits).is_some_and(|(a, b)| b > a)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn completed_or_unowned_ranges_do_not_start_helpers() {
        let source = tempfile::tempfile().unwrap();
        let mut preparation = ReadAhead::default();
        {
            let mut range = preparation.range(&source, 4096..8192);
            for off in [0, 4095, 8192, 16384] {
                range.advance(off, true);
            }
        }
        assert!(preparation.worker.is_none());
    }
    #[test]
    fn cached_reads_use_full_requests_between_probes() {
        use std::cell::Cell;

        let source = tempfile::tempfile().unwrap();
        let mut data = vec![0; LOOKAHEAD as usize];
        for streamed in [false, true] {
            let mut preparation = ReadAhead::default();
            if streamed {
                preparation.begin_stream(0..PROBE_INTERVAL + LOOKAHEAD);
            }
            for off in (0..=PROBE_INTERVAL).step_by(data.len()) {
                let samples = Cell::new(0);
                let mut reads = Vec::new();
                preparation
                    .read_exact_at_with(
                        &source,
                        &mut data,
                        off,
                        || {
                            samples.set(samples.get() + 1);
                            Activity::default()
                        },
                        |chunk, copied| {
                            reads.push((copied, chunk.len() as u64));
                            Ok(())
                        },
                    )
                    .unwrap();
                if off == 0 || off == PROBE_INTERVAL {
                    assert_eq!(samples.get(), 2);
                    assert_eq!(reads, [(off, BLOCK), (off + BLOCK, LOOKAHEAD - BLOCK)]);
                } else {
                    assert_eq!(samples.get(), 0);
                    assert_eq!(reads, [(off, LOOKAHEAD)]);
                }
                assert!(preparation.worker.is_none());
            }
        }
    }

    fn record_reads(
        preparation: &mut ReadAhead,
        source: &File,
        data: &mut [u8],
        off: u64,
        waited: bool,
    ) -> (usize, Vec<u64>) {
        let mut samples = 0;
        let mut reads = Vec::new();
        preparation
            .read_exact_at_with(
                source,
                data,
                off,
                || {
                    samples += 1;
                    Activity {
                        waits: Some(if waited { samples as libc::c_long } else { 0 }),
                        ..Activity::default()
                    }
                },
                |chunk, _| {
                    reads.push(chunk.len() as u64);
                    Ok(())
                },
            )
            .unwrap();
        (samples, reads)
    }

    #[test]
    fn one_block_at_the_start_still_has_bytes_to_prepare() {
        let source = tempfile::tempfile().unwrap();
        let mut data = vec![0; (2 * BLOCK) as usize];
        for size in [BLOCK - 1, BLOCK, BLOCK + 1, 2 * BLOCK - 1, 2 * BLOCK] {
            let mut reader = ReadAhead::default();
            let first = &mut data[..size as usize];
            let (samples, reads) = record_reads(&mut reader, &source, first, 0, false);
            if size < BLOCK {
                assert_eq!((samples, reads), (0, vec![size]));
            } else {
                let probe = if size < 2 * BLOCK { BLOCK / 2 } else { BLOCK };
                assert_eq!((samples, reads), (2, vec![probe, size - probe]));
            }
            // A cached sequential read gets the whole next request.
            assert_eq!(
                record_reads(&mut reader, &source, first, size, false),
                (0, vec![size])
            );
        }
    }

    #[test]
    fn cached_probe_delay_ends_at_a_jump_or_descriptor_change() {
        let tree = crate::test_support::tempdir().unwrap();
        let source = File::create(tree.path().join("first")).unwrap();
        let other = File::create(tree.path().join("second")).unwrap();
        let mut preparation = ReadAhead::default();
        let mut data = vec![0; LOOKAHEAD as usize];
        let mut read = |source, off| record_reads(&mut preparation, source, &mut data, off, false);
        assert_eq!(read(&source, BLOCK), (2, vec![BLOCK, LOOKAHEAD - BLOCK]));
        assert_eq!(read(&source, BLOCK + LOOKAHEAD), (0, vec![LOOKAHEAD]));
        assert_eq!(
            read(&source, 4 * LOOKAHEAD),
            (2, vec![BLOCK, LOOKAHEAD - BLOCK])
        );
        assert_eq!(
            read(&other, 5 * LOOKAHEAD),
            (2, vec![BLOCK, LOOKAHEAD - BLOCK])
        );
    }

    #[test]
    fn uncached_probe_starts_block_reads_across_a_stream() {
        let tree = crate::test_support::tempdir().unwrap();
        let source = File::create_new(tree.path().join("source")).unwrap();
        source.set_len(2 * LOOKAHEAD).unwrap();
        let mut data = vec![0; LOOKAHEAD as usize];
        let mut preparation = ReadAhead {
            test_budget: Some(Arc::new(Budget {
                active: AtomicUsize::new(0),
                limit: 1,
            })),
            ..ReadAhead::default()
        };
        preparation.begin_stream(0..2 * LOOKAHEAD);

        let (samples, reads) = record_reads(&mut preparation, &source, &mut data, 0, true);
        assert_eq!(samples, 2);
        assert_eq!(reads, [BLOCK; 4]);
        assert!(preparation.stream.as_ref().unwrap().active);
        assert!(preparation.worker.is_some());

        let (samples, reads) = record_reads(&mut preparation, &source, &mut data, LOOKAHEAD, true);
        assert_eq!(samples, 0);
        assert_eq!(reads, [BLOCK; 4]);
        assert!(preparation.stream.as_ref().unwrap().active);
        assert!(preparation.worker.is_some());

        preparation.end_stream();
        assert!(preparation.worker.is_none());
    }

    #[test]
    fn uncached_read_probes_again_when_a_helper_slot_frees() {
        let tree = crate::test_support::tempdir().unwrap();
        let source = File::create_new(tree.path().join("source")).unwrap();
        source.set_len(2 * LOOKAHEAD).unwrap();
        let mut data = vec![0; LOOKAHEAD as usize];
        let budget = Arc::new(Budget {
            active: AtomicUsize::new(0),
            limit: 1,
        });
        let permit = budget.acquire().unwrap();
        let mut preparation = ReadAhead {
            test_budget: Some(budget),
            ..ReadAhead::default()
        };
        preparation.begin_stream(0..2 * LOOKAHEAD);

        let (samples, reads) = record_reads(&mut preparation, &source, &mut data, 0, true);
        assert_eq!(samples, 2);
        assert_eq!(reads, [BLOCK, LOOKAHEAD - BLOCK]);
        assert!(preparation.worker.is_none());

        drop(permit);
        let (samples, reads) = record_reads(&mut preparation, &source, &mut data, LOOKAHEAD, true);
        assert_eq!(samples, 2);
        assert_eq!(reads, [BLOCK; 4]);
        assert!(preparation.worker.is_some());
    }

    #[test]
    fn nfs_advice_follows_alignment_and_stays_within_the_window() {
        let step = ADVICE_BYTES;
        for (i, units) in [8, 1, 2, 1, 4, 1, 2, 1].into_iter().enumerate() {
            let offset = BLOCK + i as u64 * step;
            assert_eq!(advice_len(true, offset, LOOKAHEAD), units * step);
            assert_eq!(advice_len(false, offset, LOOKAHEAD), step);
            assert_eq!(advice_len(true, offset, step - 1), step - 1);
        }
        assert_eq!(advice_len(true, BLOCK + 1, LOOKAHEAD), step);
        assert_eq!(advice_len(true, BLOCK, step + 1), step + 1);
    }

    #[test]
    fn nfs_read_ahead_stops_at_the_window_and_file_end() {
        let start = BLOCK;
        let size = NFS_PARALLEL_THRESHOLD;
        let step = ADVICE_BYTES;
        let source = Arc::new(tempfile::tempfile().unwrap());
        for (nfs, end, ahead) in [
            (false, size, LOOKAHEAD),
            (true, size, 2 * LOOKAHEAD),
            (true, size + 1, LOOKAHEAD),
        ] {
            let mut window = Window {
                nfs,
                source: source.clone(),
                copied: start,
                offset: 0,
                end,
            };
            for expected in (start..start + ahead).step_by(step as usize) {
                let (_, offset, len) = window.next_advice().unwrap();
                assert_eq!(offset, expected);
                assert!(len >= step && offset + len <= start + ahead);
                if offset == start {
                    assert_eq!(len, if nfs { BLOCK } else { step });
                }
            }
            window.copied += step / 2;
            assert!(window.next_advice().is_none());
            window.copied += step / 2;
            let (_, offset, len) = window.next_advice().unwrap();
            assert_eq!((offset, len), (start + ahead, step));
            window.copied = end - step / 2;
            let (_, offset, len) = window.next_advice().unwrap();
            assert_eq!((offset, len), (end - step / 2, step / 2));
            assert!(window.next_advice().is_none());
        }
    }

    #[test]
    fn advice_covers_the_window_and_stream_end_fences_work_and_releases_the_permit() {
        use std::sync::mpsc;
        use std::time::Duration;
        let budget = Arc::new(Budget {
            active: AtomicUsize::new(0),
            limit: 1,
        });
        let (entered, requests) = mpsc::channel();
        let (release, proceed) = mpsc::channel();
        let worker = Worker::start_with(budget.acquire().unwrap(), move |_, off, len| {
            entered.send((off, len)).unwrap();
            proceed.recv_timeout(Duration::from_secs(5)).unwrap();
            0
        })
        .unwrap();
        let start = 4096;
        let tail = ADVICE_BYTES / 2;
        let end = start + LOOKAHEAD + tail;
        worker.begin(tempfile::tempfile().unwrap(), start, end, false);
        for off in (start..start + LOOKAHEAD).step_by(ADVICE_BYTES as usize) {
            assert_eq!(
                requests.recv_timeout(Duration::from_secs(5)).unwrap(),
                (off, ADVICE_BYTES)
            );
            if off + ADVICE_BYTES == start + LOOKAHEAD {
                worker.advance(start + tail);
            }
            release.send(()).unwrap();
        }
        assert_eq!(
            requests.recv_timeout(Duration::from_secs(5)).unwrap(),
            (start + LOOKAHEAD, tail)
        );

        let mut preparation = ReadAhead::default();
        preparation.begin_stream(start..end);
        preparation.worker = Some(worker);
        preparation.stream.as_mut().unwrap().active = true;
        let (finished, done) = mpsc::channel();
        let join = std::thread::spawn(move || {
            preparation.end_stream();
            assert!(preparation.worker.is_none());
            assert!(preparation.stream.is_none());
            finished.send(()).unwrap();
        });
        assert!(done.recv_timeout(Duration::from_millis(30)).is_err());
        assert!(budget.acquire().is_none());
        release.send(()).unwrap();
        done.recv_timeout(Duration::from_secs(5)).unwrap();
        join.join().unwrap();
        assert!(requests.try_recv().is_err());
        assert!(budget.acquire().is_some());
    }

    #[test]
    fn stream_preparation_survives_a_response_but_stops_on_shrink_and_read_error() {
        let source = tempfile::tempfile().unwrap();
        source.set_len(8 * BLOCK).unwrap();
        let mut preparation = ReadAhead::default();
        preparation.begin_stream(0..8 * BLOCK);
        {
            let mut range = preparation.range(&source, 0..8 * BLOCK);
            range.advance(BLOCK, true);
            range.preserve_stream();
        }
        assert!(preparation.stream.as_ref().unwrap().active);
        preparation.shrink_stream(2 * BLOCK);
        assert_eq!(preparation.stream.as_ref().unwrap().range.end, 2 * BLOCK);
        assert!(preparation.worker.is_none());
        {
            let mut range = preparation.range(&source, BLOCK..2 * BLOCK);
            range.advance(BLOCK, true);
            range.preserve_stream();
        }
        source.set_len(0).unwrap();
        let error = preparation
            .read_exact_at(&source, &mut [0; 16], BLOCK)
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
        assert!(!preparation.stream.as_ref().unwrap().active);
        assert!(preparation.worker.is_none());
        preparation.end_stream();
        assert!(preparation.stream.is_none());
    }

    #[test]
    fn source_wait_admission_does_not_require_block_input_accounting() {
        let before = Activity {
            input: Some(0),
            waits: Some(10),
        };
        assert!(!before.read_wait_since(before));
        let after = Activity {
            waits: Some(11),
            ..before
        };
        assert!(after.read_wait_since(before));
        assert!(!after.input_since(before));
        assert!(!Activity::default().read_wait_since(before));
    }

    #[test]
    fn failed_reads_end_preparation_and_preserve_read_errors() {
        let source = tempfile::tempfile().unwrap();
        let mut preparation = ReadAhead::default();
        let error = preparation
            .read_exact_at(&source, &mut [0; 16], 4096)
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
        assert!(preparation.worker.is_none());
    }
}
