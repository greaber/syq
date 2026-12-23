//! One bounded queue per destination keeps range downloads from competing on
//! the same inode's buffered-write locks. Errors cross the completion barrier.
//! Ranges of files that can be written directly write their own [`Blocks`].
use anyhow::{Context, Result};
use std::{
    fs::File,
    os::unix::fs::FileExt,
    sync::{
        atomic::{AtomicBool, AtomicU32, Ordering::Relaxed},
        Arc, OnceLock,
    },
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, oneshot, Semaphore};
#[cfg(target_os = "linux")]
use {
    crate::progress::Progress,
    tokio::sync::{watch, SemaphorePermit},
};

pub(super) const BUFFERED_CHUNK: usize = 128 * 1024;
const QUEUE_BYTES: usize = 1024 * 1024;

enum Message {
    Write(bytes::Bytes, u64),
    WriteBatch(Vec<bytes::Bytes>, u64),
    Barrier(oneshot::Sender<Result<(), String>>),
}
#[derive(Clone)]
pub(super) struct Writer {
    send: Arc<OnceLock<mpsc::Sender<Message>>>,
    direct: Option<Arc<File>>,
    /// How much of a copy may wait in the page cache for the disk. With none,
    /// a file that can be written directly always is.
    cache_room: u64,
    load: &'static DiskLoad,
    /// Where Linux tells of errors it met while writing the page cache of the
    /// file to the disk.
    #[cfg(target_os = "linux")]
    writeback: Option<Arc<Writeback>>,
    #[cfg(target_os = "linux")]
    early: Option<Early>,
    file: Arc<File>,
    size: u64,
    parallel_ranges: bool,
}
impl Writer {
    pub fn with_readback(file: Arc<File>, size: u64, readback: bool) -> Result<Self> {
        let direct = if readback {
            None
        } else {
            direct_file(&file, size)?.map(Arc::new)
        };
        #[cfg(target_os = "linux")]
        let writeback = (direct.is_some() && crate::fsops::on_local_disk(&file)).then(Arc::default);
        Ok(Self {
            send: Arc::new(OnceLock::new()),
            #[cfg(target_os = "linux")]
            cache_room: writeback.as_ref().map_or(0, |_| cache_room()),
            #[cfg(not(target_os = "linux"))]
            cache_room: 0,
            load: &DISK_LOAD,
            #[cfg(target_os = "linux")]
            writeback,
            #[cfg(target_os = "linux")]
            early: None,
            direct,
            file,
            size,
            parallel_ranges: false,
        })
    }
    /// As on a disk that stays behind, with this much room for a copy.
    #[cfg(test)]
    pub fn with_cache_room(mut self, bytes: u64) -> Self {
        let mut load = DiskLoad::new();
        load.settled = true;
        self.load = Box::leak(Box::new(load));
        self.cache_room = bytes;
        self
    }
    /// Send direct writes to a file of their own, to tell them apart.
    #[cfg(test)]
    pub fn with_direct(mut self, direct: Arc<File>) -> Self {
        self.direct = Some(direct);
        #[cfg(target_os = "linux")]
        self.writeback.get_or_insert_default();
        self
    }
    /// Have the disk write the file while it still arrives, if the copy would
    /// have to wait for that later. Nothing changes for small files, nor for
    /// files that are written in blocks. Each part arrives in order.
    #[cfg(target_os = "linux")]
    pub fn with_early_writes(mut self, part_size: u64, progress: Arc<Progress>) -> Self {
        static TENTH: OnceLock<u64> = OnceLock::new();
        let medium = self.direct.is_none() && self.size >= SMALL;
        if medium && crate::fsops::on_local_disk(&self.file) {
            self.early = Some(Early {
                progress,
                writeback: self.writeback.get_or_insert_default().clone(),
                load: &EARLY_LOAD,
                tenth: *TENTH.get_or_init(|| cache_room() / 5),
                file: self.file.clone(),
                size: self.size,
                part_size,
            });
        }
        self
    }
    pub fn with_parallel_ranges(mut self, enabled: bool) -> Self {
        self.parallel_ranges = enabled;
        self
    }
    pub fn batch_size(&self) -> usize {
        if self.parallel_ranges {
            512 * 1024
        } else {
            BUFFERED_CHUNK
        }
    }
    // Downloads waiting for network data must not reserve blocking threads.
    // Clones share the queue once the first buffered write needs it.
    fn sender(&self) -> &mpsc::Sender<Message> {
        self.send.get_or_init(|| {
            let file = self.file.clone();
            #[cfg(target_os = "linux")]
            let early = self.early.clone();
            // Queue at most 1 MiB per destination, including when parallel
            // ranges send larger batches. Chunks can share SDK allocations.
            let (send, mut recv) = mpsc::channel::<Message>(QUEUE_BYTES / self.batch_size());
            tokio::spawn(async move {
                let mut error = None;
                while let Some(message) = recv.recv().await {
                    let file = file.clone();
                    #[cfg(target_os = "linux")]
                    let early = early.clone();
                    // Drain ready writes in order, but never hold a blocking
                    // thread while waiting for network data or verification.
                    let result = tokio::task::spawn_blocking(move || {
                        let mut next = Some(message);
                        while let Some(message) = next {
                            match message {
                                Message::Write(bytes, offset) if error.is_none() => {
                                    let started = super::diagnostics::start();
                                    let length = bytes.len() as u64;
                                    if let Err(e) = file.write_all_at(&bytes, offset) {
                                        error = Some(e.to_string());
                                    }
                                    super::diagnostics::elapsed(started, "buffered_write", length);
                                    #[cfg(target_os = "linux")]
                                    if let Some(early) = early.as_ref().filter(|_| error.is_none())
                                    {
                                        early.arrived(offset, length);
                                    }
                                }
                                Message::WriteBatch(bytes, offset) if error.is_none() => {
                                    let started = super::diagnostics::start();
                                    let length = bytes.iter().map(|b| b.len() as u64).sum();
                                    if let Err(e) = write_batch(&file, &bytes, offset) {
                                        error = Some(e.to_string());
                                    }
                                    super::diagnostics::elapsed(started, "buffered_write", length);
                                    #[cfg(target_os = "linux")]
                                    if let Some(early) = early.as_ref().filter(|_| error.is_none())
                                    {
                                        early.arrived(offset, length);
                                    }
                                }
                                Message::Write(_, _) | Message::WriteBatch(_, _) => {}
                                Message::Barrier(reply) => {
                                    let _ = reply.send(error.clone().map_or(Ok(()), Err));
                                }
                            }
                            next = recv.try_recv().ok();
                        }
                        (recv, error)
                    })
                    .await;
                    let Ok((receiver, write_error)) = result else {
                        // Dropping the receiver reports failure to senders and
                        // any outstanding completion barriers.
                        return;
                    };
                    recv = receiver;
                    error = write_error;
                }
            });
            send
        })
    }
    /// Whether ranges are written in aligned blocks, with [`Self::blocks`].
    pub fn direct(&self) -> bool {
        self.direct.is_some()
    }
    /// Always write directly where that is possible.
    pub fn without_page_cache(mut self) -> Self {
        self.cache_room = 0;
        self
    }
    /// Begin a range whose data is arriving.
    pub fn blocks(&self) -> Blocks<'_> {
        if self.cache_room > 0 {
            self.load.ranges.fetch_add(1, Relaxed);
        }
        Blocks {
            writer: self,
            kept: 0..0,
        }
    }
    pub async fn write(&self, bytes: bytes::Bytes, offset: u64) -> Result<()> {
        self.sender()
            .send(Message::Write(bytes, offset))
            .await
            .context("S3 destination writer stopped")
    }
    pub async fn write_batch(&self, mut bytes: Vec<bytes::Bytes>, offset: u64) -> Result<()> {
        if bytes.len() == 1 {
            return self.write(bytes.pop().unwrap(), offset).await;
        }
        self.sender()
            .send(Message::WriteBatch(bytes, offset))
            .await
            .context("S3 destination writer stopped")
    }
    /// Drain buffered writes already submitted to this writer without
    /// truncating a direct-I/O file to its final length.
    pub async fn flush(&self) -> Result<()> {
        // No queue means no buffered write was submitted. In particular,
        // direct writes never need an idle blocking receiver of their own.
        if let Some(send) = self.send.get() {
            let (reply, done) = oneshot::channel();
            send.send(Message::Barrier(reply))
                .await
                .context("S3 destination writer stopped")?;
            done.await
                .context("S3 destination writer failed")?
                .map_err(anyhow::Error::msg)?;
        }
        Ok(())
    }
    pub async fn finish(&self) -> Result<()> {
        self.flush().await?;
        #[cfg(target_os = "linux")]
        if let Some(writeback) = &self.writeback {
            // The disk may not have been asked for anything of a medium file.
            if self.direct.is_some() || writeback.task.lock().unwrap().is_some() {
                writeback.stop(&self.file).await?;
            }
        }
        if self.direct.is_some() {
            self.file.set_len(self.size)?;
        }
        Ok(())
    }
}

/// Asks the disk for a medium file while it still arrives. By itself, Linux
/// starts once a tenth of memory is unwritten, and holds writers up from 15%
/// on. So a slow disk would have nothing to do at first, and the copy would
/// wait for it later. From then on, it is left to Linux, which writes whole
/// files one after the other. That is easier for a spinning disk.
#[cfg(target_os = "linux")]
#[derive(Clone)]
struct Early {
    progress: Arc<Progress>,
    writeback: Arc<Writeback>,
    load: &'static EarlyLoad,
    /// A tenth of the available memory.
    tenth: u64,
    file: Arc<File>,
    size: u64,
    part_size: u64,
}
#[cfg(target_os = "linux")]
impl Early {
    /// These bytes of the file are in the page cache now.
    fn arrived(&self, offset: u64, length: u64) {
        let now = Instant::now();
        let wanted = self.load.arrived(now, length, self.tenth, busy(now));
        // No copy has to wait for so little.
        let wanted = wanted && self.progress.bytes_left() > self.tenth;
        let (mut start, end) = (offset, offset + length);
        while start < end {
            let part = start - start % self.part_size;
            let first = start - (start - part) % PIECE;
            let last = (first + PIECE).min(part + self.part_size).min(self.size);
            // With its end, all of a piece has arrived.
            if wanted && last <= end && last - first >= SMALL {
                self.writeback
                    .start(&self.file, Load::Early(self.load), first..last);
            }
            start = last;
        }
    }
}

/// Finds out whether the disk keeps up with all medium files that arrive. Then
/// it often has nothing to do, and asking for them only costs processor time.
#[cfg(target_os = "linux")]
struct EarlyLoad(std::sync::Mutex<EarlyState>);
#[cfg(target_os = "linux")]
static EARLY_LOAD: EarlyLoad = EarlyLoad::new();
#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
struct EarlyState {
    last: Option<Instant>,
    /// Bytes that arrived, without those that the disk wrote when asked.
    unwritten: u64,
    /// Since when the disk is asked, and how long it had been busy by then.
    asked: Option<(Instant, Duration)>,
    /// Until when it is not asked any more, and for how long the next time.
    rest: Option<Instant>,
    wait: Duration,
}
#[cfg(target_os = "linux")]
impl EarlyLoad {
    /// Long enough to see past what some slow disks take at first.
    const WINDOW: Duration = Duration::from_millis(200);
    const NEW: EarlyState = EarlyState {
        last: None,
        unwritten: 0,
        asked: None,
        rest: None,
        wait: Duration::from_secs(1),
    };
    const fn new() -> Self {
        Self(std::sync::Mutex::new(Self::NEW))
    }
    fn state(&self) -> std::sync::MutexGuard<'_, EarlyState> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// Whether to ask for what arrives now. Linux starts by itself once a
    /// `tenth` of memory is unwritten, and the disk was `busy` for so long.
    fn arrived(&self, now: Instant, bytes: u64, tenth: u64, busy: Duration) -> bool {
        let state = &mut *self.state();
        let passed = |since: Instant| now.saturating_duration_since(since);
        // After a pause, the next files can come over another network. But the
        // disk can also have stood still, with as much unwritten as before.
        if state
            .last
            .is_some_and(|last| passed(last) > DiskLoad::PAUSE)
        {
            let unwritten = state.unwritten;
            *state = EarlyState {
                unwritten,
                ..Self::NEW
            };
        }
        state.last = Some(now);
        state.unwritten += bytes;
        if state.rest.is_some_and(|until| now >= until) {
            (state.rest, state.asked) = (None, None);
        }
        if let Some((since, before)) = state.asked.filter(|_| state.rest.is_none()) {
            let (passed, busy) = (passed(since), busy.saturating_sub(before));
            if passed >= Self::WINDOW && busy < passed.mul_f64(0.7) {
                state.rest = Some(now + state.wait);
                state.wait = (2 * state.wait).min(Duration::from_secs(10));
            }
        }
        state.rest.is_none() && state.unwritten < tenth
    }
    fn asked(&self, now: Instant, busy: Duration) {
        self.state().asked.get_or_insert((now, busy));
    }
    fn written(&self, bytes: u64) {
        let mut state = self.state();
        state.unwritten = state.unwritten.saturating_sub(bytes);
    }
}

/// Writes one range of a file, until this is dropped. Blocks go through the
/// page cache where that is faster and the rest of the copy fits there. Then
/// nothing has to wait for the disk: the network alone sets the pace, and a
/// program that opens the file next finds its data in memory. Otherwise they
/// are written directly, which takes the least processor time and keeps a long
/// copy from filling memory with unwritten data.
pub(super) struct Blocks<'a> {
    writer: &'a Writer,
    /// Where the last blocks start and end, if they are in the page cache and
    /// the disk was not asked for them yet.
    kept: std::ops::Range<u64>,
}
impl Blocks<'_> {
    /// Write the next block, with `left` bytes of the copy not finished, and
    /// return its buffer.
    pub async fn write(
        &mut self,
        buffer: Aligned,
        offset: u64,
        length: usize,
        left: u64,
    ) -> Result<Aligned> {
        let writer = self.writer;
        let load = writer.load;
        let fits = writer.cache_room > 0 && left <= writer.cache_room;
        let (cached, turn, asked) = loop {
            let cached = fits && load.cached();
            let asked = Instant::now();
            let turn = match cached {
                true => Some(CACHED_WRITES.acquire().await?),
                false if fits => Some(DIRECT_WRITES.acquire().await?),
                false => None,
            };
            // The copy can have changed over during that wait.
            if !fits || cached == load.cached() {
                break (cached, turn, asked);
            }
        };
        if !cached {
            // No more blocks will join those that are kept.
            self.write_back();
        }
        let file = match cached {
            true => writer.file.clone(),
            false => writer.direct.clone().context("no direct file")?,
        };
        let buffer = tokio::task::spawn_blocking(move || {
            let _turn = turn;
            let bytes = length as u64;
            let started = super::diagnostics::start();
            file.write_all_at(&buffer.bytes()[..length], offset)?;
            let now = Instant::now();
            if cached {
                super::diagnostics::elapsed(started, "buffered_write", bytes);
                load.count(now, bytes, Done::Arrived);
            } else {
                super::diagnostics::elapsed(started, "direct_write", bytes);
                if fits {
                    load.count(now, bytes, Done::Direct(now - asked));
                }
            }
            Ok::<_, anyhow::Error>(buffer)
        })
        .await??;
        if cached {
            self.keep(offset..offset + length as u64);
        }
        Ok(buffer)
    }
    /// Ask the disk for a block at once if it has nothing better to do, and
    /// otherwise for several together. That is easier for a spinning disk.
    fn keep(&mut self, block: std::ops::Range<u64>) {
        if self.kept.end != block.start {
            self.write_back();
            self.kept.start = block.start;
        }
        self.kept.end = block.end;
        if self.kept.end - self.kept.start >= PIECE || PIECES.available_permits() > 0 {
            self.write_back();
        }
    }
    fn write_back(&mut self) {
        let kept = std::mem::take(&mut self.kept);
        #[cfg(target_os = "linux")]
        if let Some(writeback) = self.writer.writeback.as_ref().filter(|_| !kept.is_empty()) {
            writeback.start(&self.writer.file, Load::Blocks(self.writer.load), kept);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = kept;
    }
}
impl Drop for Blocks<'_> {
    fn drop(&mut self) {
        if self.writer.cache_room > 0 {
            self.writer.load.ranges.fetch_sub(1, Relaxed);
        }
        self.write_back();
    }
}

/// Enough of 1 MiB each to keep a fast disk busy. The first write to the page
/// cache of a file has to wait for all direct writes under way, so once a copy
/// can go over to it, a slow disk may not have many of them.
static DIRECT_WRITES: Semaphore = Semaphore::const_new(16);
/// More threads than one get more past Linux when it slows writers down, and
/// many only compete for the lock of the file.
static CACHED_WRITES: Semaphore = Semaphore::const_new(4);
/// What the disk is asked for at a time, for all downloads together. That
/// keeps a disk busy without holding up the end of a copy.
static PIECES: Semaphore = Semaphore::const_new(AT_A_TIME);
const AT_A_TIME: usize = 2;
const PIECE: u64 = 4 << 20;
/// Anything smaller is not worth asking for early.
#[cfg(target_os = "linux")]
const SMALL: u64 = 1 << 20;

/// Finds out whether data gets away faster through the page cache or directly
/// to the disk. All large downloads of a process count together, from when the
/// rest of the copy fits in the page cache.
///
/// They begin with the page cache. While data goes there, the disk is asked for
/// it at once, and the time that it takes tells how much it could take. If that
/// is clearly more than arrives, the page cache only costs processor time.
/// While data is written directly, the page cache may be faster if many of the
/// ranges wait for the disk. Trying it shows whether it is. To begin the other
/// way would take longer: before the first write to the page cache of a file,
/// all direct writes under way have to end.
pub(super) struct DiskLoad {
    cached: AtomicBool,
    /// Ranges under way that can go either way.
    ranges: AtomicU32,
    window: std::sync::Mutex<Window>,
    /// Nothing that happens changes the way.
    #[cfg(test)]
    settled: bool,
}
static DISK_LOAD: DiskLoad = DiskLoad::new();

/// What happened to some bytes.
#[derive(Clone, Copy)]
enum Done {
    Arrived,
    /// The disk took them from the page cache. It would have needed this time
    /// if it had done nothing else.
    #[cfg(any(target_os = "linux", test))]
    Piece(Duration),
    /// They were written directly in this time, waiting for a turn included.
    Direct(Duration),
}

/// What happened since the first write of a short time, and before that.
#[derive(Clone, Copy)]
struct Window {
    began: Option<Instant>,
    last: Option<Instant>,
    /// Bytes that arrived in the page cache or, while it is not used, that the
    /// disk took directly.
    bytes: u64,
    /// How long the direct writes took, summed up.
    took: Duration,
    /// How many seconds a piece took lately for a byte.
    pace: f64,
    /// The most that arrived in the page cache lately, in bytes a second. Less
    /// arrives while Linux holds writers up.
    most: f64,
    /// Until when direct writes count as much slower than that.
    slower: Option<Instant>,
    /// When to try the page cache again, and how long to wait the next time.
    again: Option<Instant>,
    wait: Duration,
}

impl DiskLoad {
    /// Long enough to see past the bursts in which ranges fill their blocks,
    /// what some slow disks take at first, and most short pauses of a disk.
    const WINDOW: Duration = Duration::from_millis(100);
    /// After a pause, the next files can come over another network.
    const PAUSE: Duration = Duration::from_secs(1);

    const fn new() -> Self {
        Self {
            cached: AtomicBool::new(true),
            ranges: AtomicU32::new(0),
            window: std::sync::Mutex::new(Window::NEW),
            #[cfg(test)]
            settled: false,
        }
    }
    fn cached(&self) -> bool {
        self.cached.load(Relaxed)
    }
    /// Have the disk take a piece of the page cache.
    #[cfg(target_os = "linux")]
    fn write_out(&self, file: &File, piece: std::ops::Range<u64>) -> std::io::Result<()> {
        let bytes = piece.end - piece.start;
        let (ended, took) = write_piece(file, piece)?;
        // No disk is that fast. Linux had written it before.
        if took.as_secs_f64() > bytes as f64 / 40e9 {
            self.count(ended, bytes, Done::Piece(took));
        }
        Ok(())
    }
    fn count(&self, now: Instant, bytes: u64, done: Done) {
        #[cfg(test)]
        if self.settled {
            return;
        }
        let mut window = self.window.lock().unwrap_or_else(|e| e.into_inner());
        let window = &mut *window;
        let paused = |last: Instant| now.saturating_duration_since(last) > Self::PAUSE;
        if window.last.replace(now).is_some_and(paused) {
            *window = Window::NEW;
            window.last = Some(now);
            self.cached.store(true, Relaxed);
        }
        let cached = self.cached();
        match done {
            Done::Arrived if cached => window.bytes += bytes,
            #[cfg(any(target_os = "linux", test))]
            Done::Piece(took) if cached => window.piece(bytes, took),
            Done::Direct(took) if !cached => {
                window.bytes += bytes;
                window.took += took;
            }
            // It began before the last change, and tells about the other way.
            _ => return,
        }
        if window.bytes == 0 {
            return;
        }
        let passed = now.saturating_duration_since(*window.began.get_or_insert(now));
        if passed < Self::WINDOW {
            return;
        }
        // With twice as many as may write at a time, enough tell.
        let ranges = self.ranges.load(Relaxed).clamp(1, 32);
        let next = window.decide(now, passed.as_secs_f64(), cached, ranges);
        if next != cached {
            self.cached.store(next, Relaxed);
            super::diagnostics::record(serde_json::json!({
                "phase": "download_page_cache", "used": next, "bytes": window.bytes,
                "window_s": passed.as_secs_f64(), "disk_bytes_s": 1.0 / window.pace,
                "direct_s": window.took.as_secs_f64(),
            }));
            window.pace = f64::INFINITY;
        }
        *window = Window {
            began: None,
            bytes: 0,
            took: Duration::ZERO,
            ..*window
        };
    }
}
/// The pieces that the disk has now, for how long it has had any, and for how
/// long two at once.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
struct Pieces {
    number: i32,
    changed: Option<Instant>,
    any: Duration,
    two: Duration,
}
#[cfg(target_os = "linux")]
static ON_DISK: std::sync::Mutex<Pieces> = std::sync::Mutex::new(Pieces::NONE);
/// For how long the disk had any piece until now.
#[cfg(target_os = "linux")]
fn busy(now: Instant) -> Duration {
    let mut pieces = *ON_DISK.lock().unwrap_or_else(|e| e.into_inner());
    pieces.change(now, 0);
    pieces.any
}
#[cfg(target_os = "linux")]
impl Pieces {
    const NONE: Self = Self {
        number: 0,
        changed: None,
        any: Duration::ZERO,
        two: Duration::ZERO,
    };
    fn change(&mut self, now: Instant, by: i32) -> (Instant, Duration) {
        let passed = self
            .changed
            .replace(now)
            .map(|changed| now.saturating_duration_since(changed));
        for (more_than, time) in [(0, &mut self.any), (1, &mut self.two)] {
            *time += passed
                .filter(|_| self.number > more_than)
                .unwrap_or_default();
        }
        self.number += by;
        (now, self.two)
    }
}
/// Write a piece of the page cache to the disk. Returns when that ended, and how
/// long it would have taken if the disk had done nothing else.
#[cfg(target_os = "linux")]
fn write_piece(file: &File, piece: std::ops::Range<u64>) -> std::io::Result<(Instant, Duration)> {
    let change = |by| {
        let mut pieces = ON_DISK.lock().unwrap_or_else(|e| e.into_inner());
        pieces.change(Instant::now(), by)
    };
    let (began, two_before) = change(1);
    let took = disk_time(|| crate::fsops::write_out(file, piece.start, piece.end - piece.start));
    let (ended, two_after) = change(-1);
    // Of the time in which the disk had two pieces, half counts for each.
    let two = (two_after - two_before).as_secs_f64();
    let two = two / (ended - began).as_secs_f64().max(1e-9);
    Ok((ended, took?.mul_f64(1.0 - two / 2.0)))
}
impl Window {
    const NEW: Self = Self {
        began: None,
        last: None,
        bytes: 0,
        took: Duration::ZERO,
        pace: f64::INFINITY,
        most: 0.0,
        slower: None,
        again: None,
        wait: Duration::from_millis(400),
    };
    #[cfg(any(target_os = "linux", test))]
    fn piece(&mut self, bytes: u64, took: Duration) {
        let pace = took.as_secs_f64() / bytes as f64;
        // The last few pieces count, which tell more than a first burst.
        let weight = (bytes as f64 / 16e6).min(1.0);
        self.pace = match self.pace {
            f64::INFINITY => pace,
            before => before + weight * (pace - before),
        };
    }
    /// Whether to use the page cache next. Neither way is tried again soon after
    /// it proved no faster, or two that are equally fast would alternate.
    fn decide(&mut self, now: Instant, seconds: f64, cached: bool, ranges: u32) -> bool {
        const LONG: Duration = Duration::from_secs(10);
        let (rate, writes) = (
            self.bytes as f64 / seconds,
            self.took.as_secs_f64() / seconds,
        );
        // Later, the network can bring less.
        self.most *= 0.98;
        if cached {
            self.most = self.most.max(rate);
            let could = 1.0 / self.pace;
            if could < 1.3 * self.most || self.slower.is_some_and(|until| now < until) {
                return true;
            }
            self.again = Some(now + self.wait);
            self.wait = (self.wait * 2).min(LONG);
            return false;
        }
        if writes < 0.5 * f64::from(ranges) {
            return false;
        }
        if rate < 0.8 * self.most {
            self.slower = Some(now + LONG);
            return true;
        }
        self.again.is_none_or(|again| now >= again)
    }
}

/// Writes what is in the page cache of a file to the disk, which would
/// otherwise idle until Linux decides to start. A download does not wait for
/// more than the pieces in progress when it ends, and leaves the rest to Linux.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct Writeback {
    task: std::sync::Mutex<Option<WritebackTask>>,
    /// Set, or dropped with this, to write no more.
    stopped: watch::Sender<bool>,
}
/// For what a piece is written.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
enum Load {
    Blocks(&'static DiskLoad),
    Early(&'static EarlyLoad),
}
#[cfg(target_os = "linux")]
impl Load {
    fn write_out(self, file: &File, piece: std::ops::Range<u64>) -> std::io::Result<()> {
        match self {
            Self::Blocks(load) => load.write_out(file, piece),
            Self::Early(load) => {
                let bytes = piece.end - piece.start;
                write_piece(file, piece).map(|_| load.written(bytes))
            }
        }
    }
}
#[cfg(target_os = "linux")]
struct Piece {
    range: std::ops::Range<u64>,
    turn: Option<Turn>,
}
/// One of [`PIECES`].
#[cfg(target_os = "linux")]
struct Turn {
    _permit: SemaphorePermit<'static>,
}
#[cfg(target_os = "linux")]
struct WritebackTask {
    pieces: mpsc::UnboundedSender<Piece>,
    done: tokio::task::JoinHandle<std::io::Result<()>>,
}
#[cfg(target_os = "linux")]
impl Writeback {
    fn start(&self, file: &Arc<File>, load: Load, range: std::ops::Range<u64>) {
        let mut task = self.task.lock().unwrap();
        // A range can still be dropped when the download has ended or, with the
        // runtime, when all of them have.
        let runtime = tokio::runtime::Handle::try_current();
        let Some(runtime) = runtime.ok().filter(|_| !*self.stopped.borrow()) else {
            return;
        };
        let task = task.get_or_insert_with(|| {
            let (pieces, queue) = mpsc::unbounded_channel();
            let stopped = self.stopped.subscribe();
            let done = runtime.spawn(Self::run(file.clone(), load, queue, stopped));
            WritebackTask { pieces, done }
        });
        let mut turn = None;
        if let Load::Early(load) = load {
            let now = Instant::now();
            load.asked(now, busy(now));
            // A file can end with this piece. Without a turn, it is dropped then.
            turn = PIECES.try_acquire().ok().map(|_permit| Turn { _permit });
        }
        // The task has ended only after an error, which `stop` returns.
        let _ = task.pieces.send(Piece { range, turn });
    }
    async fn run(
        file: Arc<File>,
        load: Load,
        pieces: mpsc::UnboundedReceiver<Piece>,
        stopped: watch::Receiver<bool>,
    ) -> std::io::Result<()> {
        use futures_util::{stream, StreamExt, TryStreamExt};
        let pieces = stream::unfold(pieces, |mut pieces| async {
            pieces.recv().await.map(|piece| (piece, pieces))
        });
        let write = |piece: Piece| {
            let (file, mut stopped) = (file.clone(), stopped.clone());
            async move {
                let turn = match piece.turn {
                    Some(turn) => turn,
                    None => tokio::select! {
                        biased;
                        _ = stopped.wait_for(|stopped| *stopped) => return Ok(()),
                        turn = PIECES.acquire() => Turn {
                            _permit: turn.expect("never closed"),
                        },
                    },
                };
                tokio::task::spawn_blocking(move || {
                    let _turn = turn;
                    load.write_out(&file, piece.range)
                })
                .await?
            }
        };
        // Without a limit here: a piece that has its turn may not wait behind
        // others that wait for theirs.
        pieces
            .map(write)
            .buffer_unordered(usize::MAX)
            .try_collect()
            .await
    }
    /// Fails with any disk error met so far, here or by Linux itself.
    async fn stop(&self, file: &Arc<File>) -> Result<()> {
        self.stopped.send_replace(true);
        let task = self.task.lock().unwrap().take();
        let mut written = Ok(());
        if let Some(WritebackTask { pieces, done }) = task {
            drop(pieces);
            written = done.await?;
        }
        let file = file.clone();
        let checked = move || crate::fsops::check_written(&file);
        written
            .and(tokio::task::spawn_blocking(checked).await?)
            .context("write S3 destination to disk")
    }
}

/// How long a write took, without the time in which this thread ran or waited
/// for a processor. That can be most of it on a busy machine.
#[cfg(target_os = "linux")]
fn disk_time(write: impl FnOnce() -> std::io::Result<()>) -> std::io::Result<Duration> {
    let processor = || {
        let times = std::fs::read_to_string("/proc/thread-self/schedstat").unwrap_or_default();
        let nanoseconds = times.split(' ').take(2).flat_map(str::parse::<u64>);
        Duration::from_nanos(nanoseconds.sum())
    };
    let (before, started) = (processor(), Instant::now());
    write()?;
    let took = started.elapsed();
    Ok(took.saturating_sub(processor().saturating_sub(before)))
}

/// Write a sequence of chunks to `file` starting at offset 0, in batches of
/// at most 16 slices (the POSIX minimum `IOV_MAX`).
pub(super) fn write_chunks(file: &File, chunks: &[bytes::Bytes]) -> std::io::Result<()> {
    let mut offset = 0u64;
    for group in chunks.chunks(16) {
        let len: u64 = group.iter().map(|chunk| chunk.len() as u64).sum();
        if len == 0 {
            continue;
        }
        write_batch(file, group, offset)?;
        offset += len;
    }
    Ok(())
}

// Each batch contains at most 16 slices, the POSIX minimum IOV_MAX.
fn write_batch(file: &File, bytes: &[bytes::Bytes], offset: u64) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    if let [bytes] = bytes {
        return file.write_all_at(bytes, offset);
    }
    write_batch_with(bytes, offset, |vectors, offset| {
        // The slices stay alive for this call; pwritev only reads their data.
        let result = unsafe {
            libc::pwritev(
                file.as_raw_fd(),
                vectors.as_ptr(),
                vectors.len() as i32,
                offset,
            )
        };
        if result < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(result as usize)
        }
    })
}

fn write_batch_with(
    bytes: &[bytes::Bytes],
    mut offset: u64,
    mut write: impl FnMut(&[libc::iovec], libc::off_t) -> std::io::Result<usize>,
) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    assert!(bytes.len() <= 16);
    let mut index = 0;
    let mut consumed = 0;
    while index < bytes.len() {
        if consumed == bytes[index].len() {
            index += 1;
            consumed = 0;
            continue;
        }
        let mut vectors = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        }; 16];
        for (i, bytes) in bytes[index..].iter().enumerate() {
            let start = if i == 0 { consumed } else { 0 };
            vectors[i] = libc::iovec {
                iov_base: bytes[start..].as_ptr().cast_mut().cast(),
                iov_len: bytes.len() - start,
            };
        }
        let position = libc::off_t::try_from(offset)
            .map_err(|_| Error::new(ErrorKind::InvalidInput, "S3 write offset is too large"))?;
        let written = match write(&vectors[..bytes.len() - index], position) {
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            result => result?,
        };
        if written == 0 {
            return Err(Error::new(
                ErrorKind::WriteZero,
                "S3 vectored write returned zero",
            ));
        }
        offset += written as u64;
        consumed += written;
        while index < bytes.len() && consumed >= bytes[index].len() {
            consumed -= bytes[index].len();
            index += 1;
        }
    }
    Ok(())
}

pub(super) fn page() -> u64 {
    #[cfg(target_os = "linux")]
    return crate::fsops::page_size();
    #[cfg(not(target_os = "linux"))]
    4096
}

pub(super) fn allocate(file: &File, size: u64) -> Result<()> {
    file.set_len(size)?;
    #[cfg(target_os = "linux")]
    if size > 0 && !crate::fsops::uses_btrfs_compression(file) {
        use std::os::fd::AsRawFd;
        let length = libc::off_t::try_from(size).context("S3 destination is too large")?;
        if unsafe { libc::fallocate(file.as_raw_fd(), 0, 0, length) } != 0 {
            let error = std::io::Error::last_os_error();
            if !matches!(
                error.raw_os_error(),
                Some(libc::EOPNOTSUPP | libc::ENOSYS | libc::EINVAL)
            ) {
                return Err(error).context("allocate S3 destination");
            }
        }
    }
    Ok(())
}

/// Half of the available memory. By default Linux slows writers down once 15 to
/// 20% is unwritten, and the disk takes some of it meanwhile. More would only
/// wait for the disk, and take more processor time than direct writes.
#[cfg(target_os = "linux")]
fn cache_room() -> u64 {
    crate::resources::Capacity::available_memory().unwrap_or(0) / 2
}

// Direct writes are used only when the filesystem explicitly advertises an
// alignment this implementation supports. Other filesystems keep queued writes.
fn direct_file(file: &File, size: u64) -> Result<Option<File>> {
    #[cfg(target_os = "linux")]
    if size >= 256 * 1024 * 1024 {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let alignment = crate::sys::direct_io_supported(file);
        let reported = alignment.is_some();
        if alignment == Some(false) {
            return Ok(None);
        }
        if !reported {
            // Linux before 6.1 lacks STATX_DIOALIGN. Restrict the probe to the
            // two filesystems exercised by this implementation, on our new file.
            if !crate::fsops::file_system_of(file)
                .is_ok_and(|file_system| file_system.facts().direct_io_tested)
            {
                return Ok(None);
            }
        }
        let output = match std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_DIRECT)
            .open(crate::sys::proc_fd_path(file))
        {
            Ok(file) => file,
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::EOPNOTSUPP | libc::EINVAL | libc::ENOENT)
                ) =>
            {
                return Ok(None)
            }
            Err(e) => return Err(e).context("open direct S3 destination"),
        };
        let a = file.metadata()?;
        let b = output.metadata()?;
        anyhow::ensure!(
            (a.dev(), a.ino()) == (b.dev(), b.ino()),
            "direct destination identity differs"
        );
        if !reported && !probe_alignment(file, &output)? {
            return Ok(None);
        }
        return Ok(Some(output));
    }
    let _ = (file, size);
    Ok(None)
}

// Probes whether an aligned direct write succeeds by writing the file's first
// block back unchanged: a resumed download has already copied the parts an
// earlier run downloaded into the file, and none of them is written again.
#[cfg(target_os = "linux")]
fn probe_alignment(file: &File, output: &File) -> Result<bool> {
    let length = file.metadata()?.len();
    let mut block = Aligned::new(4096)?;
    let held = length.min(4096) as usize;
    file.read_exact_at(&mut block.bytes_mut()[..held], 0)
        .context("read direct S3 destination")?;
    if let Err(e) = output.write_all_at(block.bytes(), 0) {
        if matches!(e.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP)) {
            return Ok(false);
        }
        return Err(e).context("probe direct S3 destination alignment");
    }
    if length < 4096 {
        output.set_len(length)?;
    }
    Ok(true)
}

pub(super) const DIRECT_CHUNK: usize = 1024 * 1024;

/// Idle 1 MiB direct-I/O buffers kept for reuse: one per request at the default
/// ceiling of 256 requests in flight. Idle buffers were all in use at once at
/// some point, so the cap only limits what a burst above it leaves behind.
static DIRECT_POOL: AlignedPool = AlignedPool::new(256);

struct RawAligned {
    pointer: std::ptr::NonNull<u8>,
    size: usize,
}
// Sole owner; mutable access requires &mut, and no references escape that borrow.
unsafe impl Send for RawAligned {}
impl RawAligned {
    fn new(size: usize) -> Result<Self> {
        let mut pointer = std::ptr::null_mut();
        let rc = unsafe { libc::posix_memalign(&mut pointer, 4096, size) };
        anyhow::ensure!(rc == 0, "aligned download buffer allocation failed: {rc}");
        let pointer = std::ptr::NonNull::new(pointer.cast()).context("null download buffer")?;
        // Initialize newly allocated memory so `&mut [u8]` borrows stay valid.
        unsafe { std::ptr::write_bytes(pointer.as_ptr(), 0, size) };
        Ok(Self { pointer, size })
    }
}
impl Drop for RawAligned {
    fn drop(&mut self) {
        unsafe { libc::free(self.pointer.as_ptr().cast()) };
    }
}

struct AlignedPool {
    idle: std::sync::Mutex<Vec<RawAligned>>,
    max_idle: usize,
}
impl AlignedPool {
    const fn new(max_idle: usize) -> Self {
        Self {
            idle: std::sync::Mutex::new(Vec::new()),
            max_idle,
        }
    }
    fn idle(&self) -> std::sync::MutexGuard<'_, Vec<RawAligned>> {
        // A buffer holds no invariant a panic could break.
        self.idle.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn take(&'static self) -> Result<Aligned> {
        // A scrutinee's guard would live through the match: release the lock
        // before allocating and zeroing a new buffer.
        let popped = self.idle().pop();
        let raw = match popped {
            Some(raw) => raw,
            None => RawAligned::new(DIRECT_CHUNK)?,
        };
        Ok(Aligned {
            raw: Some(raw),
            pool: Some(self),
        })
    }
}

pub(super) struct Aligned {
    raw: Option<RawAligned>,
    pool: Option<&'static AlignedPool>,
}
impl Aligned {
    #[cfg(any(target_os = "linux", test))]
    pub fn new(size: usize) -> Result<Self> {
        Ok(Self {
            raw: Some(RawAligned::new(size)?),
            pool: None,
        })
    }
    /// Take a 1 MiB 4096-byte-aligned buffer from the process-wide pool.
    ///
    /// Newly allocated buffers are zero-filled; reused buffers stay initialized
    /// but may retain bytes from earlier downloads, so callers must overwrite
    /// or zero every byte they write (including trailing partial-block padding).
    pub fn pooled() -> Result<Self> {
        DIRECT_POOL.take()
    }
    pub fn bytes(&self) -> &[u8] {
        let raw = self.raw.as_ref().expect("aligned buffer dropped");
        unsafe { std::slice::from_raw_parts(raw.pointer.as_ptr(), raw.size) }
    }
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        let raw = self.raw.as_mut().expect("aligned buffer dropped");
        unsafe { std::slice::from_raw_parts_mut(raw.pointer.as_ptr(), raw.size) }
    }
}
impl Drop for Aligned {
    fn drop(&mut self) {
        if let Some(pool) = self.pool {
            let mut idle = pool.idle();
            if idle.len() < pool.max_idle {
                if let Some(raw) = self.raw.take() {
                    debug_assert_eq!(raw.size, DIRECT_CHUNK);
                    idle.push(raw);
                }
            }
            // Drop the lock before any overflow `self.raw` is freed.
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    #[test]
    fn the_alignment_probe_leaves_the_file_as_it_was() {
        let dir = crate::test_support::tempdir().unwrap();
        for content in [
            (0..8192u32)
                .map(|i| (i % 251 + 1) as u8)
                .collect::<Vec<_>>(),
            b"abc".to_vec(),
            Vec::new(),
        ] {
            let path = dir.path().join("partial");
            std::fs::write(&path, &content).unwrap();
            let file = File::open(&path).unwrap();
            let output = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            assert!(probe_alignment(&file, &output).unwrap());
            assert!(std::fs::read(&path).unwrap() == content);
        }
    }
    #[test]
    fn a_download_waiting_for_data_does_not_occupy_the_only_blocking_worker() {
        let dir = crate::test_support::tempdir().unwrap();
        let idle_file = Arc::new(File::create(dir.path().join("idle")).unwrap());
        let active_path = dir.path().join("active");
        let active_file = Arc::new(File::create(&active_path).unwrap());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        let result = runtime.block_on(async {
            let idle = Writer::with_readback(idle_file, 4, true).unwrap();
            let active = Writer::with_readback(active_file, 4, true).unwrap();
            let copied = tokio::time::timeout(std::time::Duration::from_secs(1), async {
                // A flush before any data must also leave the worker available.
                idle.finish().await?;
                idle.write(bytes::Bytes::from_static(b"12"), 0).await?;
                idle.finish().await?;
                tokio::task::spawn_blocking(|| ()).await?;
                active.write(bytes::Bytes::from_static(b"ab"), 0).await?;
                active
                    .clone()
                    .write(bytes::Bytes::from_static(b"cd"), 2)
                    .await?;
                active.finish().await?;
                idle.write(bytes::Bytes::from_static(b"34"), 2).await?;
                idle.finish().await
            })
            .await;
            // Release queues even on failure, so runtime shutdown cannot hang.
            drop(active);
            drop(idle);
            copied
        });
        runtime.shutdown_timeout(std::time::Duration::from_secs(1));
        result
            .expect("an idle download starved the ready writer")
            .unwrap();
        assert_eq!(std::fs::read(active_path).unwrap(), b"abcd");
        assert_eq!(std::fs::read(dir.path().join("idle")).unwrap(), b"1234");
    }

    #[test]
    fn vectored_writes_preserve_offsets_across_short_and_interrupted_calls() {
        let chunks = [
            bytes::Bytes::from_static(b"abc"),
            bytes::Bytes::new(),
            bytes::Bytes::from_static(b"defgh"),
            bytes::Bytes::from_static(b"ij"),
        ];
        let mut output = vec![b'_'; 17];
        let mut calls = 0;
        let mut offsets = Vec::new();
        write_batch_with(&chunks, 4, |vectors, offset| {
            calls += 1;
            offsets.push(offset);
            if calls == 1 {
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            let available: Vec<u8> = vectors
                .iter()
                .flat_map(|v| unsafe {
                    // The helper supplies live slices from chunks.
                    std::slice::from_raw_parts(v.iov_base.cast::<u8>(), v.iov_len)
                })
                .copied()
                .collect();
            let length = available.len().min(if calls == 2 { 5 } else { 3 });
            let offset = offset as usize;
            output[offset..offset + length].copy_from_slice(&available[..length]);
            Ok(length)
        })
        .unwrap();
        assert_eq!(output, b"____abcdefghij___");
        assert_eq!(offsets, [4, 4, 9, 12]);
    }

    #[test]
    fn vectored_writes_report_zero_and_io_errors() {
        let bytes = [bytes::Bytes::from_static(b"data")];
        assert_eq!(
            write_batch_with(&bytes, 0, |_, _| Ok(0))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::WriteZero
        );
        assert_eq!(
            write_batch_with(
                &bytes,
                0,
                |_, _| Err(std::io::ErrorKind::StorageFull.into())
            )
            .unwrap_err()
            .kind(),
            std::io::ErrorKind::StorageFull
        );
        write_batch_with(&[], 0, |_, _| panic!("empty batch should not write")).unwrap();
    }

    #[tokio::test]
    async fn parallel_ranges_share_the_same_queue_budget_and_completion_barrier() {
        let dir = crate::test_support::tempdir().unwrap();
        for parallel in [false, true] {
            let path = dir.path().join("output");
            let file = Arc::new(File::create(&path).unwrap());
            let writer = Writer::with_readback(file, 1 << 20, true)
                .unwrap()
                .with_parallel_ranges(parallel);
            let batch = writer.batch_size();
            assert_eq!(batch, if parallel { 512 << 10 } else { 128 << 10 });
            assert_eq!(writer.sender().max_capacity() * batch, 1 << 20);
            let other = writer.clone();
            for index in (0..QUEUE_BYTES / batch).rev() {
                let bytes = bytes::Bytes::from(vec![index as u8; batch]);
                other.write(bytes, (index * batch) as u64).await.unwrap();
            }
            writer.finish().await.unwrap();
            let data = std::fs::read(path).unwrap();
            assert_eq!(data.len(), QUEUE_BYTES);
            for (index, chunk) in data.chunks(batch).enumerate() {
                assert!(chunk.iter().all(|&b| b == index as u8));
            }
        }
    }

    #[tokio::test]
    async fn blocks_use_the_page_cache_while_it_is_faster_and_the_rest_fits() {
        let dir = crate::test_support::tempdir().unwrap();
        let create = |name| Arc::new(File::create_new(dir.path().join(name)).unwrap());
        let writer = Writer::with_readback(create("cached"), 16384, false)
            .unwrap()
            .with_direct(create("direct"))
            .with_cache_room(100);
        let mut blocks = writer.blocks();
        let mut block = Aligned::new(4096).unwrap();
        let steps = [(101, true), (100, true), (100, false), (100, true)];
        for (index, (left, faster)) in steps.into_iter().enumerate() {
            writer.load.cached.store(faster, Relaxed);
            block.bytes_mut().fill(index as u8 + 1);
            let offset = 4096 * index as u64;
            block = blocks.write(block, offset, 4096, left).await.unwrap();
        }
        assert_eq!(writer.load.ranges.load(Relaxed), 1);
        drop(blocks);
        assert_eq!(writer.load.ranges.load(Relaxed), 0);
        writer.finish().await.unwrap();
        let read = |name| std::fs::read(dir.path().join(name)).unwrap();
        let blocks = |bytes: [u8; 4]| bytes.map(|byte| [byte; 4096]).concat();
        assert_eq!(read("direct"), blocks([1, 0, 3, 0])[..3 * 4096]);
        assert_eq!(read("cached"), blocks([0, 2, 0, 4]));
    }
    #[tokio::test]
    async fn a_block_that_waits_to_be_written_directly_follows_the_copy_to_the_page_cache() {
        let dir = crate::test_support::tempdir().unwrap();
        let create = |name| Arc::new(File::create_new(dir.path().join(name)).unwrap());
        let writer = Writer::with_readback(create("cached"), 8192, false)
            .unwrap()
            .with_direct(create("direct"))
            .with_cache_room(100);
        writer.load.cached.store(false, Relaxed);
        #[cfg(target_os = "linux")]
        let busy = PIECES.acquire_many(AT_A_TIME as u32).await.unwrap();
        let all = DIRECT_WRITES.available_permits() as u32;
        let others = DIRECT_WRITES.acquire_many(all).await.unwrap();
        let block = |byte| {
            let mut block = Aligned::new(4096).unwrap();
            block.bytes_mut().fill(byte);
            block
        };
        let mut blocks = writer.blocks();
        // A copy that cannot change over yet does not wait for others.
        blocks.write(block(1), 0, 4096, 101).await.unwrap();
        let mut waiting = Box::pin(blocks.write(block(2), 4096, 4096, 100));
        tokio::select! {
            biased;
            _ = &mut waiting => panic!("wrote more directly than allowed at a time"),
            () = std::future::ready(()) => {}
        }
        writer.load.cached.store(true, Relaxed);
        drop(others);
        waiting.await.unwrap();
        #[cfg(target_os = "linux")]
        {
            // The disk is not asked for the last blocks of a range until that
            // ends, if it is busy.
            let writeback = writer.writeback.as_ref().unwrap();
            let started = || writeback.task.lock().unwrap().is_some();
            assert!(!started());
            drop(busy);
            drop(blocks);
            assert!(started());
        }
        writer.finish().await.unwrap();
        let read = |name| std::fs::read(dir.path().join(name)).unwrap();
        assert_eq!(read("direct"), [1; 4096]);
        assert_eq!(read("cached"), [[0; 4096], [2; 4096]].concat());
    }
    /// It asks for each block while the disk has nothing else to do, and
    /// otherwise for the blocks of a range together.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_busy_disk_gets_larger_pieces() {
        const BLOCK: u64 = PIECE / 4;
        let dir = crate::test_support::tempdir().unwrap();
        let file = Arc::new(File::create(dir.path().join("output")).unwrap());
        let writer = Writer::with_readback(file.clone(), 1 << 30, false)
            .unwrap()
            .with_direct(file)
            .with_cache_room(u64::MAX);
        let mut blocks = writer.blocks();
        let mut keep = |block: u64| {
            blocks.keep(block * BLOCK..(block + 1) * BLOCK);
            (blocks.kept.start / BLOCK, blocks.kept.end / BLOCK)
        };
        assert_eq!(keep(0), (0, 0));
        let busy = PIECES.acquire_many(AT_A_TIME as u32).await.unwrap();
        assert_eq!([1, 2, 3].map(&mut keep), [(1, 2), (1, 3), (1, 4)]);
        assert_eq!(keep(4), (0, 0));
        // What a range starts over is a piece of its own.
        assert_eq!([8, 0].map(&mut keep), [(8, 9), (0, 1)]);
        drop(blocks);
        drop(busy);
        writer.finish().await.unwrap();
    }
    /// The disk is asked for each piece of a medium file once its end arrives,
    /// but not if the copy would not wait for it.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_slow_disk_gets_the_pieces_of_a_file_that_still_arrives() {
        const MIB: u64 = 1 << 20;
        static LOAD: EarlyLoad = EarlyLoad::new();
        let dir = crate::test_support::tempdir().unwrap();
        let file = Arc::new(File::create(dir.path().join("output")).unwrap());
        let (pieces, mut asked) = mpsc::unbounded_channel();
        let done = tokio::spawn(async { Ok(()) });
        let writeback = Writeback::default();
        *writeback.task.lock().unwrap() = Some(WritebackTask { pieces, done });
        let progress = Progress::new(false, false, None);
        // The last byte is not worth asking for by itself.
        let size = 12 * MIB + 1;
        let mut early = Early {
            progress: progress.clone(),
            writeback: Arc::new(writeback),
            load: &LOAD,
            tenth: 100 * MIB,
            file,
            size,
            part_size: 8 * MIB,
        };
        let mut asked_for = |early: &Early, offset: u64, end: u64| {
            early.arrived(offset, end - offset);
            let pieces = std::iter::from_fn(|| asked.try_recv().ok());
            let pieces = pieces.map(|piece| (piece.range.start / MIB, piece.range.end / MIB));
            pieces.collect::<Vec<_>>()
        };
        let mut arrived = |offset, end| asked_for(&early, offset, end);
        progress.bytes_total.store(u64::MAX, Relaxed);
        assert_eq!(arrived(0, 3 * MIB), []);
        assert_eq!(arrived(3 * MIB, 5 * MIB), [(0, 4)]);
        assert_eq!(arrived(5 * MIB, 7 * MIB), []);
        // Another part of the file, and what is left of both.
        assert_eq!(arrived(8 * MIB, 12 * MIB), [(8, 12)]);
        assert_eq!(arrived(7 * MIB, 8 * MIB), [(4, 8)]);
        assert_eq!(arrived(12 * MIB, size), []);
        progress.bytes_total.store(0, Relaxed);
        assert_eq!(arrived(0, size), [], "Linux writes the rest by itself");
        progress.bytes_total.store(u64::MAX, Relaxed);
        // No piece contains anything of two parts.
        early.part_size = 5 * MIB;
        assert_eq!(
            asked_for(&early, 0, 10 * MIB),
            [(0, 4), (4, 5), (5, 9), (9, 10)]
        );
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn a_disk_that_keeps_up_is_rarely_asked_for_medium_files() {
        const MB: u64 = 1_000_000;
        let (load, start) = (EarlyLoad::new(), Instant::now());
        let mut busy = Duration::ZERO;
        // 10 MB arrive every 10 ms, for which the disk is busy if it is asked.
        let mut arrives = |at: u64, tenth: u64, takes: u64| {
            let now = start + Duration::from_millis(at);
            let wanted = load.arrived(now, 10 * MB, tenth, busy);
            if wanted {
                load.asked(now, busy);
                busy += Duration::from_millis(takes);
            }
            wanted
        };
        let mut changes = |from: u64, to: u64, takes: u64| {
            let mut before = None;
            let times = (from / 10..to / 10).map(|at| at * 10);
            let changed = times.filter_map(|at| {
                let wanted = arrives(at, u64::MAX, takes);
                (before.replace(wanted) != Some(wanted)).then_some((at, wanted))
            });
            changed.collect::<Vec<_>>()
        };
        let rests = [
            (0, true),
            (200, false),
            (1200, true),
            (1400, false),
            (3400, true),
        ];
        assert_eq!(changes(0, 3500, 5), rests);
        assert_eq!(changes(3500, 4000, 5), [(3500, true), (3600, false)]);
        // After a pause it is asked again. Now the network is faster than it.
        assert_eq!(changes(5010, 7000, 10), [(5010, true)]);
        // Once enough is unwritten, Linux starts by itself.
        let unwritten = load.state().unwritten;
        assert!(arrives(7000, unwritten + 11 * MB, 10));
        assert!(!arrives(7010, unwritten + 11 * MB, 10));
        load.written(10 * MB);
        assert!(arrives(7020, unwritten + 21 * MB, 10));
    }
    /// What happens in a tenth of a second.
    #[derive(Clone, Copy)]
    enum Tenth {
        /// MB a second that arrive in the page cache, and MB a second that the
        /// disk can take.
        Cache(u64, u64),
        /// MB a second that the disk takes directly, and in how many writes at
        /// a time.
        Direct(u64, u64),
    }
    struct Disk {
        load: DiskLoad,
        now: Instant,
    }
    impl Disk {
        fn new(ranges: u32) -> Self {
            let (load, now) = (DiskLoad::new(), Instant::now());
            load.ranges.store(ranges, Relaxed);
            Self { load, now }
        }
        /// Whether the page cache is used next.
        fn after(&mut self, tenth: Tenth) -> bool {
            const TENTH: Duration = Duration::from_millis(100);
            // The first bytes begin it, and the first ones after it end it.
            for (passed, half) in [(1, 0), (50, 1), (49, 1), (1, 0)] {
                self.now += Duration::from_millis(passed);
                let count = |bytes, done| self.load.count(self.now, bytes, done);
                match tenth {
                    Tenth::Cache(arrives, takes) => {
                        count(1 + half * arrives * 50_000, Done::Arrived);
                        // It cannot write more than there is.
                        let bytes = half * arrives.min(takes) * 50_000;
                        if bytes > 0 {
                            let took = bytes as f64 / (takes * 1_000_000) as f64;
                            count(bytes, Done::Piece(Duration::from_secs_f64(took)));
                        }
                    }
                    Tenth::Direct(takes, at_a_time) => {
                        let took = TENTH / 2 * (half * at_a_time) as u32;
                        count(1 + half * takes * 50_000, Done::Direct(took));
                    }
                }
            }
            self.load.cached()
        }
    }
    use Tenth::{Cache, Direct};

    #[test]
    fn the_page_cache_is_used_where_data_gets_away_faster() {
        for (name, ranges, tenths) in [
            (
                "a slow disk, also while Linux holds the writers up",
                64,
                &[(Cache(1200, 500), true), (Cache(500, 500), true)][..],
            ),
            (
                "a fast disk, which never holds the ranges up",
                64,
                &[(Cache(1200, 3000), false), (Direct(2000, 10), false)],
            ),
            (
                // As when the network was slow at first, or the disk was
                // faster. After that, direct writes from before the change
                // tell nothing, nor does the speed that the disk seems to have.
                "a disk that turns out to be too slow",
                64,
                &[
                    (Cache(300, 500), false),
                    (Direct(100, 60), true),
                    (Direct(100, 60), true),
                    (Cache(1200, 5000), true),
                ],
            ),
            (
                "a disk that holds a few ranges up",
                4,
                &[
                    (Cache(300, 500), false),
                    (Direct(100, 1), false),
                    (Direct(100, 2), true),
                ],
            ),
        ] {
            let mut disk = Disk::new(ranges);
            for (n, &(tenth, cached)) in tenths.iter().enumerate() {
                assert_eq!(disk.after(tenth), cached, "{name}, {n}");
            }
        }
    }
    #[test]
    fn a_network_that_becomes_slower_makes_a_disk_fast_enough() {
        let mut disk = Disk::new(64);
        assert!(disk.after(Cache(2400, 2600)));
        let tenths = (1..).take_while(|_| disk.after(Cache(800, 2600))).count();
        assert!((5..20).contains(&tenths), "{tenths}");
        // After a pause, nothing is known any more.
        disk.now += Duration::from_secs(2);
        assert!(disk.after(Direct(800, 1)));
        assert!(disk.after(Cache(800, 900)));

        // What arrived at first is also forgotten while data is written
        // directly. So a disk that hesitates does not count as too slow.
        let mut disk = Disk::new(64);
        assert!(!disk.after(Cache(2400, 4000)));
        assert!((0..60).all(|_| !disk.after(Direct(800, 8))));
        assert!(disk.after(Direct(700, 40)));
        assert!(!disk.after(Cache(800, 4000)));
    }
    /// Two pieces at once take longer than one after the other would.
    #[cfg(target_os = "linux")]
    #[test]
    fn it_is_known_how_long_the_disk_had_two_pieces() {
        let (start, mut pieces) = (Instant::now(), Pieces::NONE);
        let changes = [
            (0, 1),
            (10, 1),
            (40, -1),
            (60, 1),
            (65, -1),
            (90, -1),
            (99, 0),
        ];
        let two = changes.map(|(at, by)| {
            let (_, two) = pieces.change(start + Duration::from_millis(at), by);
            two.as_millis()
        });
        assert_eq!(two, [0, 0, 30, 30, 35, 35, 35]);
        assert_eq!(pieces.any.as_millis(), 90);
    }
    /// It tries again soon at first, and then less and less often, also if both
    /// are about as fast.
    #[test]
    fn a_page_cache_that_was_no_faster_is_rarely_tried_again() {
        for direct in [900, 1100, 1400] {
            let mut disk = Disk::new(64);
            let mut tried = Vec::new();
            for tenth in 0..64 {
                if disk.load.cached() {
                    tried.push(tenth);
                    disk.after(Cache(1000, 1400));
                } else {
                    disk.after(Direct(direct, 60));
                }
            }
            assert_eq!(tried, [0, 5, 14, 31], "{direct}");
        }
    }
    /// Also one that is only met after the download has asked to stop.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_disk_error_behind_a_download_fails_it() {
        let dir = crate::test_support::tempdir().unwrap();
        for (result, late) in [
            (Err(libc::EIO), false),
            (Err(libc::EIO), true),
            (Ok(()), true),
        ] {
            let file = Arc::new(File::create(dir.path().join("output")).unwrap());
            let writer = Writer::with_readback(file.clone(), 4, false)
                .unwrap()
                .with_direct(file);
            let (pieces, _) = mpsc::unbounded_channel();
            let mut stopped = writer.writeback.as_ref().unwrap().stopped.subscribe();
            let done = tokio::spawn(async move {
                if late {
                    stopped.wait_for(|stopped| *stopped).await.unwrap();
                }
                result.map_err(std::io::Error::from_raw_os_error)
            });
            *writer.writeback.as_ref().unwrap().task.lock().unwrap() =
                Some(WritebackTask { pieces, done });
            let finished = writer.finish().await;
            let code = finished.err().map(|error| {
                let cause = error.downcast_ref::<std::io::Error>().unwrap();
                cause.raw_os_error().unwrap()
            });
            assert_eq!(code, result.err(), "late: {late}");
        }
    }
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_disk_error_behind_a_medium_download_fails_it() {
        static LOAD: EarlyLoad = EarlyLoad::new();
        let dir = crate::test_support::tempdir().unwrap();
        let file = Arc::new(File::create(dir.path().join("output")).unwrap());
        let progress = Progress::new(false, false, None);
        progress.bytes_total.store(u64::MAX, Relaxed);
        let mut writer = Writer::with_readback(file.clone(), SMALL, true).unwrap();
        let writeback = writer.writeback.get_or_insert_default().clone();
        writer.early = Some(Early {
            progress,
            writeback: writeback.clone(),
            load: &LOAD,
            tenth: 2 * SMALL,
            file,
            size: SMALL,
            part_size: SMALL,
        });
        let (pieces, mut asked) = mpsc::unbounded_channel();
        let done = tokio::spawn(async move {
            let piece: Piece = asked.recv().await.unwrap();
            assert!(piece.range == (0..SMALL) && piece.turn.is_some());
            Err(std::io::Error::from_raw_os_error(libc::EIO))
        });
        *writeback.task.lock().unwrap() = Some(WritebackTask { pieces, done });
        writer
            .write(vec![1; SMALL as usize].into(), 0)
            .await
            .unwrap();
        let error = writer.finish().await.unwrap_err();
        let cause = error.downcast_ref::<std::io::Error>().unwrap();
        assert_eq!(cause.raw_os_error(), Some(libc::EIO));
    }
    /// Not even for its turn, since pieces of other files can take long.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_download_does_not_wait_for_pieces_that_have_not_started() {
        static LOAD: DiskLoad = DiskLoad::new();
        let dir = crate::test_support::tempdir().unwrap();
        let file = Arc::new(File::create(dir.path().join("output")).unwrap());
        let writeback = Writeback::default();
        let start = |piece: u64| {
            let range = piece * PIECE..(piece + 1) * PIECE;
            writeback.start(&file, Load::Blocks(&LOAD), range);
        };
        (0..3).for_each(start);
        let task = writeback.task.lock().unwrap().take().unwrap();
        drop(task.pieces);
        task.done.await.unwrap().unwrap();
        let others = PIECES.acquire_many(AT_A_TIME as u32).await.unwrap();
        (0..10).for_each(start);
        // The task and the pieces that wait each hold the file.
        while Arc::strong_count(&file) < 4 {
            tokio::task::yield_now().await;
        }
        let stop = tokio::time::timeout(Duration::from_secs(10), writeback.stop(&file));
        stop.await.expect("waited for others").unwrap();
        drop(others);
    }
    #[tokio::test]
    async fn write_failure_crosses_completion_barrier() {
        for batched in [false, true] {
            let dir = crate::test_support::tempdir().unwrap();
            let path = dir.path().join("output");
            std::fs::write(&path, b"original").unwrap();
            let file = Arc::new(File::open(&path).unwrap());
            let writer = Writer::with_readback(file, 8, false).unwrap();
            if batched {
                writer
                    .write_batch(
                        vec![
                            bytes::Bytes::from_static(b"replace"),
                            bytes::Bytes::from_static(b"ment"),
                        ],
                        0,
                    )
                    .await
                    .unwrap();
            } else {
                writer
                    .write(bytes::Bytes::from_static(b"replacement"), 0)
                    .await
                    .unwrap();
            }
            assert!(writer.finish().await.is_err());
            // Failure stays sticky after a barrier and another drain of the queue.
            writer
                .write(bytes::Bytes::from_static(b"later"), 0)
                .await
                .unwrap();
            assert!(writer.finish().await.is_err());
            assert_eq!(std::fs::read(path).unwrap(), b"original");
        }
    }

    #[test]
    fn write_chunks_writes_multiple_iovec_groups_in_order() {
        let dir = crate::test_support::tempdir().unwrap();
        let path = dir.path().join("chunks");
        let file = File::create(&path).unwrap();
        let mut chunks = Vec::new();
        let mut expected = Vec::new();
        for i in 0..35u8 {
            if i % 7 == 0 {
                chunks.push(bytes::Bytes::new());
            } else {
                let slice = vec![i; (i as usize % 5) + 1];
                expected.extend_from_slice(&slice);
                chunks.push(bytes::Bytes::from(slice));
            }
        }
        write_chunks(&file, &chunks).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), expected);
    }

    #[test]
    fn aligned_pool_reuses_buffers_bounds_idle_and_recovers_from_poison() {
        fn assert_send<T: Send>() {}
        assert_send::<Aligned>();

        static POOL: AlignedPool = AlignedPool::new(2);

        let mut first = POOL.take().unwrap();
        assert_eq!(first.bytes().len(), DIRECT_CHUNK);
        assert_eq!((first.bytes().as_ptr() as usize) % 4096, 0);
        assert!(first.bytes().iter().all(|&b| b == 0));
        let first_ptr = first.bytes().as_ptr() as usize;
        first.bytes_mut()[0] = 0x5a;
        first.bytes_mut()[5000] = 0xa5;
        drop(first);

        // Reuse returns the same aligned allocation without re-zeroing all 1 MiB.
        let mut reused = POOL.take().unwrap();
        assert_eq!(reused.bytes().as_ptr() as usize, first_ptr);
        assert_eq!(reused.bytes()[0], 0x5a);
        assert_eq!(reused.bytes()[5000], 0xa5);
        // Callers zero only the trailing partial-block padding before O_DIRECT write.
        let want: usize = 4097;
        let padded = want.next_multiple_of(4096);
        reused.bytes_mut()[want..padded].fill(0);
        assert!(reused.bytes()[want..padded].iter().all(|&b| b == 0));

        // Holding three buffers and dropping all three keeps only `max_idle = 2`.
        let second = POOL.take().unwrap();
        let third = POOL.take().unwrap();
        drop(reused);
        drop(second);
        drop(third);
        assert_eq!(POOL.idle().len(), 2);

        // Unpooled buffers stay zeroed, 4096-byte aligned, and separate from the pool.
        let unpooled = Aligned::new(4096).unwrap();
        assert_eq!(unpooled.bytes().len(), 4096);
        assert_eq!((unpooled.bytes().as_ptr() as usize) % 4096, 0);
        assert!(unpooled.bytes().iter().all(|&b| b == 0));
        drop(unpooled);
        assert_eq!(POOL.idle().len(), 2);

        // A poisoned pool mutex still yields and reclaims buffers.
        let _ = std::panic::catch_unwind(|| {
            let _guard = POOL.idle.lock().unwrap();
            panic!("poison pool");
        });
        let recovered = POOL.take().unwrap();
        drop(recovered);
        assert_eq!(POOL.idle().len(), 2);
    }
}
