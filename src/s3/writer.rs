//! One bounded queue per destination keeps range downloads from competing on
//! the same inode's buffered-write locks. Errors cross the completion barrier.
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
#[cfg(target_os = "linux")]
use tokio::sync::watch;
use tokio::sync::{mpsc, oneshot, Semaphore};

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
            direct,
            file,
            size,
            parallel_ranges: false,
        })
    }
    /// As on a disk that stays behind, with this much room for a copy.
    #[cfg(test)]
    pub fn with_cache_room(mut self, bytes: u64) -> Self {
        let load = DiskLoad::new(true);
        // No time passes there, so nothing changes its mind.
        let later = Instant::now() + Duration::from_secs(86400);
        load.window.lock().unwrap().began = Some(later);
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
            let (file, load) = (self.file.clone(), self.load);
            // Queue at most 1 MiB per destination, including when parallel
            // ranges send larger batches. Chunks can share SDK allocations.
            let (send, mut recv) = mpsc::channel::<Message>(QUEUE_BYTES / self.batch_size());
            tokio::spawn(async move {
                let mut error = None;
                while let Some(message) = recv.recv().await {
                    let file = file.clone();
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
                                    load.arrived(length);
                                }
                                Message::WriteBatch(bytes, offset) if error.is_none() => {
                                    let started = super::diagnostics::start();
                                    let length = bytes.iter().map(|b| b.len() as u64).sum();
                                    if let Err(e) = write_batch(&file, &bytes, offset) {
                                        error = Some(e.to_string());
                                    }
                                    super::diagnostics::elapsed(started, "buffered_write", length);
                                    load.arrived(length);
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
        self.load.ranges.fetch_add(1, Relaxed);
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
    /// Write this part of a file that does not go there in blocks to the disk,
    /// if the disk has nothing better to do and the copy would have to wait for
    /// it later. By itself, Linux starts once a tenth of memory is unwritten,
    /// and holds writers up from 15% on. The last tenth of a copy is left to
    /// it, and so is all of it if the disk is fast.
    pub async fn write_back_early(
        &self,
        part: std::ops::Range<u64>,
        left: impl Fn() -> u64 + Send + 'static,
    ) -> Result<()> {
        #[cfg(target_os = "linux")]
        if self.direct.is_none() {
            static TENTH: OnceLock<u64> = OnceLock::new();
            let (load, tenth) = (self.load, *TENTH.get_or_init(|| cache_room() / 5));
            let wanted = move || load.cached() && left() > tenth;
            let Some(Ok(turn)) = wanted().then(|| PIECES.try_acquire()) else {
                return Ok(());
            };
            let file = self.file.clone();
            let write = move || {
                let _turn = turn;
                let mut start = part.start;
                while start < part.end && wanted() && crate::fsops::on_local_disk(&file) {
                    let piece = start..part.end.min(start + PIECE);
                    start = piece.end;
                    load.write_out(&file, piece)?;
                }
                Ok::<_, std::io::Error>(())
            };
            let written = tokio::task::spawn_blocking(write).await?;
            written.context("write S3 destination to disk")?;
        }
        #[cfg(not(target_os = "linux"))]
        drop((part, left));
        Ok(())
    }
    pub async fn finish(&self) -> Result<()> {
        self.flush().await?;
        if self.direct.is_some() {
            #[cfg(target_os = "linux")]
            if let Some(writeback) = &self.writeback {
                writeback.stop(&self.file).await?;
            }
            self.file.set_len(self.size)?;
        }
        Ok(())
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
        let (asked, mut turn) = (Instant::now(), None);
        if fits && !load.cached() {
            turn = Some(DIRECT_WRITES.acquire().await?);
        }
        // The copy can have changed over during that wait.
        let cached = fits && load.cached();
        let file = if cached {
            turn = Some(CACHED_WRITES.acquire().await?);
            writer.file.clone()
        } else {
            writer.direct.clone().context("no direct file")?
        };
        let buffer = tokio::task::spawn_blocking(move || {
            let _turn = turn;
            let bytes = length as u64;
            let started = super::diagnostics::start();
            file.write_all_at(&buffer.bytes()[..length], offset)?;
            let now = Instant::now();
            if cached {
                super::diagnostics::elapsed(started, "buffered_write", bytes);
                load.arrived(bytes);
            } else {
                super::diagnostics::elapsed(started, "direct_write", bytes);
                load.count(now, |window| window.written(bytes, now - asked));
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
            writeback.start(&self.writer.file, self.writer.load, kept);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = kept;
    }
}
impl Drop for Blocks<'_> {
    fn drop(&mut self) {
        self.write_back();
        self.writer.load.ranges.fetch_sub(1, Relaxed);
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

/// Finds out whether data gets away faster through the page cache or directly
/// to the disk. All downloads of a process count together, except small files.
///
/// A copy begins with the page cache. While data goes there, the disk is asked
/// for it at once, and the time that it takes tells how much it could take. If
/// that is clearly more than arrives, the page cache only costs processor
/// time. While data is written directly, the page cache may be faster if the
/// ranges spend their time waiting for the disk. Trying it shows whether it is.
/// It would take longer to begin the other way: before the first write to the
/// page cache of a file, all direct writes under way have to end.
pub(super) struct DiskLoad {
    cached: AtomicBool,
    /// Ranges under way.
    ranges: AtomicU32,
    window: std::sync::Mutex<Window>,
}
static DISK_LOAD: DiskLoad = DiskLoad::new(true);

/// What happened since the first write of a short time, and before that.
#[derive(Clone, Copy)]
struct Window {
    began: Option<Instant>,
    /// Bytes that arrived in the page cache.
    arrived: u64,
    /// Bytes that the disk took, and how long each write took, summed up.
    written: u64,
    took: Duration,
    /// How many seconds a piece from the page cache took lately for a byte.
    pace: f64,
    /// The most that arrived in the page cache, in bytes a second. Less
    /// arrives while Linux holds writers up.
    most: f64,
    /// What the disk took directly, in bytes a second, when it last held the
    /// ranges up.
    direct: f64,
    /// When to try the page cache again, and how long to wait the next time.
    again: Option<Instant>,
    wait: Duration,
}

impl DiskLoad {
    /// Long enough to see past the bursts in which ranges fill their blocks,
    /// what some slow disks take at first, and most short pauses of a disk.
    const WINDOW: Duration = Duration::from_millis(100);

    const fn new(cached: bool) -> Self {
        Self {
            cached: AtomicBool::new(cached),
            ranges: AtomicU32::new(0),
            window: std::sync::Mutex::new(Window {
                began: None,
                arrived: 0,
                written: 0,
                took: Duration::ZERO,
                pace: f64::INFINITY,
                most: 0.0,
                direct: f64::INFINITY,
                again: None,
                wait: Duration::from_millis(400),
            }),
        }
    }
    fn cached(&self) -> bool {
        self.cached.load(Relaxed)
    }
    /// So many bytes arrived in the page cache.
    fn arrived(&self, bytes: u64) {
        self.count(Instant::now(), |window| window.arrived += bytes);
    }
    /// Have the disk take a piece of the page cache.
    #[cfg(target_os = "linux")]
    fn write_out(&self, file: &File, piece: std::ops::Range<u64>) -> std::io::Result<()> {
        let bytes = piece.end - piece.start;
        let took = disk_time(|| crate::fsops::write_out(file, piece.start, bytes))?;
        // No disk is that fast. Linux had written it before.
        if took.as_secs_f64() > bytes as f64 / 40e9 {
            self.count(Instant::now(), |window| window.piece(bytes, took));
        }
        Ok(())
    }
    fn count(&self, now: Instant, count: impl FnOnce(&mut Window)) {
        let mut window = self.window.lock().unwrap_or_else(|e| e.into_inner());
        let window = &mut *window;
        count(window);
        let passed = now.saturating_duration_since(*window.began.get_or_insert(now));
        if passed < Self::WINDOW {
            return;
        }
        let was = self.cached();
        let ranges = self.ranges.load(Relaxed).clamp(1, 32);
        let cached = window.decide(now, passed.as_secs_f64(), was, ranges);
        if cached != was {
            self.cached.store(cached, Relaxed);
            super::diagnostics::record(serde_json::json!({
                "phase": "download_page_cache", "used": cached, "arrived": window.arrived,
                "written": window.written, "took_s": window.took.as_secs_f64(),
                "window_s": passed.as_secs_f64(),
            }));
        }
        *window = Window {
            began: None,
            arrived: 0,
            written: 0,
            took: Duration::ZERO,
            ..*window
        };
    }
}
impl Window {
    fn written(&mut self, bytes: u64, took: Duration) {
        self.written += bytes;
        self.took += took;
    }
    /// A piece of the page cache.
    #[cfg(any(target_os = "linux", test))]
    fn piece(&mut self, bytes: u64, took: Duration) {
        self.written(bytes, took);
        let pace = took.as_secs_f64() / bytes as f64;
        // The last few pieces count, which tell more than a first burst.
        let weight = (bytes as f64 / 16e6).min(1.0);
        self.pace = match self.pace {
            f64::INFINITY => pace,
            before => before + weight * (pace - before),
        };
    }
    /// Whether to use the page cache next.
    fn decide(&mut self, now: Instant, seconds: f64, cached: bool, ranges: u32) -> bool {
        self.most = self.most.max(self.arrived as f64 / seconds);
        // Before anything arrived there, direct writes tell whether to try it.
        if cached && self.most > 0.0 {
            let could = AT_A_TIME as f64 / self.pace;
            if could < 1.3 * self.most || self.direct < 1.1 * self.most {
                // What direct writes were like says less and less.
                self.direct *= 1.01;
                return true;
            }
            self.again = Some(now + self.wait);
            self.wait = (self.wait * 2).min(Duration::from_secs(10));
            return false;
        }
        if self.took.as_secs_f64() < 0.75 * seconds * f64::from(ranges) {
            return false;
        }
        self.direct = self.written as f64 / seconds;
        self.direct < 1.1 * self.most || self.again.is_none_or(|again| now >= again)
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
#[cfg(target_os = "linux")]
struct WritebackTask {
    pieces: mpsc::UnboundedSender<std::ops::Range<u64>>,
    done: tokio::task::JoinHandle<std::io::Result<()>>,
}
#[cfg(target_os = "linux")]
impl Writeback {
    fn start(&self, file: &Arc<File>, load: &'static DiskLoad, piece: std::ops::Range<u64>) {
        let mut task = self.task.lock().unwrap();
        let task = task.get_or_insert_with(|| {
            let (pieces, queue) = mpsc::unbounded_channel();
            let stopped = self.stopped.subscribe();
            let done = tokio::spawn(Self::run(file.clone(), load, queue, stopped));
            WritebackTask { pieces, done }
        });
        // The task has ended only after an error, which `stop` returns.
        let _ = task.pieces.send(piece);
    }
    async fn run(
        file: Arc<File>,
        load: &'static DiskLoad,
        pieces: mpsc::UnboundedReceiver<std::ops::Range<u64>>,
        stopped: watch::Receiver<bool>,
    ) -> std::io::Result<()> {
        use futures_util::{stream, StreamExt, TryStreamExt};
        let pieces = stream::unfold(pieces, |mut pieces| async {
            pieces.recv().await.map(|piece| (piece, pieces))
        });
        let write = |piece: std::ops::Range<u64>| {
            let (file, mut stopped) = (file.clone(), stopped.clone());
            async move {
                let turn = tokio::select! {
                    biased;
                    _ = stopped.wait_for(|stopped| *stopped) => return Ok(()),
                    turn = PIECES.acquire() => turn.expect("never closed"),
                };
                tokio::task::spawn_blocking(move || {
                    let _turn = turn;
                    load.write_out(&file, piece)
                })
                .await?
            }
        };
        pieces
            .map(write)
            .buffer_unordered(AT_A_TIME)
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
    let (started, before) = (Instant::now(), processor());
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
    #[test]
    fn the_page_cache_is_used_where_data_gets_away_faster() {
        const MB: u64 = 1_000_000;
        enum In {
            /// MB a second that arrive in the page cache, and that the disk
            /// takes of it with two pieces at a time.
            Cache(u64, u64),
            /// MB a second that the disk takes directly, and in how many
            /// writes at a time.
            Direct(u64, u32),
        }
        use In::{Cache, Direct};
        // What happens in tenths of a second, and whether the page cache is
        // used next.
        let start = Instant::now();
        for (name, ranges, tenths) in [
            (
                "a slow disk, also while Linux holds the writers up",
                64,
                &[
                    (Cache(1200, 500), true),
                    (Cache(500, 500), true),
                    (Cache(300, 1400), true),
                ][..],
            ),
            (
                "a fast disk, which never holds the ranges up",
                64,
                &[(Cache(1200, 3000), false), (Direct(2000, 20), false)],
            ),
            (
                // As when the network was slow at first, or the disk is
                // slower than it seemed.
                "a disk that turns out to be too slow",
                64,
                &[
                    (Cache(300, 500), false),
                    (Direct(400, 60), false),
                    (Direct(200, 60), true),
                    // Direct writes were slower than this.
                    (Cache(300, 500), true),
                ],
            ),
            (
                "a disk that holds a few ranges up",
                4,
                &[
                    (Cache(300, 500), false),
                    (Direct(200, 2), false),
                    (Direct(200, 4), true),
                ],
            ),
        ] {
            let load = DiskLoad::new(true);
            load.ranges.store(ranges, Relaxed);
            for (tenth, (what, cached)) in (0u32..).zip(tenths) {
                let at = |ms: u32| start + Duration::from_millis((tenth * 110 + ms).into());
                let took = |count: u32| Duration::from_millis(100) * count;
                load.count(at(0), |_| ());
                load.count(at(100), |window| match *what {
                    Cache(arrived, takes) => {
                        window.arrived += arrived * MB / 10;
                        window.piece(takes * MB / 10, took(2));
                    }
                    Direct(takes, count) => window.written(takes * MB / 10, took(count)),
                });
                assert_eq!(load.cached(), *cached, "{name}, {tenth}");
            }
        }
    }
    /// It tries again soon at first, and then less and less often.
    #[test]
    fn a_page_cache_that_was_no_faster_is_rarely_tried_again() {
        let start = Instant::now();
        let load = DiskLoad::new(true);
        load.ranges.store(64, Relaxed);
        let mut tried = Vec::new();
        for tenth in 0..64 {
            let at = |ms: u64| start + Duration::from_millis(tenth * 101 + ms);
            load.count(at(0), |_| ());
            let took = Duration::from_millis(100);
            if load.cached() {
                tried.push(tenth);
                load.count(at(100), |window| {
                    window.arrived += 100_000_000;
                    window.piece(140_000_000, took * 2);
                });
            } else {
                load.count(at(100), |window| window.written(140_000_000, took * 64));
            }
        }
        assert_eq!(tried, [0, 5, 14, 31]);
    }
    /// Earlier writes are a favor, which a copy does not wait for when the
    /// disk is busy, nor when it is nearly done.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_busy_disk_is_not_asked_to_write_early() {
        let dir = crate::test_support::tempdir().unwrap();
        let file = Arc::new(File::create(dir.path().join("output")).unwrap());
        let writer = Writer::with_readback(file.clone(), 4, true).unwrap();
        writer.write("data".into(), 0).await.unwrap();
        writer.flush().await.unwrap();
        let early = |left: u64| {
            let written = writer.write_back_early(0..4, move || left);
            tokio::time::timeout(Duration::from_secs(10), written)
        };
        early(u64::MAX).await.unwrap().unwrap();
        early(0).await.unwrap().unwrap();
        let others = PIECES.acquire_many(AT_A_TIME as u32).await.unwrap();
        early(u64::MAX).await.expect("waited").unwrap();
        drop(others);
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
    /// Not even for its turn, since pieces of other files can take long.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_download_does_not_wait_for_pieces_that_have_not_started() {
        static LOAD: DiskLoad = DiskLoad::new(true);
        let dir = crate::test_support::tempdir().unwrap();
        let file = Arc::new(File::create(dir.path().join("output")).unwrap());
        let writeback = Writeback::default();
        let start = |piece: u64| {
            writeback.start(&file, &LOAD, piece * PIECE..(piece + 1) * PIECE);
        };
        (0..3).for_each(start);
        let task = writeback.task.lock().unwrap().take().unwrap();
        drop(task.pieces);
        task.done.await.unwrap().unwrap();
        let others = PIECES.acquire_many(AT_A_TIME as u32).await.unwrap();
        (0..10).for_each(start);
        // The task and the two pieces that wait each hold the file.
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
