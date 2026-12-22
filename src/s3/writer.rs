//! One bounded queue per destination keeps range downloads from competing on
//! the same inode's buffered-write locks. Errors cross the completion barrier.
use anyhow::{Context, Result};
use std::{
    fs::File,
    os::unix::fs::FileExt,
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        Arc, OnceLock,
    },
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, oneshot};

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
    /// How much of a copy may wait in the page cache for the disk.
    cache_room: u64,
    load: &'static DiskLoad,
    /// Held to write a block that changed over. More threads at once would
    /// only compete for the file's lock.
    turn: Arc<tokio::sync::Mutex<()>>,
    #[cfg(target_os = "linux")]
    writeback: Arc<Writeback>,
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
        Ok(Self {
            send: Arc::new(OnceLock::new()),
            cache_room: if direct.is_some() {
                cache_room()
            } else {
                u64::MAX
            },
            load: &DISK_LOAD,
            turn: Arc::default(),
            #[cfg(target_os = "linux")]
            writeback: Arc::default(),
            direct,
            file,
            size,
            parallel_ranges: false,
        })
    }
    /// As on a disk that is known to fall behind, with this much room for a
    /// copy.
    #[cfg(test)]
    pub fn with_cache_room(mut self, bytes: u64) -> Self {
        static BEHIND: DiskLoad = DiskLoad {
            behind: AtomicBool::new(true),
            settled: AtomicBool::new(true),
            ..DiskLoad::new()
        };
        self.load = &BEHIND;
        self.cache_room = bytes;
        self
    }
    /// Send direct writes to a file of their own, to tell them apart.
    #[cfg(test)]
    pub fn with_direct(mut self, direct: Arc<File>) -> Self {
        self.direct = Some(direct);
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
            let load = self.direct.is_some().then_some(self.load);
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
                                    if let Some(load) = load {
                                        load.use_cache(Instant::now());
                                    }
                                    let started = super::diagnostics::start();
                                    if let Err(e) = file.write_all_at(&bytes, offset) {
                                        error = Some(e.to_string());
                                    }
                                    super::diagnostics::elapsed(
                                        started,
                                        "buffered_write",
                                        bytes.len() as u64,
                                    );
                                    if let Some(load) = load {
                                        load.wrote(Instant::now(), bytes.len() as u64, false);
                                    }
                                }
                                Message::WriteBatch(bytes, offset) if error.is_none() => {
                                    if let Some(load) = load {
                                        load.use_cache(Instant::now());
                                    }
                                    let started = super::diagnostics::start();
                                    let length = bytes.iter().map(|b| b.len() as u64).sum();
                                    if let Err(e) = write_batch(&file, &bytes, offset) {
                                        error = Some(e.to_string());
                                    }
                                    super::diagnostics::elapsed(started, "buffered_write", length);
                                    if let Some(load) = load {
                                        load.wrote(Instant::now(), length, false);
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
    /// Whether to write directly while `left` bytes of the copy are not
    /// finished. Direct writes take the least processor time, and keep a long
    /// copy from filling memory with unwritten data. But once the disk holds
    /// the ranges back and what is left fits in the page cache, nothing has to
    /// wait for the disk any more: the network alone sets the pace, and a
    /// program that opens the file next finds that data in memory.
    pub fn direct(&self, left: u64) -> bool {
        self.direct.is_some() && (left > self.cache_room || !self.load.behind())
    }
    /// Always write directly where that is possible.
    pub fn without_page_cache(mut self) -> Self {
        self.cache_room = 0;
        self
    }
    /// Count a range whose data is arriving, until this is dropped.
    pub fn range(&self) -> Option<Counted> {
        let large = self.direct.is_some();
        large.then(|| Counted::new(self.load, |load| &mut load.ranges))
    }
    /// Write a block of a range that started out with direct writes. It goes
    /// through the page cache as soon as other ranges do, since each kind of
    /// write to a file makes the other kind wait.
    pub async fn write_block(
        &self,
        buffer: Aligned,
        offset: u64,
        length: usize,
        left: u64,
    ) -> Result<Aligned> {
        let load = self.load;
        let direct = self.direct.as_ref().filter(|_| self.direct(left));
        let writing = direct.map(|_| Counted::new(load, |load| &mut load.writing));
        let turn = if direct.is_none() {
            load.use_cache(Instant::now());
            Some(self.turn.clone().lock_owned().await)
        } else {
            None
        };
        let file = direct.unwrap_or(&self.file).clone();
        tokio::task::spawn_blocking(move || {
            let started = super::diagnostics::start();
            file.write_all_at(&buffer.bytes()[..length], offset)?;
            load.wrote(Instant::now(), length as u64, writing.is_some());
            let phase = match turn {
                Some(_) => "buffered_write",
                None => "direct_write",
            };
            super::diagnostics::elapsed(started, phase, length as u64);
            Ok(buffer)
        })
        .await?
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
    /// Have the disk start on a finished range in the page cache of a file
    /// that could have been written directly.
    pub fn write_back(&self, offset: u64, length: u64, left: u64) {
        #[cfg(target_os = "linux")]
        if self.direct.is_some() && !self.direct(left) {
            self.writeback.start(&self.file, offset, length);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (offset, length, left);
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
        if self.direct.is_some() {
            #[cfg(target_os = "linux")]
            self.writeback.stop(&self.file).await?;
            self.file.set_len(self.size)?;
        }
        Ok(())
    }
}

/// Notices when the disk holds direct writes back: the ranges then spend
/// nearly all their time in writes, while their data waits in the sockets. The
/// page cache takes more processor time, so its first use is a trial, and it
/// stays in use only if data then arrives faster than the disk took it. All
/// large downloads of a process count together.
pub(super) struct DiskLoad {
    load: std::sync::Mutex<Load>,
    /// Whether to use the page cache, and whether that is final.
    behind: AtomicBool,
    settled: AtomicBool,
}
static DISK_LOAD: DiskLoad = DiskLoad::new();

struct Load {
    /// Ranges under way, and how many of them are in a direct write.
    ranges: u32,
    writing: u32,
    changed: Option<Instant>,
    /// Since the window began: how long any range was under way, what was
    /// written, and the time all ranges together spent, and spent writing.
    window: Duration,
    bytes: u64,
    spent: Duration,
    spent_writing: Duration,
    phase: Phase,
}
#[derive(Clone, Copy)]
enum Phase {
    /// The disk keeps up, as far as known.
    Direct,
    /// It has not kept up for this long, in which it took so many bytes. With
    /// `ending`, the first write has turned to the page cache, which has to
    /// wait for the direct writes under way.
    Behind {
        time: Duration,
        bytes: u64,
        ending: bool,
    },
    /// Only the page cache is in use, and has to beat this many bytes a second.
    Trial(f64),
}

impl DiskLoad {
    /// Long enough to even out the bursts in which ranges fill their blocks.
    const WINDOW: Duration = Duration::from_millis(50);
    /// Long enough for data that had piled up in the sockets not to decide.
    const TRIAL: Duration = Duration::from_millis(500);

    const fn new() -> Self {
        Self {
            load: std::sync::Mutex::new(Load {
                ranges: 0,
                writing: 0,
                changed: None,
                window: Duration::ZERO,
                bytes: 0,
                spent: Duration::ZERO,
                spent_writing: Duration::ZERO,
                phase: Phase::Direct,
            }),
            behind: AtomicBool::new(false),
            settled: AtomicBool::new(false),
        }
    }
    fn behind(&self) -> bool {
        self.behind.load(Relaxed)
    }
    fn change(&self, now: Instant, change: impl FnOnce(&mut Load)) {
        if self.settled.load(Relaxed) {
            return;
        }
        let mut load = self.load.lock().unwrap_or_else(|e| e.into_inner());
        let load = &mut *load;
        if let Some(changed) = load.changed.filter(|_| load.ranges > 0) {
            let passed = now.saturating_duration_since(changed);
            load.window += passed;
            load.spent += passed * load.ranges;
            load.spent_writing += passed * load.writing;
        }
        load.changed = Some(now);
        change(load);
        let rate = |bytes: u64, time: Duration| bytes as f64 / time.as_secs_f64();
        let full = load.window >= Self::WINDOW;
        load.phase = match load.phase {
            Phase::Direct if full && load.spent_writing > load.spent * 3 / 4 => {
                self.decide(true, rate(load.bytes, load.window));
                Phase::Behind {
                    time: load.window,
                    bytes: load.bytes,
                    ending: false,
                }
            }
            Phase::Direct if full => Phase::Direct,
            // The writes under way complete the picture of the disk, which
            // can finish many of them at once after a pause.
            Phase::Behind {
                time,
                bytes,
                ending: true,
            } if load.writing == 0 => Phase::Trial(rate(bytes + load.bytes, time + load.window)),
            Phase::Behind { ending: false, .. } if full && load.spent_writing < load.spent / 2 => {
                self.decide(false, rate(load.bytes, load.window));
                Phase::Direct
            }
            Phase::Behind {
                time,
                bytes,
                ending: false,
            } if full => Phase::Behind {
                time: time + load.window,
                bytes: bytes + load.bytes,
                ending: false,
            },
            Phase::Trial(disk) if load.window >= Self::TRIAL => {
                let cached = rate(load.bytes, load.window);
                self.decide(cached > disk, cached);
                self.settled.store(true, Relaxed);
                return;
            }
            _ => return,
        };
        load.start_window();
    }
    fn decide(&self, behind: bool, rate: f64) {
        self.behind.store(behind, Relaxed);
        super::diagnostics::record(serde_json::json!({
            "phase": "download_page_cache", "used": behind, "bytes_per_s": rate,
        }));
    }
    fn use_cache(&self, now: Instant) {
        self.change(now, |load| {
            if let Phase::Behind { ending, .. } = &mut load.phase {
                *ending = true;
            }
        });
    }
    fn wrote(&self, now: Instant, bytes: u64, direct: bool) {
        self.change(now, |load| {
            if direct || matches!(load.phase, Phase::Trial(_)) {
                load.bytes += bytes;
            }
        });
    }
}

impl Load {
    fn start_window(&mut self) {
        (self.window, self.bytes) = Default::default();
        (self.spent, self.spent_writing) = Default::default();
    }
}

/// A range under way, or a direct write in one, until this is dropped.
pub(super) struct Counted(&'static DiskLoad, fn(&mut Load) -> &mut u32);
impl Counted {
    fn new(load: &'static DiskLoad, count: fn(&mut Load) -> &mut u32) -> Self {
        load.change(Instant::now(), |load| *count(load) += 1);
        Self(load, count)
    }
}
impl Drop for Counted {
    fn drop(&mut self) {
        self.0.change(Instant::now(), |load| *self.1(load) -= 1);
    }
}

/// Writes finished ranges to the disk behind a download, which would
/// otherwise idle until Linux decides to start. The download does not wait for
/// more than the piece in progress when it ends, and leaves the rest to Linux.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct Writeback {
    task: std::sync::Mutex<Option<WritebackTask>>,
    stopped: Arc<AtomicBool>,
}
#[cfg(target_os = "linux")]
struct WritebackTask {
    ranges: mpsc::UnboundedSender<(u64, u64)>,
    done: tokio::task::JoinHandle<std::io::Result<()>>,
}
#[cfg(target_os = "linux")]
impl Writeback {
    /// All downloads together have two short pieces in progress, enough to
    /// keep a disk busy without holding up the end of the copy.
    const PIECE: u64 = 8 * 1024 * 1024;

    fn start(&self, file: &Arc<File>, offset: u64, length: u64) {
        let mut task = self.task.lock().unwrap();
        let task = task.get_or_insert_with(|| {
            let (ranges, queue) = mpsc::unbounded_channel();
            let done = tokio::spawn(Self::run(file.clone(), queue, self.stopped.clone()));
            WritebackTask { ranges, done }
        });
        // The task has ended only after an error, which `stop` returns.
        let _ = task.ranges.send((offset, length));
    }
    async fn run(
        file: Arc<File>,
        ranges: mpsc::UnboundedReceiver<(u64, u64)>,
        stopped: Arc<AtomicBool>,
    ) -> std::io::Result<()> {
        use futures_util::{stream, StreamExt, TryStreamExt};
        static PIECES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
        let ranges = stream::unfold(ranges, |mut ranges| async {
            ranges.recv().await.map(|range| (range, ranges))
        });
        let pieces = ranges.flat_map(|(offset, length)| {
            let end = offset + length;
            let starts = (offset..end).step_by(Self::PIECE as usize);
            stream::iter(starts.map(move |start| (start, Self::PIECE.min(end - start))))
        });
        let write = |(start, length)| {
            let (file, stopped) = (file.clone(), &stopped);
            async move {
                let piece = PIECES.acquire().await.expect("never closed");
                if stopped.load(Relaxed) {
                    return Ok(());
                }
                tokio::task::spawn_blocking(move || {
                    let _piece = piece;
                    crate::fsops::write_out(&file, start, length)
                })
                .await?
            }
        };
        pieces.map(write).buffer_unordered(2).try_collect().await
    }
    /// Fails with any disk error met so far, here or by Linux itself.
    async fn stop(&self, file: &Arc<File>) -> Result<()> {
        self.stopped.store(true, Relaxed);
        let task = self.task.lock().unwrap().take();
        let mut written = Ok(());
        if let Some(WritebackTask { ranges, done }) = task {
            drop(ranges);
            written = done.await?;
        }
        let file = file.clone();
        let checked = move || crate::fsops::check_written(&file);
        written
            .and(tokio::task::spawn_blocking(checked).await?)
            .context("write S3 destination to disk")
    }
}
#[cfg(target_os = "linux")]
impl Drop for Writeback {
    fn drop(&mut self) {
        self.stopped.store(true, Relaxed);
    }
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

/// What the start of every range has to be a multiple of for direct writes:
/// they may not share a page with a range that goes through the page cache.
pub(super) fn direct_alignment() -> u64 {
    #[cfg(target_os = "linux")]
    return crate::fsops::page_size().max(4096);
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

/// A quarter of the available memory. By default Linux slows writers down once
/// 15 to 20% is unwritten, so more would mostly wait for the disk again.
fn cache_room() -> u64 {
    #[cfg(target_os = "linux")]
    return crate::resources::Capacity::available_memory().unwrap_or(0) / 4;
    #[cfg(not(target_os = "linux"))]
    u64::MAX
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
    async fn blocks_use_the_page_cache_once_the_rest_of_the_copy_fits() {
        let dir = crate::test_support::tempdir().unwrap();
        let create = |name| Arc::new(File::create_new(dir.path().join(name)).unwrap());
        let writer = Writer::with_readback(create("cached"), 8192, false)
            .unwrap()
            .with_direct(create("direct"))
            .with_cache_room(100);
        let mut block = Aligned::new(4096).unwrap();
        for (index, left) in [101, 100].into_iter().enumerate() {
            block.bytes_mut().fill(index as u8 + 1);
            let offset = 4096 * index as u64;
            assert_eq!(writer.direct(left), index == 0);
            block = writer.write_block(block, offset, 4096, left).await.unwrap();
            writer.write_back(offset, 4096, left);
            // Only what the page cache holds is written to the disk behind.
            #[cfg(target_os = "linux")]
            assert_eq!(writer.writeback.task.lock().unwrap().is_some(), index == 1);
        }
        writer.finish().await.unwrap();
        let read = |name| std::fs::read(dir.path().join(name)).unwrap();
        assert_eq!(read("direct"), [1; 4096]);
        assert_eq!(read("cached"), [[0; 4096], [2; 4096]].concat());
    }
    #[test]
    fn a_disk_is_behind_while_ranges_wait_for_it_and_the_page_cache_is_faster() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        // Four ranges, each writing for so many of every 10 ms from `from`
        // on, take 1 MB in that time.
        let direct = |load: &DiskLoad, from: u64, writing: u64| {
            load.change(at(from), |load| load.ranges = 4);
            for round in 0..10 {
                load.change(at(from + 10 * round), |load| load.writing = 4);
                load.wrote(at(from + 10 * round + writing), 1_000_000, true);
                load.change(at(from + 10 * round + writing), |load| load.writing = 0);
            }
            load.change(at(from + 100), |load| load.ranges = 0);
        };
        for (writing, behind) in [(1, false), (5, false), (7, false), (8, true), (9, true)] {
            let load = DiskLoad::new();
            direct(&load, 0, writing);
            assert_eq!(load.behind(), behind, "{writing} of 10 ms");
        }
        // While the copy is too large for the page cache, this follows the
        // disk, but not every dip.
        let load = DiskLoad::new();
        for (from, writing, behind) in [(0, 9, true), (1000, 6, true), (2000, 1, false)] {
            direct(&load, from, writing);
            assert_eq!(
                load.behind(),
                behind,
                "{writing} of 10 ms after another rate"
            );
        }
    }
    #[test]
    fn the_page_cache_has_half_a_second_of_its_own_to_beat_the_disk() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        // 64 ranges each write a block of 1 MB. The disk finishes one after
        // 60 ms and the others together: 64 MB in `ends` ms.
        for (ends, disk) in [(640, 100_000_000), (128, 500_000_000)] {
            for (percent, stays) in [(90, false), (110, true)] {
                let load = DiskLoad::new();
                load.change(at(0), |load| (load.ranges, load.writing) = (64, 64));
                load.wrote(at(60), 1_000_000, true);
                load.change(at(60), |load| load.writing -= 1);
                assert!(load.behind());
                // The first range turns to the page cache and waits.
                load.use_cache(at(61));
                for _ in 0..63 {
                    load.wrote(at(ends), 1_000_000, true);
                    load.change(at(ends), |load| load.writing -= 1);
                }
                let mut now = ends;
                for round in 1..=50 {
                    assert!(load.behind(), "{ends}: too early, at {round}");
                    // A pause between two files says nothing about either.
                    if round == 20 {
                        load.change(at(now), |load| load.ranges = 0);
                        now += 5000;
                        load.change(at(now), |load| load.ranges = 64);
                    }
                    now += 10;
                    load.wrote(at(now), disk / 100 * percent / 100, false);
                }
                assert_eq!(load.behind(), stays, "{ends} ms, {percent}%");
                // That was final.
                load.change(at(now), |load| load.writing = 64);
                load.change(at(now + 1000), |load| load.writing = 0);
                load.change(at(now + 2000), |_| ());
                assert_eq!(load.behind(), stays, "{ends} ms, {percent}%, later");
            }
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
            let (ranges, _) = mpsc::unbounded_channel();
            let stopped = writer.writeback.stopped.clone();
            let done = tokio::spawn(async move {
                while late && !stopped.load(Relaxed) {
                    tokio::task::yield_now().await;
                }
                result.map_err(std::io::Error::from_raw_os_error)
            });
            *writer.writeback.task.lock().unwrap() = Some(WritebackTask { ranges, done });
            let finished = writer.finish().await;
            let code = finished.err().map(|error| {
                let cause = error.downcast_ref::<std::io::Error>().unwrap();
                cause.raw_os_error().unwrap()
            });
            assert_eq!(code, result.err(), "late: {late}");
        }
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
