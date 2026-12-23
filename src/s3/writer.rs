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
        load.load.lock().unwrap().changed = Some(later);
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
            let file = self.file.clone();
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
                                    if let Err(e) = file.write_all_at(&bytes, offset) {
                                        error = Some(e.to_string());
                                    }
                                    super::diagnostics::elapsed(
                                        started,
                                        "buffered_write",
                                        bytes.len() as u64,
                                    );
                                }
                                Message::WriteBatch(bytes, offset) if error.is_none() => {
                                    let started = super::diagnostics::start();
                                    let length = bytes.iter().map(|b| b.len() as u64).sum();
                                    if let Err(e) = write_batch(&file, &bytes, offset) {
                                        error = Some(e.to_string());
                                    }
                                    super::diagnostics::elapsed(started, "buffered_write", length);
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
            self.load.change(Instant::now(), |load| load.ranges += 1);
        }
        Blocks {
            writer: self,
            kept: None,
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
/// page cache while the disk is behind and the rest of the copy fits there.
/// Then nothing has to wait for the disk: the network alone sets the pace, and
/// a program that opens the file next finds its data in memory. Otherwise they
/// are written directly, which takes the least processor time and keeps a long
/// copy from filling memory with unwritten data.
pub(super) struct Blocks<'a> {
    writer: &'a Writer,
    /// The last blocks, if they are in the page cache and the disk was not
    /// asked for them yet, and where they start.
    kept: Option<(u64, Unwritten)>,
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
        let counts = writer.cache_room > 0;
        let cached = counts && left <= writer.cache_room && load.behind();
        let (file, turn) = match cached {
            true => (&writer.file, Some(CACHED_WRITES.acquire().await?)),
            false => (writer.direct.as_ref().context("no direct file")?, None),
        };
        let file = file.clone();
        let (buffer, unwritten) = tokio::task::spawn_blocking(move || {
            let _turn = turn;
            let bytes = length as u64;
            let mut unwritten = (counts && !cached).then(|| Unwritten::new(load, bytes));
            let started = super::diagnostics::start();
            file.write_all_at(&buffer.bytes()[..length], offset)?;
            let phase = match cached {
                true => "buffered_write",
                false => "direct_write",
            };
            super::diagnostics::elapsed(started, phase, bytes);
            match cached {
                true => unwritten = Some(Unwritten::new(load, bytes)),
                false => unwritten.take().into_iter().for_each(Unwritten::written),
            }
            Ok::<_, anyhow::Error>((buffer, unwritten))
        })
        .await??;
        if let Some(unwritten) = unwritten {
            self.keep(offset, unwritten);
        }
        Ok(buffer)
    }
    /// Ask the disk for a block at once if it has nothing better to do, and
    /// otherwise for several together. That is easier for a spinning disk.
    fn keep(&mut self, offset: u64, block: Unwritten) {
        match &mut self.kept {
            Some((start, kept)) if *start + kept.bytes == offset => kept.join(block),
            _ => {
                self.write_back();
                self.kept = Some((offset, block));
            }
        }
        let enough = |(_, kept): &(u64, Unwritten)| kept.bytes >= PIECE;
        if self.kept.as_ref().is_some_and(enough) || PIECES.available_permits() > 0 {
            self.write_back();
        }
    }
    fn write_back(&mut self) {
        let kept = self.kept.take();
        #[cfg(target_os = "linux")]
        if let (Some((offset, bytes)), Some(writeback)) = (kept, &self.writer.writeback) {
            writeback.start(&self.writer.file, offset, bytes);
        }
        #[cfg(not(target_os = "linux"))]
        drop(kept);
    }
}
impl Drop for Blocks<'_> {
    fn drop(&mut self) {
        self.write_back();
        if self.writer.cache_room > 0 {
            let load = self.writer.load;
            load.change(Instant::now(), |load| load.ranges -= 1);
        }
    }
}

/// More threads than one get more past Linux when it slows writers down, and
/// many only compete for the lock of the file.
static CACHED_WRITES: Semaphore = Semaphore::const_new(4);
/// What the disk is asked for at once, for all downloads together. That keeps
/// a disk busy without holding up the end of a copy.
static PIECES: Semaphore = Semaphore::const_new(2);
const PIECE: u64 = 4 << 20;

/// Notices whether the disk takes the data as fast as it arrives. If not, more
/// and more is waiting for it, in direct writes under way or in the page cache.
/// All large downloads of a process count together.
pub(super) struct DiskLoad {
    load: std::sync::Mutex<Load>,
    behind: AtomicBool,
}
/// A copy begins with the page cache. If the disk is behind, that is the way to
/// go on. If not, that soon shows, and little processor time was lost. It
/// would take longer the other way: before the first write to the page cache
/// of a file, all direct writes under way have to end.
static DISK_LOAD: DiskLoad = DiskLoad::new(true);

struct Load {
    /// Ranges under way.
    ranges: u32,
    /// Bytes that wait for the disk.
    unwritten: u64,
    changed: Option<Instant>,
    /// Since the first write of the window: how long any range was under way,
    /// the bytes that waited for the disk times the seconds that they did, the
    /// most of that that counts, and the bytes written.
    window: Duration,
    waited: f64,
    most: f64,
    written: u64,
}

impl DiskLoad {
    /// Long enough to even out the bursts in which ranges fill their blocks,
    /// and most short pauses of a disk.
    const WINDOW: Duration = Duration::from_millis(100);
    /// A fast disk is busy with this much at a time.
    const BUSY: u64 = 16 << 20;

    const fn new(behind: bool) -> Self {
        Self {
            load: std::sync::Mutex::new(Load {
                ranges: 0,
                unwritten: 0,
                changed: None,
                window: Duration::ZERO,
                waited: 0.0,
                most: 0.0,
                written: 0,
            }),
            behind: AtomicBool::new(behind),
        }
    }
    fn behind(&self) -> bool {
        self.behind.load(Relaxed)
    }
    fn change(&self, now: Instant, change: impl FnOnce(&mut Load)) {
        let mut load = self.load.lock().unwrap_or_else(|e| e.into_inner());
        let load = &mut *load;
        // Another thread can have been here since this one took the time.
        let now = load.changed.map_or(now, |changed| changed.max(now));
        let counts = load.ranges > 0 && (load.unwritten > 0 || !load.window.is_zero());
        if let Some(changed) = load.changed.filter(|_| counts) {
            let passed = now - changed;
            let most = Self::BUSY.min(u64::from(load.ranges) * DIRECT_CHUNK as u64);
            load.window += passed;
            load.waited += passed.as_secs_f64() * load.unwritten.min(most) as f64;
            load.most += passed.as_secs_f64() * most as f64;
        }
        load.changed = Some(now);
        change(load);
        if load.window >= Self::WINDOW {
            let rate = load.written as f64 / load.window.as_secs_f64();
            let (share, was) = (load.waited / load.most, self.behind());
            let behind = rate < page_cache_rate() && share > if was { 0.5 } else { 0.75 };
            if behind != was {
                self.behind.store(behind, Relaxed);
                super::diagnostics::record(serde_json::json!({
                    "phase": "download_page_cache", "used": behind, "bytes_per_s": rate,
                }));
            }
            load.window = Duration::ZERO;
            (load.waited, load.most, load.written) = Default::default();
        }
    }
}

/// How many bytes a second the page cache takes at least where the network
/// brings that much, and with that a disk that is not worth it. A processor
/// decrypts, copies and writes about 0.7 GB/s before Linux 6.16. One file takes
/// about 2.4 GB/s, however many processors there are.
fn page_cache_rate() -> f64 {
    static RATE: OnceLock<f64> = OnceLock::new();
    *RATE.get_or_init(|| {
        let processors = std::thread::available_parallelism().map_or(1, |n| n.get());
        (0.6e9 * processors as f64).min(2e9)
    })
}

/// Bytes that wait for the disk, until this is dropped.
struct Unwritten {
    load: &'static DiskLoad,
    bytes: u64,
}
impl Unwritten {
    fn new(load: &'static DiskLoad, bytes: u64) -> Self {
        load.change(Instant::now(), |load| load.unwritten += bytes);
        Self { load, bytes }
    }
    fn join(&mut self, mut other: Self) {
        self.bytes += std::mem::take(&mut other.bytes);
    }
    fn written(self) {
        let bytes = self.bytes;
        self.load
            .change(Instant::now(), |load| load.written += bytes);
    }
}
impl Drop for Unwritten {
    fn drop(&mut self) {
        if self.bytes > 0 {
            let bytes = self.bytes;
            self.load
                .change(Instant::now(), |load| load.unwritten -= bytes);
        }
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
    pieces: mpsc::UnboundedSender<(u64, Unwritten)>,
    done: tokio::task::JoinHandle<std::io::Result<()>>,
}
#[cfg(target_os = "linux")]
impl Writeback {
    fn start(&self, file: &Arc<File>, offset: u64, bytes: Unwritten) {
        let mut task = self.task.lock().unwrap();
        let task = task.get_or_insert_with(|| {
            let (pieces, queue) = mpsc::unbounded_channel();
            let done = tokio::spawn(Self::run(file.clone(), queue, self.stopped.subscribe()));
            WritebackTask { pieces, done }
        });
        // The task has ended only after an error, which `stop` returns.
        let _ = task.pieces.send((offset, bytes));
    }
    async fn run(
        file: Arc<File>,
        pieces: mpsc::UnboundedReceiver<(u64, Unwritten)>,
        stopped: watch::Receiver<bool>,
    ) -> std::io::Result<()> {
        use futures_util::{stream, StreamExt, TryStreamExt};
        let pieces = stream::unfold(pieces, |mut pieces| async {
            pieces.recv().await.map(|piece| (piece, pieces))
        });
        let write = |(offset, bytes): (u64, Unwritten)| {
            let (file, mut stopped) = (file.clone(), stopped.clone());
            async move {
                let turn = tokio::select! {
                    biased;
                    _ = stopped.wait_for(|stopped| *stopped) => return Ok(()),
                    turn = PIECES.acquire() => turn.expect("never closed"),
                };
                tokio::task::spawn_blocking(move || {
                    let _turn = turn;
                    crate::fsops::write_out(&file, offset, bytes.bytes)?;
                    bytes.written();
                    Ok(())
                })
                .await?
            }
        };
        pieces.map(write).buffer_unordered(2).try_collect().await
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
    async fn blocks_use_the_page_cache_while_the_disk_is_behind_and_the_rest_fits() {
        let dir = crate::test_support::tempdir().unwrap();
        let create = |name| Arc::new(File::create_new(dir.path().join(name)).unwrap());
        let writer = Writer::with_readback(create("cached"), 16384, false)
            .unwrap()
            .with_direct(create("direct"))
            .with_cache_room(100);
        let mut blocks = writer.blocks();
        let mut block = Aligned::new(4096).unwrap();
        let steps = [(101, true), (100, true), (100, false), (100, true)];
        for (index, (left, behind)) in steps.into_iter().enumerate() {
            writer.load.behind.store(behind, Relaxed);
            block.bytes_mut().fill(index as u8 + 1);
            let offset = 4096 * index as u64;
            block = blocks.write(block, offset, 4096, left).await.unwrap();
        }
        drop(blocks);
        writer.finish().await.unwrap();
        let read = |name| std::fs::read(dir.path().join(name)).unwrap();
        let blocks = |bytes: [u8; 4]| bytes.map(|byte| [byte; 4096]).concat();
        assert_eq!(read("direct"), blocks([1, 0, 3, 0])[..3 * 4096]);
        assert_eq!(read("cached"), blocks([0, 2, 0, 4]));
        // Nothing waits for the disk any more, as far as this copy knows.
        let load = writer.load.load.lock().unwrap();
        assert_eq!((load.ranges, load.unwritten), (0, 0));
    }
    /// It asks for each block while the disk has nothing else to do, and
    /// otherwise for the blocks of a range together.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_busy_disk_gets_larger_pieces() {
        let dir = crate::test_support::tempdir().unwrap();
        let file = Arc::new(File::create(dir.path().join("output")).unwrap());
        let writer = Writer::with_readback(file.clone(), 1 << 30, false)
            .unwrap()
            .with_direct(file)
            .with_cache_room(u64::MAX);
        let kept = |blocks: &Blocks<'_>| blocks.kept.as_ref().map(|(at, kept)| (*at, kept.bytes));
        let block = |blocks: &mut Blocks<'_>, offset| {
            blocks.keep(offset, Unwritten::new(writer.load, PIECE / 4));
        };
        let mut blocks = writer.blocks();
        block(&mut blocks, 0);
        assert_eq!(kept(&blocks), None);
        let busy = PIECES.acquire_many(2).await.unwrap();
        for n in 1..4 {
            block(&mut blocks, n * PIECE / 4);
            assert_eq!(kept(&blocks), Some((PIECE / 4, n * PIECE / 4)));
        }
        block(&mut blocks, PIECE);
        assert_eq!(kept(&blocks), None);
        // What a range starts over is a piece of its own.
        block(&mut blocks, 2 * PIECE);
        block(&mut blocks, 0);
        assert_eq!(kept(&blocks), Some((0, PIECE / 4)));
        drop(blocks);
        drop(busy);
        writer.finish().await.unwrap();
        assert_eq!(writer.load.load.lock().unwrap().unwritten, 0);
    }
    #[test]
    fn a_disk_is_behind_while_more_waits_for_it_than_it_can_be_busy_with() {
        const MB: u64 = 1_000_000;
        let start = Instant::now();
        let at = |ms: u64| start + Duration::from_millis(ms);
        let window = DiskLoad::WINDOW.as_millis() as u64;
        // So many ranges, and so many MiB that wait for the disk for so many
        // of every 10 ms, while it writes so many MB a second.
        for (was, ranges, waiting, of_ten, rate, behind) in [
            (false, 64, 16, 7, 500, false),
            (false, 64, 16, 8, 500, true),
            (true, 64, 16, 6, 500, true),
            (true, 64, 16, 4, 500, false),
            // Many times that is no different, and half of it is not enough.
            (false, 64, 500, 8, 500, true),
            (false, 64, 500, 7, 500, false),
            (false, 64, 11, 10, 500, false),
            // Few ranges cannot make it wait for more than their blocks.
            (false, 4, 4, 8, 500, true),
            (false, 4, 2, 10, 500, false),
            // The page cache is no faster than this.
            (true, 64, 500, 10, 2000, false),
        ] {
            let name = format!("{waiting} MiB of {ranges} ranges for {of_ten}/10 at {rate} MB/s");
            let load = DiskLoad::new(was);
            // Until data arrives, nothing tells about the disk.
            load.change(at(0), |load| load.ranges = ranges);
            let mut now = 5000;
            for _ in 0..2 {
                for _ in 0..window / 10 {
                    load.change(at(now), |load| load.unwritten = waiting << 20);
                    load.change(at(now + of_ten), |load| {
                        load.unwritten = 0;
                        load.written += rate * MB / 100;
                    });
                    now += 10;
                }
                load.change(at(now), |load| load.ranges = 0);
                // Nor does a pause between two files.
                now += 5000;
                load.change(at(now), |load| load.ranges = ranges);
            }
            assert_eq!(load.behind(), behind, "{name}, was {was}");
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
    /// Not even for its turn, since pieces of other files can take long.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_download_does_not_wait_for_pieces_that_have_not_started() {
        static LOAD: DiskLoad = DiskLoad::new(true);
        let piece = || Unwritten::new(&LOAD, PIECE);
        let dir = crate::test_support::tempdir().unwrap();
        let file = Arc::new(File::create(dir.path().join("output")).unwrap());
        let writeback = Writeback::default();
        for n in 0..3 {
            writeback.start(&file, n * PIECE, piece());
        }
        let task = writeback.task.lock().unwrap().take().unwrap();
        drop(task.pieces);
        task.done.await.unwrap().unwrap();
        let others = PIECES.acquire_many(2).await.unwrap();
        for n in 0..10 {
            writeback.start(&file, n * PIECE, piece());
        }
        // The task and the two pieces that wait each hold the file.
        while Arc::strong_count(&file) < 4 {
            tokio::task::yield_now().await;
        }
        let stop = tokio::time::timeout(Duration::from_secs(10), writeback.stop(&file));
        stop.await.expect("waited for others").unwrap();
        drop(others);
        assert_eq!(LOAD.load.lock().unwrap().unwritten, 0);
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
