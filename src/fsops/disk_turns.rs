//! Turns for reading small files from a disk that has to seek. Its head is in one
//! place at a time: among many workers it goes from one directory to the next for each
//! file, although every worker reads neighbors. In its turn, one of them has the kernel
//! read a whole batch into the page cache. All go on as usual from there.
//!
//! The kernel gets the files of a batch at once. So a turn costs little on storage that
//! only looks like such a disk, as an array or a virtual one can.
use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize};

/// Files that wait for the disk together.
const TOGETHER: usize = 128;
/// A read that takes this long was not one from the cache.
const FROM_DISK: Duration = Duration::from_millis(1);
/// So many of those tell what the disk is like.
const SAMPLES: u32 = 16;
/// A disk that spends this long on each file, one after the other, has to seek: one with
/// 7200 rpm takes 2 ms or more, however many wait. A dozen of them, or a virtual disk
/// that serves eight at a time, take less than half as long as this.
const SEEKING: Duration = Duration::from_millis(1);

/// Whether any disk has turns.
static TURNS: AtomicBool = AtomicBool::new(false);
/// The threads that read small files now.
static READERS: AtomicUsize = AtomicUsize::new(0);

#[derive(Default)]
struct Disk {
    /// Reads from the disk, and their time by how many went on at once.
    seen: Mutex<(u32, Duration)>,
    seeks: AtomicBool,
    turn: Mutex<()>,
}

/// The disk of a device, if it is one that turns. None as well if that is unknown.
fn disk(device: u64) -> Option<&'static Disk> {
    static DISKS: OnceLock<Mutex<HashMap<u64, Option<&Disk>>>> = OnceLock::new();
    let mut disks = DISKS.get_or_init(Default::default).lock().unwrap();
    *disks.entry(device).or_insert_with(|| {
        let device = format!(
            "/sys/dev/block/{}:{}",
            libc::major(device),
            libc::minor(device)
        );
        // A partition leaves this to the disk that it is on.
        ["queue", "../queue"]
            .iter()
            .find_map(|queue| fs::read(format!("{device}/{queue}/rotational")).ok())
            .is_some_and(|turns| turns == b"1\n")
            .then(|| &*Box::leak(Default::default()))
    })
}

/// Whether to call `read_ahead_in_turn`.
pub(crate) fn disks_take_turns() -> bool {
    TURNS.load(Relaxed)
}

/// A thread that reads small files, and since when it reads the next one.
pub(super) struct Reading(Instant);

impl Reading {
    pub(super) fn begin() -> Self {
        READERS.fetch_add(1, Relaxed);
        Self(Instant::now())
    }

    /// A file was read, from `device` if that has to be known.
    pub(super) fn read(&mut self, device: impl FnOnce() -> Option<u64>) {
        let now = Instant::now();
        let took = now - std::mem::replace(&mut self.0, now);
        if took < FROM_DISK || TURNS.load(Relaxed) {
            return;
        }
        let Some(disk) = device().and_then(disk) else {
            return;
        };
        let mut seen = disk.seen.lock().unwrap();
        seen.0 += 1;
        seen.1 += took / READERS.load(Relaxed).max(1) as u32;
        if seen.0 == SAMPLES {
            if seen.1 / SAMPLES >= SEEKING {
                disk.seeks.store(true, Relaxed);
                TURNS.store(true, Relaxed);
            }
            *seen = Default::default();
        }
    }
}

impl Drop for Reading {
    fn drop(&mut self) {
        READERS.fetch_sub(1, Relaxed);
    }
}

/// Whether the page cache holds all of a file, if the kernel can tell (since 6.5).
/// `preadv2` with `RWF_NOWAIT` would start to read it.
fn cached(file: &File, len: u32) -> bool {
    const CACHESTAT: libc::c_long = 451;
    let range = [0u64, u64::from(len)];
    let mut pages = [0u64; 5];
    // SAFETY: the kernel reads the range and writes five counters.
    let result = unsafe { libc::syscall(CACHESTAT, file.as_raw_fd(), &range, &mut pages, 0) };
    // SAFETY: only asks for a constant.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
    result == 0 && pages[0] >= u64::from(len).div_ceil(page)
}

impl FsOps {
    pub(super) fn source_device(&self, source: Option<&RegisteredPath>) -> Option<u64> {
        let (_, target) = self.source_content_target(source).ok()??;
        let file = open_registered_source(&target, self.inode_preservation.open_noatime);
        Some(file.ok()?.metadata().ok()?.dev())
    }

    /// Have the kernel read these files into the page cache, in a turn, if they are on a
    /// disk that has to seek. They are in the order to read them in. This is only a
    /// help: reading them reports what goes wrong.
    pub(crate) fn read_ahead_in_turn(&self, reads: &[SmallRead]) {
        let mut turn = None;
        let mut waiting = VecDeque::new();
        let wait = |(file, len): (File, u32)| {
            let _ = file.read_at(&mut [0], u64::from(len) - 1);
        };
        for reads in reads.chunks(TOGETHER) {
            let files: Vec<_> = reads
                .iter()
                .filter(|read| read.len != 0)
                .filter_map(|read| {
                    let (_, target) = self.source_content_target(read.source.as_ref()).ok()??;
                    let noatime = self.inode_preservation.open_noatime;
                    let file = open_registered_source(&target, noatime).ok()?;
                    (!cached(&file, read.len)).then_some((file, read.len))
                })
                .collect();
            let Some((first, _)) = files.first() else {
                continue;
            };
            if turn.is_none() {
                let device = first.metadata().ok().map(|metadata| metadata.dev());
                let disk = device.and_then(disk);
                let Some(disk) = disk.filter(|disk| disk.seeks.load(Relaxed)) else {
                    return;
                };
                turn = Some(disk.turn.lock().unwrap_or_else(|error| error.into_inner()));
                if self.stop.is_set() {
                    return;
                }
            }
            for (file, len) in &files {
                // SAFETY: a live descriptor, and advice only.
                unsafe {
                    libc::posix_fadvise(
                        file.as_raw_fd(),
                        0,
                        libc::off_t::from(*len),
                        libc::POSIX_FADV_WILLNEED,
                    )
                };
            }
            waiting.extend(files);
            let done = waiting.len().saturating_sub(TOGETHER);
            waiting.drain(..done).for_each(wait);
        }
        waiting.into_iter().for_each(wait);
    }
}
