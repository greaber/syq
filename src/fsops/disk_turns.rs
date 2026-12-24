//! Turns for reading small files from a disk that has to seek. Its head is in one
//! place at a time: among many workers it goes from one directory to the next for each
//! file, although every worker reads neighbors. In its turn, one of them has the kernel
//! read a whole batch into the page cache. All go on as usual from there.
//!
//! The kernel gets the files of a batch at once. So a turn costs little on storage that
//! only looks like such a disk, as an array or a virtual one can.
use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize};

/// Files that the disk is asked for at once, about as many as it is told of.
const TOGETHER: usize = 64;
/// So many reads from a disk tell what it is like.
const SAMPLES: u32 = 16;
/// A read that took less was from the cache.
const FROM_DISK: Duration = Duration::from_millis(1);
/// If a disk spends this long on each file, one after the other, it has to seek: one with
/// 7200 rpm takes 1.5 ms if the files are neighbors and up to 6 ms otherwise.
const SEEKING: Duration = Duration::from_millis(1);
/// Each reader then waits longer than this. Virtual disks take up to 5 ms for a file,
/// but then for many at once, which few readers do not show.
const WAITING: Duration = Duration::from_millis(8);

/// Whether any disk has turns.
static TURNS: AtomicBool = AtomicBool::new(false);
/// The threads that read small files now.
static READERS: AtomicUsize = AtomicUsize::new(0);

#[derive(Default)]
pub(super) struct Disk {
    /// Reads from the disk, and their time by how many went on at once.
    seen: Mutex<(u32, Duration)>,
    seeks: AtomicBool,
    turn: Mutex<()>,
}

/// The disk of a device, if it is one that turns. None as well if that is unknown.
fn disk(device: u64) -> Option<&'static Disk> {
    #[cfg(debug_assertions)]
    if std::env::var_os("SYQ_TEST_DISK_TURNS").is_some() {
        static DISK: Disk = Disk {
            seen: Mutex::new((0, Duration::ZERO)),
            seeks: AtomicBool::new(true),
            turn: Mutex::new(()),
        };
        return Some(&DISK);
    }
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
    #[cfg(debug_assertions)]
    if std::env::var_os("SYQ_TEST_DISK_TURNS").is_some() {
        return true;
    }
    TURNS.load(Relaxed)
}

/// A thread that reads small files, and since when it reads the next one.
pub(super) struct Reading(Instant);

impl Reading {
    pub(super) fn begin() -> Self {
        READERS.fetch_add(1, Relaxed);
        Self(Instant::now())
    }

    /// How long the file took that was just read, if it came from a disk.
    pub(super) fn from_disk(&mut self) -> Option<Duration> {
        let now = Instant::now();
        let took = now - std::mem::replace(&mut self.0, now);
        (took >= FROM_DISK && !TURNS.load(Relaxed)).then_some(took)
    }
}

impl Disk {
    /// A read took so long while others went on.
    fn read(&self, took: Duration, readers: usize) {
        let mut seen = self.seen.lock().unwrap();
        seen.0 += 1;
        if took >= WAITING {
            seen.1 += took / readers.max(1) as u32;
        }
        if seen.0 == SAMPLES {
            if seen.1 / SAMPLES >= SEEKING {
                self.seeks.store(true, Relaxed);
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
    /// A small file took so long to read. Its disk is looked up once for each worker.
    pub(super) fn read_from_disk(&mut self, source: Option<&RegisteredPath>, took: Duration) {
        let look_up = || {
            let (_, target) = self.source_content_target(source).ok()??;
            let noatime = self.inode_preservation.open_noatime;
            let file = open_registered_source(&target, noatime).ok()?;
            disk(file.metadata().ok()?.dev())
        };
        let disk = self.source_disk.unwrap_or_else(look_up);
        self.source_disk = Some(disk);
        if let Some(disk) = disk {
            disk.read(took, READERS.load(Relaxed));
            if disk.seeks.load(Relaxed) {
                TURNS.store(true, Relaxed);
            }
        }
    }

    /// Have the kernel read these files into the page cache, in a turn, if they are on a
    /// disk that has to seek. They are in the order to read them in. This is only a
    /// help: reading them reports what goes wrong. Stop once it is `needless`.
    pub(crate) fn read_ahead_in_turn(&self, reads: &[SmallRead], needless: &dyn Fn() -> bool) {
        let open_uncached = |read: &SmallRead| {
            let (_, target) = self.source_content_target(read.source.as_ref()).ok()??;
            let noatime = self.inode_preservation.open_noatime;
            let file = open_registered_source(&target, noatime).ok()?;
            (!cached(&file, read.len)).then_some((file, read.len))
        };
        let wait = |(file, len): (File, u32)| {
            let _ = file.read_at(&mut [0], u64::from(len) - 1);
        };
        // Without a turn nothing is kept open, as many can wait for theirs.
        let mut reads = reads.iter().filter(|read| read.len != 0);
        let Some((first, _)) = reads.clone().find_map(open_uncached) else {
            return;
        };
        let device = first.metadata().ok().map(|metadata| metadata.dev());
        drop(first);
        let Some(disk) = device
            .and_then(disk)
            .filter(|disk| disk.seeks.load(Relaxed))
        else {
            return;
        };
        let _turn = disk.turn.lock().unwrap_or_else(|error| error.into_inner());
        #[cfg(debug_assertions)]
        let _ = record_test_event("SYQ_TEST_DISK_TURNS", format_args!("turn"));
        let mut waiting = VecDeque::new();
        while let Some(read) = reads.next().filter(|_| !needless()) {
            let Some((file, len)) = open_uncached(read) else {
                continue;
            };
            // SAFETY: a live descriptor, and advice only.
            unsafe {
                libc::posix_fadvise(
                    file.as_raw_fd(),
                    0,
                    libc::off_t::from(len),
                    libc::POSIX_FADV_WILLNEED,
                )
            };
            waiting.push_back((file, len));
            if waiting.len() == TOGETHER {
                waiting.pop_front().map(wait);
            }
        }
        waiting.into_iter().for_each(wait);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_disk_that_has_to_seek_gets_turns() {
        let seeks = |milliseconds: f64, readers| {
            let disk = Disk::default();
            for _ in 0..SAMPLES {
                disk.read(Duration::from_secs_f64(milliseconds / 1e3), readers);
            }
            disk.seeks.load(Relaxed)
        };
        // One disk serves all readers one after the other, neighbors in 1.5 ms.
        for each in [1.5, 6.0] {
            assert!(seeks(each * 32.0, 32));
            assert!(seeks(each * 16.0, 16));
        }
        assert!(seeks(12.0, 2));
        // A dozen disks, each of which has a few of the readers.
        assert!(!seeks(3.0 * 6.0, 32));
        // Virtual disks with 1 and 5 ms, for all at once or for eight.
        for wait in [1.0, 5.0, 5.0 * 32.0 / 8.0] {
            assert!(!seeks(wait, 32));
        }
        // When a copy begins, few read yet.
        assert!(!seeks(5.0, 1));
        assert!(!seeks(5.0, 2));
    }

    #[test]
    fn the_page_cache_is_only_asked() {
        let directory = crate::test_support::tempdir().unwrap();
        let path = directory.path().join("file");
        fs::write(&path, vec![1; 100_000]).unwrap();
        let file = File::open(&path).unwrap();
        file.sync_all().unwrap();
        if !cached(&file, 100_000) {
            // An older kernel cannot tell, and ZFS has a cache of its own.
            return;
        }
        // SAFETY: a live descriptor, and advice only.
        unsafe { libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED) };
        // tmpfs keeps it. Elsewhere asking does not bring it back.
        let before = cached(&file, 100_000);
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(cached(&file, 100_000), before);
    }
}
