//! Bound the backlog of writes to private stages. On Linux, unwritten pages
//! can exhaust a receiver's memory allowance even with small process buffers.
//! Ask for writeback while there is still slack, then wait if free space
//! keeps falling. This controls memory use and makes no durability guarantee.

use super::fs_caps;
use crate::resources::Capacity;
use std::cell::Cell;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering::Relaxed};
use std::sync::{Mutex, OnceLock};

const MIB: u64 = 1 << 20;
pub(super) const INTERVAL: u64 = 8 * MIB;
const SMALL: u64 = MIB / 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Target {
    Disk,
    Nfs,
    Overlay,
}

impl Target {
    fn new(fs: u32) -> Option<Self> {
        match fs {
            fs_caps::XFS_SUPER_MAGIC | fs_caps::BTRFS_SUPER_MAGIC => Some(Self::Disk),
            fs_caps::NFS_SUPER_MAGIC => Some(Self::Nfs),
            n if n == libc::EXT4_SUPER_MAGIC as u32 => Some(Self::Disk),
            n if n == libc::OVERLAYFS_SUPER_MAGIC as u32 => Some(Self::Overlay),
            _ => None,
        }
    }

    pub(super) fn on_file(file: &File, dev: u64) -> Option<Self> {
        let key = super::file_system_key(file, dev);
        Self::new(super::file_system_traits(file, key).file_system_type)
    }

    pub(super) fn stream(self) -> Stream {
        Stream {
            target: self,
            pending: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
enum Pace {
    #[default]
    Off,
    Submit,
    Wait,
}

struct Budget {
    initial: u64,
    stride: u64,
    submit_at: u64,
    wait_at: u64,
    margin: u64,
    allowance: u64,
}

impl Budget {
    fn new(bytes: u64) -> Self {
        let initial = bytes.max(16 * MIB);
        let workers = Capacity::estimate(initial, u64::MAX).workers() as u64;
        // Count both ends when they share the limit. Set aside their buffers
        // in addition to the reserve for concurrent users. In very little
        // space, start after 1/8 has been used and wait after 1/4.
        let buffers = 2 * Capacity::COMPACT_BYTES;
        let submit_after = (initial / 8).max((initial / 2).saturating_sub(buffers));
        let wait_after = (initial / 4).max((initial / 8 * 5).saturating_sub(buffers));
        Self {
            initial,
            stride: (initial / 64).clamp(MIB, 32 * MIB),
            submit_at: initial - submit_after,
            wait_at: initial - wait_after,
            // Require a recovery larger than an ordinary write fluctuation.
            margin: (initial / 16).max(INTERVAL).min(initial / 4),
            // Let each thread finish up to one ordinary batch of small files
            // without a separate writeback request for each file.
            allowance: (initial / (4 * workers))
                .clamp(4 * MIB, crate::transfer_tuning::DEFAULT_BATCH_BYTES),
        }
    }

    // Clean input can give space back without a write. Count at most
    // half the starting allowance. Keep two sampling intervals of
    // actual space before either the wait or the low-room threshold.
    fn cache_allowance(&self) -> u64 {
        (self.initial / 2)
            .min(self.wait_at)
            .saturating_sub(2 * self.stride)
    }

    // The cost of an extra disk request is largest for tiny files.
    // Once writes need pacing, leave up to one page per file for each
    // backlog that fits in a quarter of the initial memory. Keep at least one
    // page so Linux can flush file metadata with the data.
    fn buffered_limit(&self, level: Pace, pending: Option<u64>) -> u64 {
        match pending {
            _ if level == Pace::Off => SMALL,
            Some(0) => SMALL,
            Some(n) => ((self.initial / 4).saturating_mul(page_size()) / n)
                .clamp(page_size().min(SMALL), SMALL),
            None => page_size(),
        }
    }

    // A full cache of clean input can leave the estimate permanently below
    // the wait threshold. With two more samples' worth of space, hold off
    // until the backlog itself reaches a share of the remaining room.
    // Conversely, a worker starting partway through a copy can already be
    // sharing a substantial backlog with the workers that got there first.
    fn feedback(
        &self,
        previous: Pace,
        free: Option<u64>,
        pending: Option<u64>,
        written: u64,
    ) -> Pace {
        let Some((room, dirty)) = free.zip(pending) else {
            return self.pace(previous, free, written);
        };
        if room > 2 * self.stride && dirty < room / 8 {
            return Pace::Off;
        }
        let total = room.saturating_add(dirty);
        if total > self.initial {
            Self::new(total).pace(previous, free, written)
        } else {
            self.pace(previous, free, written)
        }
    }

    fn pace(&self, previous: Pace, free: Option<u64>, written: u64) -> Pace {
        let Some(free) = free else {
            // A confined helper may have only the startup estimate.
            return if written >= self.initial / 4 {
                Pace::Wait
            } else if written >= self.initial / 8 {
                Pace::Submit
            } else {
                Pace::Off
            };
        };
        if free <= self.wait_at || previous == Pace::Wait && free <= self.wait_at + self.margin {
            Pace::Wait
        } else if free <= self.submit_at
            || previous != Pace::Off && free <= self.submit_at + self.margin
        {
            Pace::Submit
        } else {
            Pace::Off
        }
    }
}

fn budget() -> &'static Budget {
    static BUDGET: OnceLock<Budget> = OnceLock::new();
    BUDGET.get_or_init(|| Budget::new(Capacity::initial_memory()))
}

// OverlayFS needs a whole-file wait. Use it only once half the
// initial space has gone, when pending writes rival the space left,
// or if we cannot read the counters anymore.
static LOW_ROOM: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static BUFFER_UP_TO: AtomicU64 = AtomicU64::new(SMALL);
static LEVEL: AtomicU8 = AtomicU8::new(Pace::Off as u8);

fn current() -> Pace {
    match LEVEL.load(Relaxed) {
        0 => Pace::Off,
        1 => Pace::Submit,
        _ => Pace::Wait,
    }
}

// One sample per stride across the receiver, even with multiple writers.
// No transfer lock is taken here. A concurrent writer can keep using the
// last published estimate while the sampler is reading the counters.
fn sample(bytes: u64) -> Pace {
    static WRITTEN: AtomicU64 = AtomicU64::new(0);
    static SAMPLING: Mutex<()> = Mutex::new(());
    let b = budget();
    let before = WRITTEN.fetch_add(bytes, Relaxed);
    let total = before.saturating_add(bytes);
    if before / b.stride != total / b.stride {
        if let Ok(_guard) = SAMPLING.try_lock() {
            let (remaining, pending) =
                Capacity::write_memory(b.submit_at + b.margin, b.cache_allowance());
            LOW_ROOM.store(
                remaining.is_none_or(|left| {
                    left <= b.initial / 2 || pending.is_some_and(|dirty| dirty >= left)
                }),
                Relaxed,
            );
            let level = b.feedback(current(), remaining, pending, total);
            BUFFER_UP_TO.store(b.buffered_limit(level, pending), Relaxed);
            LEVEL.store(level as u8, Relaxed);
            return level;
        }
    }
    current()
}

#[derive(Clone, Copy)]
enum Piece {
    Whole,
    Hinted,
    Stream,
    Range,
    End,
}

fn request(before: u64, bytes: u64, piece: Piece, level: Pace, allowance: u64) -> Pace {
    let after = before.saturating_add(bytes);
    let due = before / INTERVAL != after / INTERVAL;
    let submit = match piece {
        Piece::Stream => true,
        Piece::Whole => after > allowance || (due && level == Pace::Wait),
        Piece::End => due || after > allowance,
        Piece::Range | Piece::Hinted => due,
    };
    if bytes == 0 || !submit {
        Pace::Off
    } else if level == Pace::Wait && !due {
        // Start these writes, but avoid forcing a journal commit (or
        // waiting for an NFS reply) once per file on a slow destination.
        Pace::Submit
    } else {
        level
    }
}

fn page_size() -> u64 {
    static PAGE: OnceLock<u64> = OnceLock::new();
    *PAGE.get_or_init(|| {
        // SAFETY: this reads a process-independent system parameter.
        u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) })
            .unwrap_or(4096)
            .max(1)
    })
}

fn account(bytes: u64, piece: Piece) -> Pace {
    if bytes == 0 {
        return Pace::Off;
    }
    // A one-byte write into an empty file can still dirty an entire page.
    let page = page_size();
    let bytes = bytes.div_ceil(page).saturating_mul(page);
    let pace = sample(bytes);
    // Use cumulative data per writer. A hole can land at every interval
    // boundary, and concurrent range writes need not arrive in order.
    thread_local! { static SENT: Cell<u64> = const { Cell::new(0) }; }
    let before = SENT.with(|c| c.replace(c.get().saturating_add(bytes)));
    request(before, bytes, piece, pace, budget().allowance)
}

pub(super) fn range(
    file: &crate::write_gate::CachedFile,
    offset: u64,
    len: u64,
    dirty: u64,
) -> io::Result<()> {
    if dirty == 0 {
        return Ok(());
    }
    let Some(target) = file.stage_fs().and_then(Target::new) else {
        return Ok(());
    };
    // Holes count towards the logical end but only writes consume the budget.
    let piece = range_piece(file.declared(), offset, len);
    target.flush(file.file(), account(dirty, piece))
}

fn range_piece(size: Option<u64>, offset: u64, len: u64) -> Piece {
    if size == Some(offset.saturating_add(len)) {
        Piece::End
    } else {
        Piece::Range
    }
}

/// A stream can include blocks copied from a previous file. Charge only
/// data actually written, not blocks that were cloned.
pub(super) struct Stream {
    target: Target,
    pending: u64,
}

impl Stream {
    #[cfg(test)]
    pub(super) fn pending_bytes(&self) -> u64 {
        self.pending
    }

    pub(super) fn can_offload(&self) -> bool {
        self.target == Target::Nfs
    }

    pub(super) fn new(fs: u32) -> Option<Self> {
        Target::new(fs).map(Target::stream)
    }

    pub(super) fn piece(&mut self, file: &File, len: u64, last: bool) -> io::Result<()> {
        self.pending += len;
        // Submit the final piece after the length has been set.
        if !last && self.pending >= INTERVAL {
            self.finish(file)?;
        }
        Ok(())
    }

    pub(super) fn finish(&mut self, file: &File) -> io::Result<()> {
        self.target.flush(
            file,
            account(std::mem::take(&mut self.pending), Piece::Stream),
        )
    }
}

/// A sequential local copy can begin writing the next window while the
/// preceding window drains. Once a file has fallen behind, stay at that
/// pace through its end instead of alternating between stalls and bursts.
pub(super) struct Local {
    target: Target,
    submitted: u64,
    pending: u64,
    pace: Pace,
}

impl Local {
    pub(super) fn new(fs: u32) -> Option<Self> {
        Some(Self {
            target: Target::new(fs)?,
            submitted: 0,
            pending: 0,
            pace: Pace::Off,
        })
    }

    pub(super) fn advance(&mut self, file: &File, bytes: u64, last: bool) -> io::Result<()> {
        self.pending += bytes;
        if !last && self.pending >= INTERVAL / 2 {
            let n = std::mem::take(&mut self.pending);
            self.pace = self.pace.max(account(n, Piece::Stream));
            // Start the server's work before the file closes.
            if self.target == Target::Nfs {
                self.pace = self.pace.max(Pace::Submit);
            }
            if self.pace != Pace::Off {
                self.target.writeback(file, self.submitted, 0, false)?;
                if self.pace == Pace::Wait && self.submitted != 0 {
                    self.target.writeback(file, 0, self.submitted, true)?;
                }
            }
            self.submitted += n;
        }
        Ok(())
    }

    pub(super) fn finish(self, file: &File) -> io::Result<()> {
        self.target
            .flush(file, self.pace.max(account(self.pending, Piece::Stream)))
    }
}

pub(super) fn small(bytes: usize) -> bool {
    (1..SMALL as usize).contains(&bytes)
}

impl Target {
    pub(super) fn budget_small(self, bytes: usize) -> bool {
        small(bytes)
            && match self {
                Self::Disk => bytes as u64 <= BUFFER_UP_TO.load(Relaxed),
                Self::Overlay => bytes as u64 <= page_size(),
                Self::Nfs => false,
            }
    }

    // Keep tiny writes buffered so the kernel can combine them and clean
    // file metadata along with their pages. When the receiver has little
    // room, wait on one file per interval, never the entire filesystem.
    pub(super) fn next_small(self, file: &File, bytes: u64) -> io::Result<()> {
        if account(bytes, Piece::Hinted) == Pace::Wait {
            if bytes <= page_size() {
                optional(file.sync_data())?;
            } else {
                self.flush(file, Pace::Wait)?;
            }
        }
        Ok(())
    }

    pub(super) fn whole(self, file: &File, bytes: u64) -> io::Result<()> {
        self.flush(file, account(bytes, Piece::Whole))
    }

    /// A tiny staged file can request page release in the write itself. When
    /// unavailable, leave the ordinary write to the caller. A short write is
    /// safe to repeat here because this is an unpublished private file.
    pub(super) fn write_small(self, file: &File, data: &[u8]) -> io::Result<bool> {
        if current() == Pace::Off {
            return Ok(false);
        }
        if write_hint(file, data)? {
            self.flush(file, account(data.len() as u64, Piece::Hinted))?;
            return Ok(true);
        }
        Ok(false)
    }

    fn flush(self, file: &File, pace: Pace) -> io::Result<()> {
        match pace {
            Pace::Off => Ok(()),
            Pace::Submit => self.writeback(file, 0, 0, false),
            Pace::Wait => self.writeback(file, 0, 0, true),
        }
    }

    fn writeback(self, file: &File, offset: u64, len: u64, wait: bool) -> io::Result<()> {
        // A range request on the overlay can succeed without submitting
        // the upper file's dirty pages. OverlayFS forwards file advice and
        // fdatasync to the underlying file. Start with advice alone.
        if self == Self::Overlay {
            if wait && LOW_ROOM.load(Relaxed) {
                optional(file.sync_data())?;
            }
            release_pages(file, offset, len);
            return Ok(());
        }
        let mut flags = libc::SYNC_FILE_RANGE_WRITE;
        if wait {
            flags |= libc::SYNC_FILE_RANGE_WAIT_BEFORE | libc::SYNC_FILE_RANGE_WAIT_AFTER;
        }
        // SAFETY: the file stays open across both calls. A zero length
        // selects all bytes from offset through the current end of file.
        if unsafe { libc::sync_file_range(file.as_raw_fd(), offset as _, len as _, flags) } != 0 {
            return optional(Err(io::Error::last_os_error()));
        }
        if wait {
            release_pages(file, offset, len);
        }
        Ok(())
    }
}

// Pacing can be unavailable in a container or on the backing filesystem.
// A storage error while issuing or waiting for the write still matters.
fn optional(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(libc::ENOSYS | libc::EOPNOTSUPP | libc::ESPIPE | libc::EINVAL | libc::EPERM)
            ) =>
        {
            Ok(())
        }
        _ => result,
    }
}

fn release_pages(file: &File, offset: u64, len: u64) {
    // SAFETY: the descriptor stays open. Use this only on our own
    // unpublished stages. The kernel can ignore this advice.
    unsafe {
        libc::posix_fadvise(
            file.as_raw_fd(),
            offset as _,
            len as _,
            libc::POSIX_FADV_DONTNEED,
        );
    }
}

#[cfg(not(any(target_env = "gnu", target_env = "musl")))]
fn write_hint(_file: &File, _data: &[u8]) -> io::Result<bool> {
    Ok(false)
}

#[cfg(any(target_env = "gnu", target_env = "musl"))]
fn write_hint(file: &File, data: &[u8]) -> io::Result<bool> {
    let buf = libc::iovec {
        iov_base: data.as_ptr().cast_mut().cast(),
        iov_len: data.len(),
    };
    loop {
        // SAFETY: the kernel only reads the live data slice and the
        // descriptor is borrowed for the duration of this call.
        let n = unsafe { libc::pwritev2(file.as_raw_fd(), &buf, 1, 0, libc::RWF_DONTCACHE) };
        if n >= 0 {
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            if n as usize != data.len() {
                return Ok(false);
            }
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return match error.raw_os_error() {
            Some(libc::EOPNOTSUPP | libc::ENOSYS | libc::EINVAL | libc::EPERM) => Ok(false),
            _ => Err(error),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Seek, Write};
    use std::os::fd::OwnedFd;

    #[test]
    fn only_measured_linux_file_systems_are_paced() {
        for fs in [
            libc::EXT4_SUPER_MAGIC as u32,
            fs_caps::XFS_SUPER_MAGIC,
            fs_caps::BTRFS_SUPER_MAGIC,
            fs_caps::NFS_SUPER_MAGIC,
            libc::OVERLAYFS_SUPER_MAGIC as u32,
        ] {
            assert!(Stream::new(fs).is_some());
        }
        for fs in [0, libc::TMPFS_MAGIC as u32, 0x2fc12fc1] {
            assert!(Stream::new(fs).is_none());
        }
    }

    #[test]
    fn small_overlay_files_stay_buffered_through_one_page() {
        let page = page_size() as usize;
        assert!(!Target::Overlay.budget_small(0));
        assert!(Target::Overlay.budget_small(1));
        assert_eq!(Target::Overlay.budget_small(page), small(page));
        assert!(!Target::Overlay.budget_small(page + 1));
        assert!(!Target::Nfs.budget_small(1));
        assert!(!Target::Nfs.budget_small(page));
    }

    #[test]
    fn unavailable_pacing_is_optional_but_storage_errors_escape() {
        let report = |e| optional(Err(io::Error::from_raw_os_error(e)));
        for e in [libc::ENOSYS, libc::EOPNOTSUPP, libc::EPERM] {
            report(e).unwrap();
        }
        for e in [
            libc::EIO,
            libc::ENOSPC,
            libc::EDQUOT,
            libc::EUCLEAN,
            libc::ETIMEDOUT,
        ] {
            assert_eq!(report(e).unwrap_err().raw_os_error(), Some(e));
        }
    }

    #[test]
    fn offloaded_copies_do_not_request_client_writeback() {
        let nfs = Target::new(fs_caps::NFS_SUPER_MAGIC).unwrap();
        assert!(nfs.stream().can_offload());
        assert_eq!(nfs.stream().target, Target::Nfs);
        for fs in [libc::OVERLAYFS_SUPER_MAGIC as u32, fs_caps::XFS_SUPER_MAGIC] {
            let target = Target::new(fs).unwrap();
            assert!(!target.stream().can_offload());
            assert_eq!(target.stream().target, target);
        }
    }

    #[test]
    fn buffered_files_follow_the_pending_writes() {
        for initial in [128 * MIB, 1024 * MIB] {
            let budget = Budget::new(initial);
            for level in [Pace::Submit, Pace::Wait] {
                let allowed = |n| budget.buffered_limit(level, Some(n));
                assert_eq!(allowed(0), SMALL);
                assert_eq!(allowed(1), SMALL);
                assert_eq!(allowed(u64::MAX), page_size());
                assert_eq!(budget.buffered_limit(level, None), page_size());
                for pages in [1, 2, 4, 8, 16, 32, 64, 128] {
                    let threshold = initial / (4 * pages);
                    assert_eq!(allowed(threshold), (pages * page_size()).min(SMALL));
                    assert!(allowed(threshold - 1) >= allowed(threshold));
                    assert!(allowed(threshold) >= allowed(threshold + 1));
                }
            }
            assert_eq!(budget.buffered_limit(Pace::Off, None), SMALL);
            assert_eq!(budget.buffered_limit(Pace::Off, Some(u64::MAX)), SMALL);
        }
    }

    #[test]
    fn cached_input_leaves_room_for_writers_between_samples() {
        for mib in [16, 64, 160, 512, 896, 1024, 4096, 65536] {
            let b = Budget::new(mib * MIB);
            let remaining = b.cache_allowance() + 2 * b.stride;
            assert!(remaining <= b.initial / 2);
            assert_eq!(b.pace(Pace::Off, Some(remaining), 0), Pace::Wait);
        }
        let b = Budget::new(512 * MIB);
        let room = 88 * MIB;
        assert_eq!(b.pace(Pace::Off, Some(room), 0), Pace::Wait);
        assert_ne!(
            b.pace(Pace::Off, Some(room + b.cache_allowance()), 0),
            Pace::Wait
        );
    }

    #[test]
    fn clean_cache_releases_waits_and_late_writers_see_existing_pressure() {
        for initial in [128, 512, 4096, 65536] {
            let b = Budget::new(initial * MIB);
            let room = b.cache_allowance();
            assert!(room > 2 * b.stride);
            assert_eq!(b.feedback(Pace::Wait, Some(room), Some(0), 0), Pace::Off);
            assert_eq!(
                b.feedback(Pace::Wait, Some(room), Some(room / 8 - 1), 0),
                Pace::Off
            );
            assert_eq!(
                b.feedback(Pace::Off, Some(room), Some(room / 8), 0),
                Pace::Wait
            );
            assert_eq!(
                b.feedback(Pace::Off, Some(2 * b.stride), Some(0), 0),
                Pace::Wait
            );
        }
        let late = Budget::new(64 * MIB);
        assert_eq!(
            late.feedback(Pace::Off, Some(96 * MIB), Some(224 * MIB), 0),
            Pace::Wait
        );
        assert_eq!(
            late.feedback(Pace::Wait, Some(96 * MIB), Some(MIB), 0),
            Pace::Off
        );
    }

    #[test]
    fn pressure_depends_on_available_space_and_relaxes_after_recovery() {
        let small = Budget::new(160 * MIB);
        assert_eq!((small.submit_at, small.wait_at), (140 * MIB, 120 * MIB));
        let big = Budget::new(4096 * MIB);
        assert_eq!((big.submit_at, big.wait_at), (2160 * MIB, 1648 * MIB));
        for n in [
            0, 16, 64, 72, 128, 160, 256, 368, 479, 480, 481, 640, 1024, 4096, 65536,
        ] {
            for bytes in [(n * MIB).saturating_sub(1), n * MIB, n * MIB + 1] {
                let b = Budget::new(bytes);
                assert!(b.wait_at < b.submit_at && b.submit_at < b.initial);
                assert!((MIB..=32 * MIB).contains(&b.stride));
                assert_eq!(b.pace(Pace::Off, Some(b.submit_at + 1), 0), Pace::Off);
                assert_eq!(b.pace(Pace::Off, Some(b.submit_at), 0), Pace::Submit);
                assert_eq!(b.pace(Pace::Submit, Some(b.wait_at + 1), 0), Pace::Submit);
                assert_eq!(b.pace(Pace::Off, Some(b.wait_at), 0), Pace::Wait);
                let free = b.wait_at + b.margin;
                assert_eq!(b.pace(Pace::Wait, Some(free), 0), Pace::Wait);
                assert_eq!(b.pace(Pace::Wait, Some(free + 1), 0), Pace::Submit);
                let free = b.submit_at + b.margin;
                assert_eq!(b.pace(Pace::Submit, Some(free), 0), Pace::Submit);
                assert_eq!(b.pace(Pace::Submit, Some(free + 1), 0), Pace::Off);
                assert_eq!(b.pace(Pace::Off, None, b.initial / 8 - 1), Pace::Off);
                assert_eq!(b.pace(Pace::Off, None, b.initial / 8), Pace::Submit);
                assert_eq!(b.pace(Pace::Off, None, b.initial / 4), Pace::Wait);
            }
        }
    }

    #[test]
    fn writeback_counts_only_crossed_intervals() {
        let allowance = Budget::new(128 * MIB).allowance;
        assert_eq!(allowance, 16 * MIB);
        assert_eq!(Budget::new(32 * MIB).allowance, 8 * MIB);
        let whole = |pos, n| request(pos, n, Piece::Whole, Pace::Wait, allowance);
        assert_eq!(whole(0, INTERVAL - 1), Pace::Off);
        assert_eq!(whole(0, allowance - 1), Pace::Wait);
        assert_eq!(whole(allowance - 1, 1), Pace::Wait);
        assert_eq!(whole(allowance, 1), Pace::Submit);
        assert_eq!(whole(allowance, u64::MAX), Pace::Wait);
        assert_eq!(whole(allowance, SMALL - 1), Pace::Submit);
        assert_eq!(whole(allowance, SMALL), Pace::Submit);
        assert_eq!(whole(allowance, INTERVAL - 1), Pace::Submit);
        assert_eq!(whole(allowance, INTERVAL), Pace::Wait);
        for action in [Pace::Off, Pace::Submit, Pace::Wait] {
            for piece in [Piece::Range, Piece::Hinted] {
                assert_eq!(
                    request(1, INTERVAL - 2, piece, action, allowance),
                    Pace::Off
                );
                assert_eq!(request(1, INTERVAL - 1, piece, action, allowance), action);
                assert_eq!(request(1, INTERVAL, piece, action, allowance), action);
            }
        }
    }

    #[test]
    fn final_ranges_count_their_writes_and_end_at_the_logical_length() {
        let initial = 2 * INTERVAL;
        let size = initial + 2 * MIB;
        let account = |len| {
            let piece = range_piece(Some(size), initial, len);
            request(initial, 4096, piece, Pace::Wait, initial)
        };
        // A 4 KiB write followed by zeros ends the file in the second case.
        assert_eq!(account(MIB), Pace::Off);
        assert_eq!(account(2 * MIB), Pace::Submit);
        assert!(matches!(range_piece(None, initial, 2 * MIB), Piece::Range));
    }

    #[test]
    fn each_batch_path_shares_waits_across_files_of_different_sizes() {
        for piece in [Piece::Stream, Piece::Whole, Piece::End, Piece::Hinted] {
            for size in [4096, SMALL, MIB, 4 * MIB] {
                let waits = (0..4 * INTERVAL / size)
                    .filter(|i| request(i * size, size, piece, Pace::Wait, 16 * MIB) == Pace::Wait)
                    .count();
                assert_eq!(waits, 4);
            }
        }
    }

    #[test]
    fn a_partial_interval_of_small_writes_only_submits_at_the_boundary() {
        assert!(!small(0));
        assert!(small(SMALL as usize - 1));
        assert!(!small(SMALL as usize));
        assert!(!small(SMALL as usize + 1));
        let next = |before, n| request(before, n, Piece::Hinted, Pace::Wait, 0);
        assert_eq!(next(0, SMALL - 1), Pace::Off);
        assert_eq!(next(INTERVAL - SMALL, SMALL - 1), Pace::Off);
        assert_eq!(next(INTERVAL - SMALL + 1, SMALL - 1), Pace::Wait);
        assert_eq!(next(INTERVAL - SMALL + 2, SMALL - 1), Pace::Wait);
        assert_eq!(next(INTERVAL, SMALL - 1), Pace::Off);
    }

    #[test]
    fn staged_write_hint_and_ordinary_fallback_preserve_the_same_bytes() {
        let dir = crate::test_support::tempdir().unwrap();
        let path = dir.path().join("stage");
        let file = File::create(&path).unwrap();
        let data = vec![37; 17_143];
        if !write_hint(&file, &data).unwrap() {
            use std::os::unix::fs::FileExt;
            file.write_all_at(&data, 0).unwrap();
        }
        Target::Disk.flush(&file, Pace::Wait).unwrap();
        assert_eq!(std::fs::read(path).unwrap(), data);
    }

    #[test]
    fn patched_stream_counts_only_bytes_written_to_the_stage() {
        let dir = crate::test_support::tempdir().unwrap();
        let file = File::create(dir.path().join("patch")).unwrap();
        let mut stream = Target::Disk.stream();
        stream.piece(&file, 3 * MIB, false).unwrap();
        stream.piece(&file, 5 * MIB - 1, false).unwrap();
        assert_eq!(stream.pending, 8 * MIB - 1);
        stream.piece(&file, 1, false).unwrap();
        assert_eq!(stream.pending, 0);
        stream.piece(&file, 2 * MIB, false).unwrap();
        stream.piece(&file, 6 * MIB, true).unwrap();
        assert_eq!(stream.pending, 8 * MIB);
        stream.finish(&file).unwrap();
        assert_eq!(stream.pending, 0);
        stream.finish(&file).unwrap();
        assert_eq!(stream.pending, 0);
    }

    #[test]
    fn holes_at_interval_boundaries_do_not_hide_data_written_earlier() {
        let mut data = 0;
        let mut waits = 0;
        // 192 MiB in 1 MiB requests. Each 8 MiB ends with two holes.
        for _ in 0..24 {
            for n in [MIB, MIB, MIB, MIB, MIB, MIB, 0, 0] {
                if request(data, n, Piece::Range, Pace::Wait, 16 * MIB) == Pace::Wait {
                    assert_ne!(n, 0);
                    waits += 1;
                }
                data += n;
            }
        }
        assert_eq!(data, 144 * MIB);
        assert_eq!(waits, 18);
    }

    #[test]
    fn count_the_bytes_in_final_ranges_across_files() {
        let mut data = 0;
        let mut next = |n, piece| {
            let level = request(data, n, piece, Pace::Wait, 16 * MIB);
            data += n;
            level
        };
        for i in 1..=4096 {
            let got = next(4096, Piece::End);
            if i % 2048 == 0 {
                assert_eq!(got, Pace::Wait);
            } else {
                assert_eq!(got, Pace::Off);
            }
        }
        assert_eq!(next(48 * MIB, Piece::Range), Pace::Wait);
        assert_eq!(next(1, Piece::End), Pace::Submit);
        assert_eq!(next(INTERVAL - 1, Piece::End), Pace::Wait);
        assert_eq!(next(1, Piece::Stream), Pace::Submit);
        assert_eq!(data, 72 * MIB + 1);
    }

    #[test]
    fn writeback_preserves_file_contents_and_ignores_unsupported_files() {
        let dir = crate::test_support::tempdir().unwrap();
        let path = dir.path().join("data");
        let mut file = File::create(&path).unwrap();
        let contents = vec![3; 128 << 10];
        file.write_all(&contents).unwrap();
        let position = file.stream_position().unwrap();
        let (_reader, writer) = std::io::pipe().unwrap();
        let pipe = File::from(OwnedFd::from(writer));
        for wait in [false, true] {
            Target::Disk.writeback(&file, 0, 0, wait).unwrap();
            Target::Overlay.writeback(&file, 0, 0, wait).unwrap();
            assert_eq!(file.stream_position().unwrap(), position);
            assert_eq!(std::fs::read(&path).unwrap(), contents);
            Target::Disk.writeback(&pipe, 0, 0, wait).unwrap();
        }
    }
}
