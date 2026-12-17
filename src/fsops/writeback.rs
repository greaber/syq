//! Pace staged writes to XFS when the receiver has little memory. Request
//! writeback before dirty pages can crowd out the copy's buffers. Waiting
//! occasionally matters on slower devices, where submission alone lets the
//! backlog keep growing. This controls memory use. It does not ensure durable storage.

use super::{fs_caps, opened_file_system};
use crate::resources::Capacity;
use std::cell::Cell;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::sync::OnceLock;

#[derive(Clone, Copy, Debug)]
pub(super) struct Plan {
    interval: u64,
    cache_share: u64,
}

impl Plan {
    fn for_memory(bytes: u64) -> Option<Self> {
        // With room for four compact workers or more, the kernel's own
        // writeback usually kept pace in the XFS comparisons.
        let workers = Capacity::estimate(bytes, u64::MAX).workers() as u64;
        (workers < 4).then_some(Self {
            interval: (8 << 20) * workers,
            // Budget half the initial headroom across the estimated writers.
            cache_share: bytes / (2 * workers),
        })
    }

    fn current() -> Option<Self> {
        static PLAN: OnceLock<Option<Plan>> = OnceLock::new();
        *PLAN.get_or_init(|| Self::for_memory(Capacity::initial_memory()))
    }

    pub(super) fn for_stage(file_system: u32) -> Option<Self> {
        (file_system == fs_caps::XFS_SUPER_MAGIC)
            .then(Self::current)
            .flatten()
    }

    fn crosses(self, offset: u64, end: u64) -> bool {
        offset / self.interval != end / self.interval
    }

    /// The last piece is counted at publication, after setting the length.
    pub(super) fn piece(self, file: &File, offset: u64, end: u64, size: u64) -> io::Result<()> {
        if end < size && self.crosses(offset, end) {
            self.written(file, self.interval)?;
        }
        Ok(())
    }

    pub(super) fn finish(self, file: &File, size: u64) -> io::Result<()> {
        if size != 0 {
            self.written(file, (size - 1) % self.interval + 1)?;
        }
        Ok(())
    }

    fn within_first_batch(self, previous: &Cell<u64>, size: u64) -> bool {
        let total = previous.get().saturating_add(size);
        previous.set(total);
        // Cover at most one ordinary whole-file batch without separate I/O.
        total <= (self.cache_share / 2).clamp(4 << 20, crate::transfer_tuning::DEFAULT_BATCH_BYTES)
    }

    fn sparse_wait(self, counter: &Cell<u64>, data: u64) -> Option<bool> {
        // XFS already allocated the gaps. Count only the pages that
        // received data. Start writes during a short transfer too, but
        // only wait after using the writer's share of available memory.
        let before = counter.get();
        let after = before.saturating_add(data);
        counter.set(after);
        self.crosses(before, after)
            .then_some(after >= self.cache_share)
    }

    fn written(self, file: &File, recent: u64) -> io::Result<()> {
        // One counter per receiving thread, across files. Intervals can
        // cross request boundaries and ranges can arrive out of order.
        // This only estimates the rate of writes.
        thread_local! {
            static SENT: Cell<u64> = const { Cell::new(0) };
        }
        let count = SENT.get().saturating_add(recent);
        let wait = count >= self.interval;
        SENT.set(count % self.interval);
        submit(file, wait)
    }
}

/// A whole file needs no intermediate request.
pub(super) fn whole(file: &File, size: u64, dev: u64) -> io::Result<()> {
    let Some(plan) = Plan::current() else {
        return Ok(());
    };
    if size != 0 {
        let key = super::file_system_key(file, dev);
        if super::file_system_traits(file, key).file_system_type == fs_caps::XFS_SUPER_MAGIC {
            // A short whole-file batch fits in the same allowance.
            // Avoid turning a small tree into a separate I/O per file.
            thread_local! {
                static WARMUP: Cell<u64> = const { Cell::new(0) };
            }
            if !WARMUP.with(|used| plan.within_first_batch(used, size)) {
                plan.written(file, size)?;
            }
        }
    }
    Ok(())
}

pub(super) fn range(
    file: &File,
    offset: u64,
    len: u64,
    size: Option<u64>,
    dirty: u64,
) -> io::Result<()> {
    let Some(plan) = Plan::current() else {
        return Ok(());
    };
    if dirty < len {
        thread_local! {
            static ALLOCATED: Cell<u64> = const { Cell::new(0) };
        }
        if let Some(wait) = ALLOCATED.with(|counter| plan.sparse_wait(counter, dirty)) {
            submit(file, wait)?;
        }
        return Ok(());
    }
    let end = offset.saturating_add(len);
    if len != 0
        && (plan.crosses(offset, end) || size == Some(end))
        && opened_file_system(file)
            .is_ok_and(|(_, traits)| traits.file_system_type == fs_caps::XFS_SUPER_MAGIC)
    {
        plan.written(file, plan.interval)?;
    }
    Ok(())
}

fn submit(file: &File, wait: bool) -> io::Result<()> {
    let mut flags = libc::SYNC_FILE_RANGE_WRITE;
    if wait {
        flags |= libc::SYNC_FILE_RANGE_WAIT_BEFORE | libc::SYNC_FILE_RANGE_WAIT_AFTER;
    }
    // SAFETY: the borrowed descriptor stays open for this call. Zero
    // offset and length select all data through the current end of file.
    if unsafe { libc::sync_file_range(file.as_raw_fd(), 0, 0, flags) } != 0 {
        // An unavailable hint is harmless. Propagate storage failures
        // reported here. Errors arriving later can still go unobserved.
        let error = io::Error::last_os_error();
        if matches!(
            error.raw_os_error(),
            Some(libc::EIO | libc::ENOSPC | libc::EDQUOT | libc::EUCLEAN)
        ) {
            return Err(error);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Seek, Write};
    use std::os::fd::OwnedFd;

    const MIB: u64 = 1 << 20;

    #[test]
    fn early_writeback_with_fewer_than_four_workers() {
        for (bytes, interval) in [
            (0, 8),
            (72 * MIB - 1, 8),
            (72 * MIB, 8),
            (256 * MIB - 1, 8),
            (256 * MIB, 16),
            (256 * MIB + 1, 16),
            (368 * MIB - 1, 16),
            (368 * MIB, 24),
            (368 * MIB + 1, 24),
            (480 * MIB - 1, 24),
            (480 * MIB, 0),
            (480 * MIB + 1, 0),
            (4096 * MIB, 0),
            (u64::MAX, 0),
        ] {
            assert_eq!(
                Plan::for_memory(bytes).map_or(0, |p| p.interval),
                interval * MIB,
                "{bytes}"
            );
        }
        assert!(Plan::for_stage(0).is_none());
    }

    #[test]
    fn writeback_counts_only_crossed_intervals() {
        let plan = Plan::for_memory(128 * MIB).unwrap();
        assert_eq!(plan.cache_share, 64 * MIB);
        let sent = Cell::new(0);
        assert!(plan.within_first_batch(&sent, 16 * MIB - 1));
        assert!(plan.within_first_batch(&sent, 1));
        assert!(!plan.within_first_batch(&sent, 1));
        assert!(!plan.within_first_batch(&sent, u64::MAX));
        let small = Plan::for_memory(32 * MIB).unwrap();
        let shorter = Cell::new(0);
        assert!(small.within_first_batch(&shorter, 8 * MIB));
        assert!(!small.within_first_batch(&shorter, 1));
        let cleared = Cell::new(0);
        assert_eq!(plan.sparse_wait(&cleared, 8 * MIB - 1), None);
        assert_eq!(plan.sparse_wait(&cleared, 1), Some(false));
        assert_eq!(plan.sparse_wait(&cleared, 56 * MIB - 1), Some(false));
        assert_eq!(plan.sparse_wait(&cleared, 1), Some(true));
        assert_eq!(plan.sparse_wait(&cleared, 1), None);
        assert_eq!(plan.sparse_wait(&cleared, 8 * MIB - 2), None);
        assert_eq!(plan.sparse_wait(&cleared, 1), Some(true));
        let step = plan.interval;
        assert!(!plan.crosses(0, step - 1));
        assert!(plan.crosses(step - 1, step));
        assert!(plan.crosses(step - 1, step + 1));
        assert!(!plan.crosses(step, step + 1));
        assert!(plan.crosses(step + 1, 2 * step + 1));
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
            submit(&file, wait).unwrap();
            assert_eq!(file.stream_position().unwrap(), position);
            assert_eq!(std::fs::read(&path).unwrap(), contents);
            submit(&pipe, wait).unwrap();
        }
    }
}
