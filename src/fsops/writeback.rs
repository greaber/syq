//! Pace staged writes to XFS when the receiver has little memory. Request
//! writeback before dirty pages can crowd out the copy's buffers. Waiting
//! occasionally matters on slower devices, where submission alone lets the
//! backlog keep growing. This controls memory use. It does not ensure durable storage.

use super::fs_caps;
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

    fn batch_allowance(self) -> u64 {
        // Cover at most one ordinary whole-file batch without separate I/O.
        (self.cache_share / 2).clamp(4 << 20, crate::transfer_tuning::DEFAULT_BATCH_BYTES)
    }

    fn request(self, counter: &Cell<u64>, bytes: u64, kind: Piece) -> Option<bool> {
        if bytes == 0 {
            return None;
        }
        let before = counter.get();
        let after = before.saturating_add(bytes);
        counter.set(after);
        let due = self.crosses(before, after);
        let submit = match kind {
            Piece::Stream => true,
            Piece::Whole => after > self.batch_allowance(),
            Piece::End => due || after > self.batch_allowance(),
            Piece::Range | Piece::Allocated => due,
        };
        submit.then_some(due && (!matches!(kind, Piece::Allocated) || after >= self.cache_share))
    }

    fn account(self, file: &File, bytes: u64, kind: Piece) -> io::Result<()> {
        // Count actual data across requests on this receiving thread. Holes
        // and out-of-order ranges can straddle every fixed file offset.
        thread_local! {
            static SENT: Cell<u64> = const { Cell::new(0) };
        }
        if let Some(wait) = SENT.with(|counter| self.request(counter, bytes, kind)) {
            submit(file, wait)?;
        }
        Ok(())
    }
}

/// Count writes to the stage, including blocks copied into it by hand.
/// A block already present in a seeded stage needs no further write.
pub(super) struct Stream {
    plan: Plan,
    pending: u64,
}

impl Stream {
    pub(super) fn new(file_system: u32) -> Option<Self> {
        Plan::for_stage(file_system).map(|plan| Self { plan, pending: 0 })
    }

    pub(super) fn piece(&mut self, file: &File, len: u64, last: bool) -> io::Result<()> {
        self.pending += len;
        // Submit the last run after setting the final file length.
        if !last && self.pending >= self.plan.interval {
            self.finish(file)?;
        }
        Ok(())
    }

    pub(super) fn finish(&mut self, file: &File) -> io::Result<()> {
        self.plan
            .account(file, std::mem::take(&mut self.pending), Piece::Stream)
    }
}

#[derive(Clone, Copy)]
enum Piece {
    Whole,
    Stream,
    Range,
    End,
    Allocated,
}

pub(super) fn enabled() -> bool {
    Plan::current().is_some()
}

pub(super) fn whole(file: &File, size: u64, dev: u64) -> io::Result<()> {
    let Some(plan) = Plan::current() else {
        return Ok(());
    };
    if size != 0 {
        let key = super::file_system_key(file, dev);
        if super::file_system_traits(file, key).file_system_type == fs_caps::XFS_SUPER_MAGIC {
            plan.account(file, size, Piece::Whole)?;
        }
    }
    Ok(())
}

pub(super) fn range(
    file: &crate::write_gate::CachedFile,
    offset: u64,
    len: u64,
    dirty: u64,
) -> io::Result<()> {
    let Some(plan) = Plan::current() else {
        return Ok(());
    };
    if dirty == 0 || !file.is_xfs() {
        return Ok(());
    }
    let kind = if dirty < len {
        Piece::Allocated
    } else if file.declared() == Some(offset.saturating_add(len)) {
        Piece::End
    } else {
        Piece::Range
    };
    plan.account(file.file(), dirty, kind)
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
        assert_eq!(plan.batch_allowance(), 16 * MIB);
        let sent = Cell::new(0);
        let whole = |size| plan.request(&sent, size, Piece::Whole);
        assert_eq!(whole(16 * MIB - 1), None);
        assert_eq!(whole(1), None);
        assert_eq!(whole(1), Some(false));
        assert_eq!(whole(u64::MAX), Some(true));
        assert_eq!(
            Plan::for_memory(32 * MIB).unwrap().batch_allowance(),
            8 * MIB
        );
        let cleared = Cell::new(0);
        let piece = |bytes| plan.request(&cleared, bytes, Piece::Allocated);
        assert_eq!(piece(8 * MIB - 1), None);
        assert_eq!(piece(1), Some(false));
        assert_eq!(piece(56 * MIB - 1), Some(false));
        assert_eq!(piece(1), Some(true));
        assert_eq!(piece(1), None);
        assert_eq!(piece(8 * MIB - 2), None);
        assert_eq!(piece(1), Some(true));
        let step = plan.interval;
        assert!(!plan.crosses(0, step - 1));
        assert!(plan.crosses(step - 1, step));
        assert!(plan.crosses(step - 1, step + 1));
        assert!(!plan.crosses(step, step + 1));
        assert!(plan.crosses(step + 1, 2 * step + 1));
    }

    #[test]
    fn patched_stream_counts_only_bytes_written_to_the_stage() {
        let dir = crate::test_support::tempdir().unwrap();
        let file = File::create(dir.path().join("patch")).unwrap();
        let plan = Plan::for_memory(160 * MIB).unwrap();
        let mut stream = Stream { plan, pending: 0 };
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
        let plan = Plan::for_memory(128 * MIB).unwrap();
        let data = Cell::new(0);
        let mut requests = Vec::new();
        // 192 MiB in 1 MiB requests. Each 8 MiB ends with two holes.
        for _ in 0..24 {
            for _ in 0..6 {
                if let Some(wait) = plan.request(&data, MIB, Piece::Range) {
                    requests.push(wait);
                }
            }
            for _ in 0..2 {
                assert_eq!(plan.request(&data, 0, Piece::Allocated), None);
            }
        }
        assert_eq!(data.get(), 144 * MIB);
        assert_eq!(requests.len(), 18);
        assert_eq!(requests.iter().filter(|&&wait| wait).count(), 18);
    }

    #[test]
    fn count_the_bytes_in_final_ranges_across_files() {
        let plan = Plan::for_memory(128 * MIB).unwrap();
        let data = Cell::new(0);
        for i in 1..=4096 {
            let got = plan.request(&data, 4096, Piece::End);
            if i % 2048 == 0 {
                assert_eq!(got, Some(true));
            } else {
                assert_eq!(got, None);
            }
        }
        assert_eq!(data.get(), 16 * MIB);
        assert_eq!(plan.request(&data, 48 * MIB, Piece::Range), Some(true));
        assert_eq!(plan.request(&data, 1, Piece::End), Some(false));
        assert_eq!(plan.request(&data, 8 * MIB - 1, Piece::End), Some(true));
        assert_eq!(plan.request(&data, 1, Piece::Stream), Some(false));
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
