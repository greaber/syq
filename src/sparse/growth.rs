//! A request can end in a hole and a different worker's write can then
//! allocate that hole on APFS. Remember only cleared, whole blocks until
//! the file grows past them. The file's final length is still set elsewhere.
use super::{block_size, punch, RangeWriter};
use std::{
    fs::File,
    io,
    ops::Range,
    sync::{Condvar, Mutex},
};

#[derive(Debug, Default)]
pub(crate) struct Growth {
    ranges: Mutex<Ranges>,
    finished: Condvar,
}

#[derive(Debug, Default)]
struct Ranges {
    /// Ordered, disjoint and coalesced, including across requests.
    holes: Vec<Range<u64>>,
    /// Only a retransmission can overlap an active write.
    active: Vec<Range<u64>>,
    #[cfg(test)]
    on_overlap: Option<std::sync::mpsc::Sender<()>>,
    /// A size change retires pending cleanup from the earlier declaration.
    generation: u64,
}

impl Growth {
    pub(crate) fn reset(&self) {
        let mut ranges = self.ranges.lock().unwrap();
        ranges.holes.clear();
        ranges.generation = ranges.generation.wrapping_add(1);
        self.finished.notify_all();
    }

    pub(crate) fn write<'a, T>(
        &'a self,
        writer: &mut RangeWriter<'a>,
        range: Range<u64>,
        apply: impl FnOnce(&mut RangeWriter<'_>) -> io::Result<T>,
    ) -> io::Result<T> {
        // A retry can arrive on another connection before the first
        // request has finished. Order only intersecting writes, including
        // their cleanup. Neither waiting nor writing holds the mutex.
        let mut ranges = self.ranges.lock().unwrap();
        let generation = ranges.generation;
        while ranges.overlaps(&range) {
            #[cfg(test)]
            if let Some(waiting) = ranges.on_overlap.take() {
                waiting.send(()).unwrap();
            }
            ranges = self.finished.wait(ranges).unwrap();
            if generation != ranges.generation {
                return Err(io::Error::other("file size changed while waiting to write"));
            }
        }
        ranges.begin(writer.file, &range)?;
        drop(ranges);
        writer.growth = Some((self, generation));
        let result = apply(writer);
        writer.growth = None;
        let mut ranges = self.ranges.lock().unwrap();
        let index = ranges.active.iter().position(|r| *r == range).unwrap();
        ranges.active.swap_remove(index);
        self.finished.notify_all();
        if ranges.generation == generation {
            if let Some(hole) = writer.take_pending() {
                ranges.remember(hole);
            }
        }
        // Another worker may already have extended the file while this
        // request was finishing. The last worker to finish always checks.
        let cleanup = ranges.reclaim(writer.file);
        let value = result?;
        cleanup?;
        Ok(value)
    }

    /// A change in the declared size can invalidate a hole even within
    /// a single request. Check under the same lock that retires holes.
    pub(super) fn after_write(
        &self,
        file: &File,
        generation: u64,
        pending: Option<Range<u64>>,
    ) -> io::Result<()> {
        let mut ranges = self.ranges.lock().unwrap();
        if let Some(hole) = pending {
            if ranges.generation == generation {
                punch(file, hole.start, hole.end - hole.start)?;
            }
        }
        // Don't wait for later writes in this request, which may need
        // the space currently occupied by gaps from earlier requests.
        ranges.reclaim(file)
    }
}

impl Ranges {
    fn overlaps(&self, range: &Range<u64>) -> bool {
        self.active
            .iter()
            .any(|r| r.start < range.end && range.start < r.end)
    }

    fn begin(&mut self, file: &File, range: &Range<u64>) -> io::Result<()> {
        // A retry can write data where a previous request left zeros.
        // Forget every whole block it might touch, including its edges.
        let first = self.holes.partition_point(|h| h.end <= range.start);
        let last = self.holes.partition_point(|h| h.start < range.end);
        if first < last {
            let block = block_size(file)?;
            let left = self.holes[first].start..range.start - range.start % block;
            let right = range.end.next_multiple_of(block)..self.holes[last - 1].end;
            self.holes.splice(
                first..last,
                [left, right].into_iter().filter(|r| !r.is_empty()),
            );
        }
        self.active.push(range.clone());
        Ok(())
    }

    fn remember(&mut self, mut hole: Range<u64>) {
        let first = self.holes.partition_point(|h| h.end < hole.start);
        let last = self.holes.partition_point(|h| h.start <= hole.end);
        if first < last {
            hole.start = hole.start.min(self.holes[first].start);
            hole.end = hole.end.max(self.holes[last - 1].end);
        }
        self.holes.splice(first..last, [hole]);
    }

    fn reclaim(&mut self, file: &File) -> io::Result<()> {
        if !self.holes.is_empty() {
            let len = file.metadata()?.len();
            let count = self.holes.partition_point(|h| h.end < len);
            for hole in &self.holes[..count] {
                punch(file, hole.start, hole.end - hole.start)?;
            }
            self.holes.drain(..count);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sparse::HoleWrite;
    use std::os::unix::fs::{FileExt, MetadataExt};

    #[test]
    fn adjacent_holes_coalesce_and_a_retry_keeps_every_block_it_touches() {
        let dir = crate::test_support::tempdir().unwrap();
        let file = File::create(dir.path().join("file")).unwrap();
        let block = block_size(&file).unwrap();
        let mut ranges = Ranges::default();
        for i in [3, 0, 1, 4, 2] {
            ranges.remember(i * block..(i + 1) * block);
        }
        assert_eq!(ranges.holes.len(), 1);
        assert_eq!(ranges.holes[0], 0..5 * block);
        ranges
            .begin(&file, &(2 * block - 1..2 * block + 1))
            .unwrap();
        assert_eq!(ranges.holes, [0..block, 3 * block..5 * block]);
    }

    #[test]
    fn a_concurrent_extension_can_finish_before_the_hole_request_returns() {
        let dir = crate::test_support::tempdir().unwrap();
        let path = dir.path().join("file");
        let file = File::create(&path).unwrap();
        file.write_all_at(b"head", 0).unwrap();
        let end = 2 << 20;
        let growth = Growth::default();
        // The second worker must be able to finish while the first is in
        // its write callback. Use Growth directly to bypass the test gate.
        growth
            .write(&mut HoleWrite::Punch.writer(&file), 4..end, |writer| {
                writer.gap(4, end - 4)?;
                std::thread::scope(|scope| {
                    scope
                        .spawn(|| {
                            growth.write(&mut HoleWrite::Punch.writer(&file), end..end + 4, |_| {
                                file.write_all_at(b"tail", end)
                            })
                        })
                        .join()
                        .unwrap()
                })
            })
            .unwrap();
        file.sync_all().unwrap();
        let meta = file.metadata().unwrap();
        assert!(meta.blocks() * 512 < meta.len() / 4);
        let bytes = std::fs::read(path).unwrap();
        assert_eq!(&bytes[..4], b"head");
        assert!(bytes[4..end as usize].iter().all(|&b| b == 0));
        assert_eq!(&bytes[end as usize..], b"tail");
    }

    #[test]
    fn a_size_change_after_the_tail_write_invalidates_the_local_punch() {
        let dir = crate::test_support::tempdir().unwrap();
        let path = dir.path().join("file");
        let file = File::create(&path).unwrap();
        let growth = Growth::default();
        let end = 64 << 10;
        growth
            .write(&mut HoleWrite::Punch.writer(&file), 0..end + 4, |writer| {
                writer.gap(0, end)?;
                file.write_all_at(b"tail", end)?;
                growth.reset();
                file.write_all_at(b"data", 0)?;
                writer.finish_write(Ok(()))
            })
            .unwrap();
        let bytes = std::fs::read(path).unwrap();
        assert_eq!(&bytes[..4], b"data");
        assert_eq!(&bytes[end as usize..], b"tail");
    }

    #[test]
    fn the_first_extending_write_reclaims_an_earlier_request_before_the_next_write() {
        let dir = crate::test_support::tempdir().unwrap();
        let file = File::create(dir.path().join("file")).unwrap();
        let growth = Growth::default();
        let end = 2 << 20;
        growth
            .write(&mut HoleWrite::Punch.writer(&file), 0..end, |writer| {
                writer.gap(0, end)
            })
            .unwrap();
        growth
            .write(
                &mut HoleWrite::Punch.writer(&file),
                end..end + 8,
                |writer| {
                    writer.write_data(b"more", end)?;
                    file.sync_all()?;
                    assert!(file.metadata()?.blocks() * 512 < end / 4);
                    assert!(growth.ranges.lock().unwrap().holes.is_empty());
                    writer.write_data(b"tail", end + 4)
                },
            )
            .unwrap();
    }

    #[test]
    fn a_retransmission_waits_for_the_original_hole_unless_the_size_changes() {
        let dir = crate::test_support::tempdir().unwrap();
        let path = dir.path().join("file");
        let file = File::create(&path).unwrap();
        let growth = Growth::default();
        let end = 64 << 10;
        for reset in [true, false] {
            let (waiting, blocked) = std::sync::mpsc::channel();
            growth.ranges.lock().unwrap().on_overlap = Some(waiting);
            std::thread::scope(|scope| {
                growth
                    .write(&mut HoleWrite::Punch.writer(&file), 0..end, |writer| {
                        writer.gap(0, end)?;
                        scope.spawn(|| {
                            let result =
                                growth.write(&mut HoleWrite::Punch.writer(&file), 0..4, |retry| {
                                    retry.write_data(b"data", 0)
                                });
                            assert_eq!(result.is_err(), reset);
                        });
                        blocked.recv().unwrap();
                        if reset {
                            growth.reset();
                        }
                        Ok(())
                    })
                    .unwrap();
            });
            if reset {
                assert!(growth.ranges.lock().unwrap().holes.is_empty());
                assert_eq!(file.metadata().unwrap().len(), 0);
            }
        }
        growth
            .write(
                &mut HoleWrite::Punch.writer(&file),
                end..end + 4,
                |writer| writer.write_data(b"tail", end),
            )
            .unwrap();
        file.sync_all().unwrap();
        assert!(file.metadata().unwrap().blocks() * 512 < end / 4);
        assert_eq!(&std::fs::read(&path).unwrap()[..4], b"data");
    }
}
