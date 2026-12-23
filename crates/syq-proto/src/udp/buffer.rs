//! Stream data waiting to be acknowledged, and stream data arriving out of
//! order.

use super::ranges::RangeSet;
use std::collections::VecDeque;

/// Written data that the peer has not acknowledged yet, by stream offset.
#[derive(Default)]
pub(super) struct SendBuffer {
    /// Each chunk with the stream offset it starts at.
    chunks: VecDeque<(u64, Vec<u8>)>,
    end: u64,
}

impl SendBuffer {
    /// The stream offset the next chunk starts at.
    pub(super) fn end(&self) -> u64 {
        self.end
    }

    pub(super) fn push(&mut self, chunk: Vec<u8>) {
        if !chunk.is_empty() {
            let start = self.end;
            self.end += chunk.len() as u64;
            self.chunks.push_back((start, chunk));
        }
    }

    /// Append `start..end` of the stream to `out`.
    pub(super) fn copy_to(&self, start: u64, end: u64, out: &mut Vec<u8>) {
        assert!(end <= self.end, "sending data that was never written");
        let mut next = start;
        let mut at = self
            .chunks
            .partition_point(|(from, chunk)| from + chunk.len() as u64 <= start);
        while next < end {
            let (from, chunk) = &self.chunks[at];
            assert!(*from <= next, "sending data that was already released");
            let skip = (next - from) as usize;
            let take = (chunk.len() - skip).min((end - next) as usize);
            out.extend_from_slice(&chunk[skip..skip + take]);
            next += take as u64;
            at += 1;
        }
    }

    /// Everything before `offset` was acknowledged and is no longer needed.
    pub(super) fn release(&mut self, offset: u64) {
        while self
            .chunks
            .front()
            .is_some_and(|(from, chunk)| from + chunk.len() as u64 <= offset)
        {
            self.chunks.pop_front();
        }
    }
}

const BLOCK: usize = 64 * 1024;

/// Read blocks a connection keeps for what arrives next. Fresh memory costs
/// as much time as decrypting what goes into it.
const SPARE: usize = 16;

/// Arrived stream data on its way to the reader.
pub struct Segment {
    data: Vec<u8>,
    start: usize,
}

impl Segment {
    pub fn bytes(&self) -> &[u8] {
        &self.data[self.start..]
    }

    /// Drop the first `count` bytes, which the reader took.
    pub fn advance(&mut self, count: usize) {
        self.start += count;
        assert!(self.start <= self.data.len());
    }

    /// The storage of data that was read, if it can be used again.
    pub(super) fn into_block(self) -> Option<Vec<u8>> {
        (self.data.len() == BLOCK).then_some(self.data)
    }
}

/// Received data from the first byte not yet handed on, with any gaps.
#[derive(Default)]
pub(super) struct ReceiveBuffer {
    /// Everything before this stream offset was handed on.
    taken: u64,
    /// What has arrived at or after `taken`.
    present: RangeSet,
    /// Storage from the block that holds `taken`; blocks nothing has
    /// arrived for are absent.
    blocks: VecDeque<Option<Vec<u8>>>,
    /// Blocks to use again. What they hold is stale.
    spare: Vec<Vec<u8>>,
}

impl ReceiveBuffer {
    pub(super) fn taken(&self) -> u64 {
        self.taken
    }

    /// Bytes present and not handed on.
    #[cfg(test)]
    pub(super) fn held(&self) -> u64 {
        self.present.iter().map(|(start, end)| end - start).sum()
    }

    /// The end of the data that has arrived without a gap.
    pub(super) fn contiguous(&self) -> u64 {
        self.present
            .first()
            .filter(|range| range.0 <= self.taken)
            .map_or(self.taken, |range| range.1)
    }

    /// Store `data`, which belongs at stream offset `offset`. Returns how many
    /// of its bytes are new.
    pub(super) fn write(&mut self, offset: u64, data: &[u8]) -> u64 {
        let skip = self.taken.saturating_sub(offset).min(data.len() as u64);
        let (mut offset, mut data) = (offset + skip, &data[skip as usize..]);
        if data.is_empty() {
            return 0;
        }
        let new = self.present.insert(offset, offset + data.len() as u64);
        if new == 0 {
            return 0;
        }
        let first = self.taken / BLOCK as u64;
        while !data.is_empty() {
            let index = (offset / BLOCK as u64 - first) as usize;
            let within = (offset % BLOCK as u64) as usize;
            if self.blocks.len() <= index {
                self.blocks.resize_with(index + 1, || None);
            }
            let block = self.blocks[index]
                .get_or_insert_with(|| self.spare.pop().unwrap_or_else(|| vec![0; BLOCK]));
            let take = (BLOCK - within).min(data.len());
            // A repeated byte is the same byte: the packet was authenticated,
            // and its sender only ever sends one value for an offset.
            block[within..within + take].copy_from_slice(&data[..take]);
            offset += take as u64;
            data = &data[take..];
        }
        new
    }

    /// Use the storage of data that was read again.
    pub(super) fn recycle(&mut self, blocks: impl Iterator<Item = Vec<u8>>) {
        let room = SPARE.saturating_sub(self.spare.len());
        self.spare.extend(blocks.take(room));
    }

    /// The next piece of data that has arrived without a gap.
    pub(super) fn take(&mut self) -> Option<Segment> {
        let end = self.contiguous();
        if end <= self.taken {
            return None;
        }
        let within = (self.taken % BLOCK as u64) as usize;
        let block_end = self.taken - within as u64 + BLOCK as u64;
        let segment = if end >= block_end {
            // The block is complete, so hand it over whole.
            Segment {
                data: self.blocks.pop_front().flatten().expect("present data"),
                start: within,
            }
        } else {
            let block = self.blocks[0].as_ref().expect("present data");
            let stop = within + (end - self.taken) as usize;
            Segment {
                data: block[within..stop].to_vec(),
                start: 0,
            }
        };
        let stop = end.min(block_end);
        self.present.remove(self.taken, stop, |_, _| {});
        self.taken = stop;
        Some(segment)
    }
}

#[cfg(test)]
mod tests {
    use super::super::sim::Rng;
    use super::*;

    #[test]
    fn data_arriving_in_any_order_and_repeated_is_delivered_once_in_order() {
        for seed in 0..60 {
            let mut rng = Rng::new(seed);
            let total = 1 + rng.below(5 * BLOCK as u64) as usize;
            let data: Vec<u8> = (0..total).map(|_| rng.next() as u8).collect();
            let mut pieces = Vec::new();
            let mut at = 0;
            while at < total {
                let len = (1 + rng.below(9000) as usize).min(total - at);
                pieces.push((at, len));
                if rng.below(4) == 0 {
                    // A resend that overlaps its neighbours.
                    let from = at.saturating_sub(rng.below(3000) as usize);
                    let to = (at + len + rng.below(3000) as usize).min(total);
                    pieces.push((from, to - from));
                }
                at += len;
            }
            for index in (1..pieces.len()).rev() {
                pieces.swap(index, rng.below(index as u64 + 1) as usize);
            }
            let mut buffer = ReceiveBuffer::default();
            let mut read = Vec::new();
            for (at, len) in pieces {
                buffer.write(at as u64, &data[at..at + len]);
                if rng.below(3) == 0 {
                    while let Some(segment) = buffer.take() {
                        read.extend_from_slice(segment.bytes());
                        buffer.recycle(segment.into_block().into_iter());
                    }
                }
            }
            while let Some(segment) = buffer.take() {
                read.extend_from_slice(segment.bytes());
            }
            assert!(read == data, "seed {seed}");
            assert_eq!(buffer.held(), 0);
            assert_eq!(buffer.taken(), total as u64);
        }
    }

    #[test]
    fn written_chunks_are_readable_at_any_offset_until_released() {
        let mut rng = Rng::new(3);
        let mut buffer = SendBuffer::default();
        let mut data = Vec::new();
        for _ in 0..40 {
            let chunk: Vec<u8> = (0..rng.below(4000)).map(|_| rng.next() as u8).collect();
            data.extend_from_slice(&chunk);
            buffer.push(chunk);
        }
        assert_eq!(buffer.end(), data.len() as u64);
        let mut released = 0;
        for _ in 0..500 {
            let start = released + rng.below(data.len() as u64 - released);
            let end = start + rng.below((data.len() as u64 - start).min(9000) + 1);
            let mut out = Vec::new();
            buffer.copy_to(start, end, &mut out);
            assert!(out == data[start as usize..end as usize]);
            if rng.below(20) == 0 {
                released = start;
                buffer.release(released);
            }
        }
    }
}
