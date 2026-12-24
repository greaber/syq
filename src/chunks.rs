//! Content-defined chunks: where one chunk ends depends only on the bytes
//! just before, so both versions of a file have the same chunks around a
//! change, wherever an insertion or a removal moved them to.
//!
//! The cut points come from a Gear hash with normalized chunk sizes, as in
//! FastCDC (Xia et al., USENIX ATC 2016). Chunks only say where contents are
//! probably the same: the copy compares what it takes from there. So their
//! hashes are short, and nothing here needs to stay the same between versions.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

/// Contents are taken from elsewhere in whole blocks of this size, the
/// smallest that a comparison sees.
pub(crate) const BLOCK: u64 = crate::proto::MIN_HASH_BLOCK_BYTES;
/// What one thread cuts at a time.
pub(crate) const SEGMENT: u64 = 8 << 20;
/// Most bytes one request lists.
pub(crate) const MOST_LISTED: u64 = 1 << 30;
const THREADS: usize = 4;
/// The usual average size of a chunk in a large file.
const LARGE: u64 = 64 << 10;
const MOST_AVERAGE: u32 = 1 << 20;

/// Sizes to cut a file into: never less than `least` bytes, `average` on the
/// whole, and at most four times that.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Sizes {
    pub least: u32,
    pub average: u32,
}

impl Sizes {
    /// Small chunks for a small file, where each counts, but none under
    /// `least` bytes.
    pub fn for_file(len: u64, least: u32) -> Self {
        let least = u64::from(least);
        let average = (len / 32768)
            .next_power_of_two()
            .clamp(4096, LARGE)
            .max(least * 2);
        Self {
            least: least.max(average / 4) as u32,
            average: average as u32,
        }
    }

    pub fn valid(self) -> bool {
        self.average.is_power_of_two()
            && (4096..=MOST_AVERAGE).contains(&self.average)
            && (1..=self.average).contains(&self.least)
    }

    fn most(self) -> usize {
        self.average as usize * 4
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(crate) struct Chunk {
    pub len: u32,
    pub hash: u64,
}

/// Chunks that follow each other, from `start` on.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Part {
    pub start: u64,
    pub chunks: Vec<Chunk>,
}

impl Part {
    fn places(&self) -> impl Iterator<Item = (u64, Chunk)> + '_ {
        self.chunks.iter().scan(self.start, |at, &chunk| {
            let start = *at;
            *at = start.saturating_add(u64::from(chunk.len));
            Some((start, chunk))
        })
    }
}

const GEAR: [u64; 256] = gear();

/// SplitMix64, for a table of random numbers.
const fn gear() -> [u64; 256] {
    let mut table = [0; 256];
    let mut state = 0x5359_5143_4443_0001u64;
    let mut i = 0;
    while i < 256 {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        table[i] = z ^ (z >> 31);
        i += 1;
    }
    table
}

/// The length of the first chunk of `data`, which reaches at least to the
/// largest chunk or to the end of the file.
fn cut(data: &[u8], sizes: Sizes) -> usize {
    let least = sizes.least as usize;
    if data.len() <= least {
        return data.len();
    }
    let bits = sizes.average.trailing_zeros();
    // The top bits of the hash depend on the last 64 bytes. Cuts are rarer
    // before the average size and more frequent after it.
    let (before, after) = (!0u64 << (64 - bits - 1), !0u64 << (64 - bits + 1));
    let end = data.len().min(sizes.most());
    let middle = end.min(sizes.average as usize);
    let mut hash = 0u64;
    let mut scan = |from: usize, to: usize, mask: u64| {
        data[from..to].iter().position(|&byte| {
            hash = (hash << 1).wrapping_add(GEAR[byte as usize]);
            hash & mask == 0
        })
    };
    if let Some(at) = scan(least, middle, before) {
        return least + at + 1;
    }
    scan(middle.max(least), end, after).map_or(end, |at| middle.max(least) + at + 1)
}

/// The chunks of `file` that begin between `from` and `to`, and the one that
/// reaches over `from`: a part for each `SEGMENT`.
pub(crate) fn list(
    file: &File,
    sizes: Sizes,
    (from, to): (u64, u64),
    stopped: &(dyn Fn() -> bool + Sync),
) -> io::Result<Vec<Part>> {
    let end = file.metadata()?.len();
    let to = to.min(end);
    let starts: Vec<u64> = (from..to).step_by(SEGMENT as usize).collect();
    let next = std::sync::atomic::AtomicUsize::new(0);
    let work = || -> io::Result<Vec<Part>> {
        let mut parts = Vec::new();
        loop {
            let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let Some(&start) = starts.get(i) else {
                return Ok(parts);
            };
            let stop = to.min(start + SEGMENT);
            parts.push(segment(file, sizes, (start, stop, end), i == 0, stopped)?);
        }
    };
    let threads = std::thread::available_parallelism()
        .map_or(1, |n| (n.get() / 2).clamp(1, THREADS))
        .min(starts.len());
    let mut parts = std::thread::scope(|scope| {
        // What a thread that could not be started would do, the others do.
        let others: Vec<_> = (1..threads)
            .filter_map(|_| std::thread::Builder::new().spawn_scoped(scope, work).ok())
            .collect();
        let mut parts = work();
        for other in others {
            let more = other
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
            parts = parts.and_then(|mut parts| {
                parts.extend(more?);
                Ok(parts)
            });
        }
        parts
    })?;
    parts.sort_unstable_by_key(|part| part.start);
    Ok(parts)
}

/// The chunks that begin in one segment, and with `over` the one before.
///
/// Cutting starts a little earlier, wherever that is. About four chunks later,
/// the cuts are nearly always those that any other start would have led to.
fn segment(
    file: &File,
    sizes: Sizes,
    (start, stop, end): (u64, u64, u64),
    over: bool,
    stopped: &(dyn Fn() -> bool + Sync),
) -> io::Result<Part> {
    let most = sizes.most();
    let mut buffer = vec![0; (most * 2).max(1 << 20)];
    let mut at = start.saturating_sub(most as u64);
    let (mut first, mut held) = (0, 0);
    let mut part = Part {
        start,
        chunks: Vec::new(),
    };
    while at < stop {
        let read = at + held as u64;
        // A cut can depend on as many bytes as the largest chunk has.
        if held < most && read < end {
            if stopped() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            buffer.copy_within(first..first + held, 0);
            first = 0;
            let last = (stop + most as u64).min(end).max(read + 1);
            let want = ((buffer.len() - held) as u64).min(last - read) as usize;
            file.read_exact_at(&mut buffer[held..held + want], read)?;
            held += want;
            continue;
        }
        let data = &buffer[first..first + held];
        let len = cut(data, sizes);
        if at >= start || over && at + len as u64 > start {
            if part.chunks.is_empty() {
                part.start = at;
            }
            part.chunks.push(Chunk {
                len: len as u32,
                hash: xxhash_rust::xxh3::xxh3_64(&data[..len]),
            });
        }
        first += len;
        held -= len;
        at += len as u64;
    }
    Ok(part)
}

/// Fewer bytes are sent sooner than they are looked for.
pub(crate) const LEAST_MOVED: u64 = 1 << 20;
/// The part at the end of the old file that has to differ.
pub(crate) const END: u64 = 32;

/// Whether what differs may be elsewhere in the old file, after a comparison
/// of the blocks of `block` bytes of which it holds `held` whole. Once
/// something is inserted or removed, no block matches up to the end. A file
/// that grew, or was changed in place, has matching blocks near its old end.
pub(crate) fn seem_moved(matching: &[bool], held: usize, block: u64) -> bool {
    let Some(held) = matching.get(..held) else {
        return false;
    };
    let differing = held.iter().rev().take_while(|&&same| !same).count() as u64 * block;
    differing >= LEAST_MOVED.max(held.len() as u64 * block / END)
}

/// Bytes that the new file probably holds at `to`, and the old one at `from`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Piece {
    pub to: u64,
    pub from: u64,
    pub len: u64,
}

/// What of `window`, a part of the new file that begins and ends where blocks
/// do, the old one probably holds: in order, in whole blocks, and each place
/// once, whatever the list says. Chunks under
/// `least` bytes, which only the end of a file leaves, are never found: whoever
/// sent them would learn whether a guess at a few bytes was right.
pub(crate) fn find<'a>(
    old: impl Iterator<Item = &'a Part>,
    new: &[Part],
    window: (u64, u64),
    least: u32,
) -> Vec<Piece> {
    let (mut by_place, mut by_chunk) = (HashMap::new(), HashMap::new());
    for (at, chunk) in old.flat_map(Part::places) {
        by_place.insert(at, chunk);
        by_chunk.insert(chunk, at);
    }
    let mut found: Vec<Piece> = Vec::new();
    for (to, chunk) in new.iter().flat_map(Part::places) {
        let len = u64::from(chunk.len);
        let last = found.last().copied();
        let known = last.map_or(0, |last| last.to.saturating_add(last.len));
        if chunk.len < least || to < known {
            continue;
        }
        // Prefer what follows the last piece: a chunk can occur often.
        let follows = last
            .filter(|_| to == known)
            .map(|last| last.from + last.len)
            .filter(|from| by_place.get(from) == Some(&chunk));
        match (follows, by_chunk.get(&chunk)) {
            (Some(_), _) => found.last_mut().expect("it follows").len += len,
            (None, Some(&from)) => found.push(Piece { to, from, len }),
            (None, None) => {}
        }
    }
    whole_blocks(&found, window)
}

/// The parts of `pieces` in blocks of the window that they cover entirely.
fn whole_blocks(pieces: &[Piece], (start, end): (u64, u64)) -> Vec<Piece> {
    let mut blocks = Vec::new();
    let mut rest = pieces;
    while let Some(first) = rest.first() {
        // As far as one piece begins where the last one ends, or before.
        let mut stop = first.to;
        let mut n = 0;
        while let Some(piece) = rest.get(n).filter(|piece| piece.to <= stop) {
            stop = stop.max(piece.to.saturating_add(piece.len));
            n += 1;
        }
        let from = first.to.max(start).div_ceil(BLOCK).saturating_mul(BLOCK);
        // The last block of the file can be a short one.
        let to = if stop >= end {
            end
        } else {
            stop / BLOCK * BLOCK
        };
        for piece in &rest[..n] {
            let high = piece.to.saturating_add(piece.len).min(to);
            let low = piece.to.max(from);
            if low < high {
                blocks.push(Piece {
                    to: low,
                    from: piece.from + (low - piece.to),
                    len: high - low,
                });
            }
        }
        rest = &rest[n..];
    }
    blocks
}

#[cfg(test)]
mod tests;
