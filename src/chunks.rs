//! Content-defined chunks: where one chunk ends depends only on the bytes
//! just before, so both versions of a file have the same chunks around a
//! change, wherever an insertion or a removal moved them to.
//!
//! The cut points come from a Gear hash with normalized chunk sizes, as in
//! FastCDC (Xia et al., USENIX ATC 2016). Both ends of a copy run the same
//! build, so nothing here needs to stay as it is between versions.

use crate::hashing::HashAlgorithm;
use crate::proto::ContentDigest;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

/// Most bytes one request lists. Chunks do not reach across windows.
pub(crate) const WINDOW: u64 = 64 << 20;
/// Bytes that one thread cuts at a time, and which chunks do not cross.
const SEGMENT: u64 = 16 << 20;
const THREADS: usize = 4;
/// Most bytes and ranges that travel in one request for pieces.
pub(crate) const PIECES_BYTES: u64 = 1 << 20;
pub(crate) const PIECES: usize = 4096;
const MOST: u64 = 16 << 20;

/// Sizes to cut a file into: never less than `least` bytes, `average` on the
/// whole, and at most four times that.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Sizes {
    pub least: u32,
    pub average: u32,
}

impl Sizes {
    /// About 32,768 chunks for a file of `len` bytes, so that their digests
    /// take a megabyte or so, but none under `least` bytes.
    pub fn for_file(len: u64, least: u32) -> Self {
        let average = (len / 32768)
            .next_power_of_two()
            .clamp(u64::from(least) * 2, MOST / 4)
            .max(4096);
        Self {
            least: least.max((average / 4) as u32),
            average: average as u32,
        }
    }

    pub fn valid(self) -> bool {
        self.average.is_power_of_two()
            && (4096..=(MOST / 4) as u32).contains(&self.average)
            && (1..=self.average).contains(&self.least)
    }

    fn most(self) -> usize {
        self.average as usize * 4
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Chunk {
    pub len: u32,
    pub digest: ContentDigest,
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
/// largest chunk or to the end of what is cut.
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

/// The chunks of `len` bytes of `file` at `off`. Stops early where the file
/// ends.
pub(crate) fn list(
    file: &File,
    off: u64,
    len: u64,
    sizes: Sizes,
    algorithm: HashAlgorithm,
    stopped: &(dyn Fn() -> bool + Sync),
) -> io::Result<Vec<Chunk>> {
    let len = len.min(file.metadata()?.len().saturating_sub(off));
    let segments: Vec<u64> = (0..len).step_by(SEGMENT as usize).collect();
    let threads = std::thread::available_parallelism()
        .map_or(1, |n| (n.get() / 2).clamp(1, THREADS))
        .min(segments.len());
    let next = std::sync::atomic::AtomicUsize::new(0);
    let work = || -> io::Result<Vec<(usize, Vec<Chunk>)>> {
        let mut buffer = Vec::new();
        let mut done = Vec::new();
        loop {
            let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let Some(&start) = segments.get(i) else {
                return Ok(done);
            };
            let n = SEGMENT.min(len - start);
            done.push((
                i,
                segment(file, off + start, n, sizes, algorithm, stopped, &mut buffer)?,
            ));
        }
    };
    let mut lists = std::thread::scope(|scope| -> io::Result<_> {
        // What a thread that could not be started would do, the others do.
        let others: Vec<_> = (1..threads)
            .filter_map(|_| std::thread::Builder::new().spawn_scoped(scope, work).ok())
            .collect();
        let mut lists = work();
        for other in others {
            let more = other
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
            lists = lists.and_then(|mut lists| {
                lists.extend(more?);
                Ok(lists)
            });
        }
        lists
    })?;
    lists.sort_unstable_by_key(|(i, _)| *i);
    Ok(lists.into_iter().flat_map(|(_, list)| list).collect())
}

fn segment(
    file: &File,
    off: u64,
    len: u64,
    sizes: Sizes,
    algorithm: HashAlgorithm,
    stopped: &(dyn Fn() -> bool + Sync),
    buffer: &mut Vec<u8>,
) -> io::Result<Vec<Chunk>> {
    let room = (sizes.most() * 2).max(1 << 20);
    buffer.resize(room, 0);
    let mut chunks = Vec::new();
    let (mut start, mut held, mut read) = (0, 0, 0);
    loop {
        if held < sizes.most() && read < len {
            if stopped() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            buffer.copy_within(start..start + held, 0);
            start = 0;
            let want = ((room - held) as u64).min(len - read) as usize;
            file.read_exact_at(&mut buffer[held..held + want], off + read)?;
            held += want;
            read += want as u64;
        }
        if held == 0 {
            return Ok(chunks);
        }
        let n = cut(&buffer[start..start + held], sizes);
        chunks.push(Chunk {
            len: n as u32,
            digest: algorithm.hash(&buffer[start..start + n]),
        });
        start += n;
        held -= n;
    }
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

/// `count` chunks of the old file, from number `first` on, which the new
/// file holds at `to`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Piece {
    pub to: u64,
    pub first: u32,
    pub count: u32,
}

/// How a new file is made from chunks of an old one.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Reuse {
    pub pieces: Vec<Piece>,
    /// Bytes of each piece.
    pub lens: Vec<u64>,
    /// What the old file does not hold, in order.
    pub missing: Vec<(u64, u64)>,
}

pub(crate) fn add_range(ranges: &mut Vec<(u64, u64)>, start: u64, end: u64) {
    match ranges.last_mut() {
        Some(last) if last.1 >= start => last.1 = last.1.max(end),
        _ => ranges.push((start, end)),
    }
}

/// Find the chunks of `new` in `old`. Chunks under `least` bytes, which only
/// the end of a window leaves, are found only where they end both files.
pub(crate) fn find(old: &[Chunk], new: &[Chunk], least: u32) -> Reuse {
    let mut places: HashMap<&ContentDigest, u32> = HashMap::with_capacity(old.len());
    for (i, chunk) in old.iter().enumerate() {
        places.entry(&chunk.digest).or_insert(i as u32);
    }
    let mut reuse = Reuse::default();
    let mut to = 0;
    let mut expected = None;
    for (i, chunk) in new.iter().enumerate() {
        // Prefer what follows the last piece: a chunk can occur often.
        let found = expected
            .filter(|&next: &u32| old.get(next as usize).is_some_and(|old| old == chunk))
            .or_else(|| {
                places
                    .get(&chunk.digest)
                    .copied()
                    .filter(|&at| old[at as usize].len == chunk.len)
            })
            .filter(|&at| {
                chunk.len >= least || (i + 1 == new.len() && at as usize + 1 == old.len())
            });
        let end = to + u64::from(chunk.len);
        match found {
            // One request puts no more than this in place.
            Some(at)
                if expected == Some(at)
                    && reuse
                        .lens
                        .last()
                        .is_some_and(|len| len + u64::from(chunk.len) <= WINDOW) =>
            {
                reuse.pieces.last_mut().expect("follows a piece").count += 1;
                *reuse.lens.last_mut().expect("follows a piece") += u64::from(chunk.len);
            }
            Some(at) => {
                reuse.pieces.push(Piece {
                    to,
                    first: at,
                    count: 1,
                });
                reuse.lens.push(u64::from(chunk.len));
            }
            None => add_range(&mut reuse.missing, to, end),
        }
        expected = found.map(|at| at + 1);
        to = end;
    }
    reuse
}

#[cfg(test)]
mod tests;
