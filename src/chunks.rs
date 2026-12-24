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
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

/// Most bytes one request lists, apart from the end of its last chunk.
pub(crate) const WINDOW: u64 = 64 << 20;
/// Bytes that one thread cuts at a time.
const SEGMENT: u64 = 16 << 20;
const THREADS: usize = 4;
/// Most bytes and ranges that travel in one request for pieces.
pub(crate) const PIECES_BYTES: u64 = 1 << 20;
pub(crate) const PIECES: usize = 4096;
/// The usual average size of a chunk in a large file. Of a file of 100 GiB, the
/// digests then take 60 MB.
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

/// How to read and cut a file.
#[derive(Clone, Copy)]
pub(crate) struct Cutter<'a> {
    pub file: &'a File,
    pub sizes: Sizes,
    pub algorithm: HashAlgorithm,
    pub stopped: &'a (dyn Fn() -> bool + Sync),
}

impl Cutter<'_> {
    /// The chunks from `from` on, up to the first that ends at `to` or after
    /// it, or at the end of the file. They are the same however far one call
    /// goes: the next one starts where this ends.
    pub fn list(&self, from: u64, to: u64) -> io::Result<Vec<Chunk>> {
        let end = self.file.metadata()?.len();
        let to = to.min(end);
        let starts: Vec<u64> = (from..to).step_by(SEGMENT as usize).collect();
        let threads = std::thread::available_parallelism()
            .map_or(1, |n| (n.get() / 2).clamp(1, THREADS))
            .min(starts.len());
        let next = std::sync::atomic::AtomicUsize::new(0);
        let work = || -> io::Result<Vec<(usize, Vec<Chunk>)>> {
            let mut buffer = Vec::new();
            let mut done = Vec::new();
            loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(&start) = starts.get(i) else {
                    return Ok(done);
                };
                let stop = to.min(start + SEGMENT);
                done.push((i, self.chain(start, stop, end, &mut buffer)?));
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
        self.join(from, to, end, &starts, lists)
    }

    /// Put the parts together as if one thread had cut the file from `from`
    /// on. A part that was begun in the middle of a chunk soon ends one where
    /// the chain does too, and is right from there on.
    fn join(
        &self,
        from: u64,
        to: u64,
        end: u64,
        starts: &[u64],
        lists: Vec<(usize, Vec<Chunk>)>,
    ) -> io::Result<Vec<Chunk>> {
        let mut chunks: Vec<Chunk> = Vec::new();
        let mut at = from;
        let mut buffer = Vec::new();
        for (i, list) in lists {
            let stop = starts.get(i + 1).copied().unwrap_or(to);
            let mut list = list.into_iter();
            let mut part = starts[i];
            while at < stop {
                while part < at {
                    let Some(chunk) = list.next() else {
                        break;
                    };
                    part += u64::from(chunk.len);
                }
                if part == at {
                    at += list
                        .as_slice()
                        .iter()
                        .map(|c| u64::from(c.len))
                        .sum::<u64>();
                    chunks.extend(list);
                    break;
                }
                let one = self.chain(at, at + 1, end, &mut buffer)?;
                at += one.iter().map(|chunk| u64::from(chunk.len)).sum::<u64>();
                chunks.extend(one);
            }
        }
        Ok(chunks)
    }

    /// Cut from `from` until a chunk ends at `to` or after it.
    fn chain(&self, from: u64, to: u64, end: u64, buffer: &mut Vec<u8>) -> io::Result<Vec<Chunk>> {
        let most = self.sizes.most();
        buffer.resize((most * 2).max(1 << 20), 0);
        let mut chunks = Vec::new();
        let (mut at, mut start, mut held) = (from, 0, 0);
        while at < to {
            let read = at + held as u64;
            // A cut can depend on as many bytes as the largest chunk has.
            if held < most && read < end {
                if (self.stopped)() {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                buffer.copy_within(start..start + held, 0);
                start = 0;
                let last = (to + most as u64).min(end).max(read + 1);
                let want = ((buffer.len() - held) as u64).min(last - read) as usize;
                self.file
                    .read_exact_at(&mut buffer[held..held + want], read)?;
                held += want;
                continue;
            }
            let n = cut(&buffer[start..start + held], self.sizes);
            chunks.push(Chunk {
                len: n as u32,
                digest: self.algorithm.hash(&buffer[start..start + n]),
            });
            start += n;
            held -= n;
            at += n as u64;
        }
        Ok(chunks)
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

/// `count` chunks of the old file, from the one at `from` on, which the new
/// file holds at `to`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Piece {
    pub to: u64,
    pub from: u64,
    pub count: u32,
}

/// Chunks of the old file, by where they are and by what they hold.
#[derive(Default)]
pub(crate) struct Table {
    chunks: BTreeMap<u64, (u32, ContentDigest)>,
    places: HashMap<ContentDigest, u64>,
}

impl Table {
    pub fn add(&mut self, mut at: u64, chunks: &[Chunk]) {
        for chunk in chunks {
            self.chunks.insert(at, (chunk.len, chunk.digest));
            // Of equal chunks, the last stays longest.
            self.places.insert(chunk.digest, at);
            at += u64::from(chunk.len);
        }
    }

    pub fn len(&self) -> usize {
        self.chunks.len()
    }

    /// Where the last `count` chunks begin.
    pub fn last(&self, count: usize) -> Option<u64> {
        self.chunks.keys().rev().nth(count.checked_sub(1)?).copied()
    }

    /// Forget the chunks before `at`.
    pub fn forget(&mut self, at: u64) {
        let kept = self.chunks.split_off(&at);
        for (at, (_, digest)) in std::mem::replace(&mut self.chunks, kept) {
            if self.places.get(&digest) == Some(&at) {
                self.places.remove(&digest);
            }
        }
    }

    /// Chunks from the one at `from` on, if there are as many without a gap.
    pub fn run(&self, from: u64, count: u32) -> Option<Vec<(u64, u32, ContentDigest)>> {
        let mut next = from;
        let run: Vec<_> = self
            .chunks
            .range(from..)
            .take(count as usize)
            .take_while(|(&at, (len, _))| {
                let follows = at == next;
                next = at + u64::from(*len);
                follows
            })
            .map(|(&at, &(len, digest))| (at, len, digest))
            .collect();
        (run.len() == count as usize).then_some(run)
    }

    fn find(&self, chunk: &Chunk, expected: Option<u64>) -> Option<u64> {
        let holds = |at: &u64| self.chunks.get(at) == Some(&(chunk.len, chunk.digest));
        // Prefer what follows the last piece: a chunk can occur often.
        expected
            .filter(holds)
            .or_else(|| self.places.get(&chunk.digest).copied().filter(holds))
    }
}

/// How a part of the new file is made from chunks of the old one.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Reuse {
    pub pieces: Vec<Piece>,
    /// What the pieces cover, in order.
    pub found: Vec<(u64, u64)>,
    /// What the old file does not hold, in order.
    pub missing: Vec<(u64, u64)>,
    /// How much further on in the old file the last piece is.
    pub shift: Option<i64>,
}

pub(crate) fn add_range(ranges: &mut Vec<(u64, u64)>, start: u64, end: u64) {
    match ranges.last_mut() {
        Some(last) if last.1 >= start => last.1 = last.1.max(end),
        _ => ranges.push((start, end)),
    }
}

pub(crate) fn bytes(ranges: &[(u64, u64)]) -> u64 {
    ranges.iter().map(|(start, end)| end - start).sum()
}

/// Find the chunks of the new file that hold bytes of `part`. They cover it
/// and can reach beyond it. Chunks under `least` bytes, which only the end of
/// a file leaves, are never found: whoever sent them would learn from what is
/// asked for whether a guess at a few bytes was right.
pub(crate) fn find(
    old: &Table,
    new: impl IntoIterator<Item = (u64, Chunk)>,
    part: (u64, u64),
    least: u32,
) -> Reuse {
    let mut reuse = Reuse::default();
    let mut expected = None;
    for (to, chunk) in new {
        let found = (chunk.len >= least)
            .then(|| old.find(&chunk, expected))
            .flatten();
        let end = to + u64::from(chunk.len);
        let (start, stop) = (to.max(part.0), end.min(part.1));
        let follows = found.is_some() && found == expected;
        expected = found.map(|at| at + u64::from(chunk.len));
        if start >= stop {
            continue;
        }
        match found {
            Some(from) => {
                match reuse.pieces.last_mut() {
                    Some(piece) if follows => piece.count += 1,
                    _ => reuse.pieces.push(Piece { to, from, count: 1 }),
                }
                add_range(&mut reuse.found, start, stop);
                reuse.shift = Some(from as i64 - to as i64);
            }
            None => add_range(&mut reuse.missing, start, stop),
        }
    }
    reuse
}

#[cfg(test)]
mod tests;
