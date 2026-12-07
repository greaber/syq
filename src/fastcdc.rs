//! Normalized FastCDC (Xia et al., USENIX ATC 2016). Gear chooses boundaries;
//! only BLAKE3 decides which bytes to reuse. Nothing here is persisted.
use anyhow::{ensure, Context, Result};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::FileExt;

// SplitMix64, starting with state zero. Generate the same table on every host.
const GEAR: [u64; 256] = {
    let mut table = [0; 256];
    let mut state = 0u64;
    let mut i = 0;
    while i < 256 {
        state = state.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        table[i] = z ^ (z >> 31);
        i += 1;
    }
    table
};

#[derive(Clone, Copy)]
struct Sizes {
    min: usize,
    avg: usize,
    max: usize,
    early_mask: u64,
    late_mask: u64,
}

impl Sizes {
    const fn new(min: usize, avg: usize, max: usize) -> Self {
        assert!(0 < min && min <= avg && avg <= max && max <= usize::MAX / 2);
        let bits = avg.ilog2();
        // Keep the high bits, which depend on a longer window of input.
        const fn mask(bits: u32) -> u64 {
            if bits == 0 {
                0
            } else {
                u64::MAX << (64 - bits)
            }
        }
        Self {
            min,
            avg,
            max,
            early_mask: mask(bits + 1),
            late_mask: mask(bits.saturating_sub(1)),
        }
    }

    fn cut(self, data: &[u8]) -> usize {
        let end = data.len().min(self.max);
        let mut hash = 0u64;
        let mut i = self.min;
        for (limit, mask) in [(self.avg.min(end), self.early_mask), (end, self.late_mask)] {
            while i < limit {
                hash = (hash << 1).wrapping_add(GEAR[data[i] as usize]);
                i += 1;
                if hash & mask == 0 {
                    return i;
                }
            }
        }
        end
    }
}

const SIZES: Sizes = Sizes::new(16 << 10, 64 << 10, 256 << 10);

/// Wait for a complete window or EOF before deciding a cut. Two windows let
/// most chunks borrow the buffer without shifting their unconsumed suffix.
struct Chunks<R> {
    reader: R,
    sizes: Sizes,
    buf: Vec<u8>,
    start: usize,
    end: usize,
    eof: bool,
}

impl<R: Read> Chunks<R> {
    fn new(reader: R, sizes: Sizes) -> Self {
        Self {
            reader,
            sizes,
            buf: vec![0; sizes.max * 2],
            start: 0,
            end: 0,
            eof: false,
        }
    }

    fn next_chunk(&mut self) -> io::Result<Option<&[u8]>> {
        if self.end - self.start < self.sizes.max && !self.eof {
            self.buf.copy_within(self.start..self.end, 0);
            self.end -= self.start;
            self.start = 0;
            while self.end < self.buf.len() {
                match self.reader.read(&mut self.buf[self.end..]) {
                    Ok(0) => {
                        self.eof = true;
                        break;
                    }
                    Ok(n) => self.end += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
        }
        let start = self.start;
        if start == self.end {
            return Ok(None);
        }
        self.start += self.sizes.cut(&self.buf[start..self.end]);
        Ok(Some(&self.buf[start..self.start]))
    }
}

// 48 bytes of key and value per unique chunk on a 64-bit host (~768 KiB per
// GiB at 64 KiB/chunk, before table overhead). Limit distinct entries, even if
// a pathological file cuts at every minimum. Unindexed data can still be sent.
const INDEX_ENTRIES: usize = 56 * 1024;
const MAX_OPS: usize = 64 * 1024;

#[derive(Clone, Copy)]
struct BasisChunk {
    offset: u64,
    len: u64,
}

pub(crate) struct Basis {
    index: HashMap<[u8; 32], BasisChunk>,
}

impl Basis {
    pub(crate) fn read(reader: impl Read) -> Result<Self> {
        Self::index(reader, INDEX_ENTRIES)
    }

    fn index(reader: impl Read, limit: usize) -> Result<Self> {
        let mut chunks = Chunks::new(reader, SIZES);
        let mut index = HashMap::new();
        let mut offset = 0u64;
        while index.len() < limit {
            let Some(data) = chunks.next_chunk()? else {
                break;
            };
            let len = data.len() as u64;
            index
                .entry(*blake3::hash(data).as_bytes())
                .or_insert(BasisChunk { offset, len });
            offset = offset.checked_add(len).context("basis length overflow")?;
        }
        Ok(Self { index })
    }

    pub(crate) fn plan(&self, source: impl Read, size: u64) -> Result<DeltaPlan> {
        let mut chunks = Chunks::new(source, SIZES);
        let mut ops = Vec::new();
        let mut digest = blake3::Hasher::new();
        let mut pos = 0u64;
        while let Some(data) = chunks.next_chunk()? {
            let len = data.len() as u64;
            let end = pos
                .checked_add(len)
                .filter(|end| *end <= size)
                .context("source grew during delta planning")?;
            // Reserve one final literal for the tail if alternating matches
            // would otherwise make the plan grow without bound.
            let matched = (ops.len() < MAX_OPS - 1)
                .then(|| self.index.get(blake3::hash(data).as_bytes()))
                .flatten()
                .filter(|chunk| chunk.len == len);
            match (matched, ops.last_mut()) {
                (
                    Some(chunk),
                    Some(DeltaOp::Copy {
                        basis_offset,
                        len: last,
                    }),
                ) if basis_offset.checked_add(*last) == Some(chunk.offset) => *last += len,
                (Some(chunk), _) => ops.push(DeltaOp::Copy {
                    basis_offset: chunk.offset,
                    len,
                }),
                (None, Some(DeltaOp::Literal { len: last, .. })) => *last += len,
                (None, _) => ops.push(DeltaOp::Literal {
                    src_offset: pos,
                    len,
                }),
            }
            digest.update(data);
            pos = end;
        }
        ensure!(pos == size, "source shortened during delta planning");
        Ok(DeltaPlan {
            ops,
            len: size,
            digest: digest.finalize(),
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
enum DeltaOp {
    Copy { basis_offset: u64, len: u64 },
    Literal { src_offset: u64, len: u64 },
}

pub(crate) struct DeltaPlan {
    ops: Vec<DeltaOp>,
    len: u64,
    digest: blake3::Hash,
}

impl DeltaPlan {
    /// Compare the held file as it is now, after planning read the source.
    pub(crate) fn matches(&self, mut file: &File) -> Result<bool> {
        if file.metadata()?.len() != self.len {
            return Ok(false);
        }
        file.seek(SeekFrom::Start(0))?;
        Ok(blake3::Hasher::new().update_reader(file)?.finalize() == self.digest)
    }

    /// A sidecar whose access rules exclude the donor can still receive the
    /// verified source. Keep the digest from the original planning pass.
    pub(crate) fn all_literals(&mut self) {
        self.ops.clear();
        if self.len > 0 {
            self.ops.push(DeltaOp::Literal {
                src_offset: 0,
                len: self.len,
            });
        }
    }

    /// The caller supplies a freshly created, private stage. Read back that
    /// exact descriptor, including its length, before letting it be published.
    pub(crate) fn reconstruct(
        &self,
        source: &File,
        basis: &File,
        mut stage: &File,
        sparse: bool,
    ) -> Result<u64> {
        let size = source.metadata()?.len();
        let basis_size = basis.metadata()?.len();
        ensure!(
            size == self.len,
            "source size changed during delta reconstruction"
        );
        let mut buf = vec![0; 256 << 10];
        let mut pos = 0u64;
        let mut literal_bytes = 0;
        for op in &self.ops {
            let (input, mut off, len, limit) = match *op {
                DeltaOp::Copy { basis_offset, len } => (basis, basis_offset, len, basis_size),
                DeltaOp::Literal { src_offset, len } => {
                    ensure!(src_offset == pos, "invalid delta literal offset");
                    (source, src_offset, len, size)
                }
            };
            let end = pos
                .checked_add(len)
                .filter(|end| *end <= size)
                .context("invalid delta output range")?;
            ensure!(
                len > 0 && off.checked_add(len).is_some_and(|end| end <= limit),
                "invalid delta input range"
            );
            if matches!(op, DeltaOp::Literal { .. }) {
                literal_bytes += len;
            }
            while pos < end {
                let n = (end - pos).min(buf.len() as u64) as usize;
                input.read_exact_at(&mut buf[..n], off)?;
                if sparse {
                    crate::sparse::write_at(stage, &buf[..n], pos, false)?;
                } else {
                    stage.write_all_at(&buf[..n], pos)?;
                }
                pos += n as u64;
                off += n as u64;
            }
        }
        ensure!(
            pos == size && stage.metadata()?.len() == size,
            "incomplete delta reconstruction"
        );
        stage.seek(SeekFrom::Start(0))?;
        let actual = blake3::Hasher::new().update_reader(stage)?.finalize();
        ensure!(
            actual == self.digest,
            "BLAKE3 mismatch in reconstructed file"
        );
        Ok(literal_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn data(n: usize) -> Vec<u8> {
        let mut bytes = vec![0; n];
        blake3::Hasher::new()
            .update(b"syq FastCDC test")
            .finalize_xof()
            .fill(&mut bytes);
        bytes
    }

    fn lengths(reader: impl Read, sizes: Sizes) -> Vec<usize> {
        let mut chunks = Chunks::new(reader, sizes);
        let mut lengths = Vec::new();
        while let Some(data) = chunks.next_chunk().unwrap() {
            lengths.push(data.len());
        }
        lengths
    }

    #[test]
    fn empty_short_and_exact_limits() {
        for len in [0, 1, SIZES.min - 1, SIZES.min, SIZES.avg, SIZES.max] {
            let bytes = vec![0; len];
            let want: Vec<_> = (len > 0).then_some(len).into_iter().collect();
            assert_eq!(lengths(bytes.as_slice(), SIZES), want);
        }
        assert_eq!(lengths(&[1; 17][..], Sizes::new(4, 4, 4)), [4, 4, 4, 4, 1]);
    }

    #[test]
    fn arbitrary_read_boundaries_have_identical_cuts() {
        struct ShortReads<'a>(&'a [u8], usize);
        impl Read for ShortReads<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let n = self.1.min(buf.len());
                self.0.read(&mut buf[..n])
            }
        }
        let bytes = data((2 << 20) + 381);
        let want = lengths(bytes.as_slice(), SIZES);
        assert!(want.len() > 8);
        for size in [1, 7, 4096, 1 << 20] {
            assert_eq!(lengths(ShortReads(&bytes, size), SIZES), want);
        }
    }

    fn exercise(old: &[u8], new: &[u8]) -> (DeltaPlan, u64) {
        let dir = crate::test_support::tempdir().unwrap();
        fs::write(dir.path().join("old"), old).unwrap();
        fs::write(dir.path().join("new"), new).unwrap();
        let basis = File::open(dir.path().join("old")).unwrap();
        let source = File::open(dir.path().join("new")).unwrap();
        let stage = File::options()
            .create_new(true)
            .read(true)
            .write(true)
            .open(dir.path().join("stage"))
            .unwrap();
        let plan = Basis::read(&basis)
            .unwrap()
            .plan(&source, new.len() as u64)
            .unwrap();
        let literal = plan.reconstruct(&source, &basis, &stage, false).unwrap();
        assert_eq!(fs::read(dir.path().join("stage")).unwrap(), new);
        (plan, literal)
    }

    #[test]
    fn prefix_insert_delete_and_scattered_edits() {
        let old = data(32 << 20);
        let new = [&[37; 17][..], &old].concat();
        for (old, new) in [(&old[..], &new[..]), (&new[..], &old[..])] {
            let (plan, literal) = exercise(old, new);
            assert!(literal < new.len() as u64 / 20);
            // After resynchronizing, hundreds of contiguous matches make one copy.
            assert!(plan.ops.len() <= 3, "{:?}", plan.ops);
        }
        let mut edited = old.clone();
        for offset in [0, 3 << 20, 10 << 20, 21 << 20, 31 << 20] {
            edited[offset] ^= 0xff;
        }
        let (_, literal) = exercise(&old, &edited);
        assert!(literal > 0 && literal < edited.len() as u64 / 20);
    }

    #[test]
    fn zeroes_duplicates_and_index_limit() {
        let zero = vec![0; SIZES.max * 9 + 1];
        let cuts = lengths(&zero[..], SIZES);
        assert_eq!(cuts, [vec![SIZES.max; 9], vec![1]].concat());
        let index = Basis::read(&zero[..]).unwrap();
        assert_eq!(index.index.len(), 2);
        let (_, literal) = exercise(&zero, &zero);
        assert_eq!(literal, 0);
        let old = data(3 << 20);
        let mut unread = &old[..];
        let basis = Basis::index(&mut unread, 2).unwrap();
        assert!(
            !unread.is_empty(),
            "continued reading after the index filled"
        );
        assert_eq!(basis.index.len(), 2);
        let plan = basis.plan(&old[..], old.len() as u64).unwrap();
        assert!(matches!(
            plan.ops.as_slice(),
            [DeltaOp::Copy { .. }, DeltaOp::Literal { .. }]
        ));
    }

    #[test]
    fn reconstruction_rejects_truncation_mutation_and_invalid_ranges() {
        let dir = crate::test_support::tempdir().unwrap();
        let open = |name| {
            File::options()
                .create_new(true)
                .read(true)
                .write(true)
                .open(dir.path().join(name))
                .unwrap()
        };
        let (source, basis, stage) = (open("source"), open("basis"), open("stage"));
        source.write_all_at(b"abc", 0).unwrap();
        basis.write_all_at(b"abc", 0).unwrap();
        let mut plan = Basis::read(&basis).unwrap().plan(&source, 3).unwrap();
        basis.set_len(2).unwrap();
        assert!(plan.reconstruct(&source, &basis, &stage, false).is_err());
        basis.write_all_at(b"d", 2).unwrap();
        assert!(plan
            .reconstruct(&source, &basis, &stage, false)
            .unwrap_err()
            .to_string()
            .contains("BLAKE3 mismatch"));
        for op in [
            DeltaOp::Copy {
                basis_offset: u64::MAX,
                len: 1,
            },
            DeltaOp::Copy {
                basis_offset: 2,
                len: 2,
            },
            DeltaOp::Copy {
                basis_offset: 0,
                len: 4,
            },
            DeltaOp::Copy {
                basis_offset: 0,
                len: 1,
            },
            DeltaOp::Literal {
                src_offset: 1,
                len: 2,
            },
            DeltaOp::Literal {
                src_offset: 0,
                len: u64::MAX,
            },
            DeltaOp::Literal {
                src_offset: 0,
                len: 0,
            },
        ] {
            plan.ops = vec![op];
            assert!(
                plan.reconstruct(&source, &basis, &stage, false).is_err(),
                "{:?}",
                plan.ops
            );
        }
        plan.all_literals();
        source.write_all_at(b"xyz", 0).unwrap();
        assert!(plan.reconstruct(&source, &basis, &stage, false).is_err());
        assert!(Basis::read(&b""[..]).unwrap().plan(&b""[..], 1).is_err());
    }
}
