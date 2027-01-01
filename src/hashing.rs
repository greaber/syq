pub(crate) use syq_proto::hashing::*;

const CHUNK: usize = 1 << 20;

// The length only sizes the allocation. Verification always reads to EOF.
fn verification_bytes(size: u64) -> usize {
    size.clamp(4096, CHUNK as u64) as usize
}

/// Scratch for an independent read, for example on a staging thread.
pub(crate) fn verification_buffer(size: u64) -> Vec<u8> {
    vec![0; verification_bytes(size)]
}

/// Grow the connection buffer geometrically for mixed file sizes. Read
/// a full chunk at a time when the length is unknown.
pub(crate) fn reusable_buffer(scratch: &mut Option<Vec<u8>>, size: Option<u64>) -> &mut [u8] {
    let need = size.map_or(CHUNK, |n| verification_bytes(n).next_power_of_two());
    let buffer = scratch.get_or_insert_with(|| vec![0; need]);
    if buffer.len() < need {
        buffer.reserve_exact(need - buffer.len());
        buffer.resize(need, 0);
    }
    &mut buffer[..need]
}

pub(crate) fn copy_hashing_from_args(args: &crate::cli::Args) -> CopyHashing {
    CopyHashing {
        policy: args.hashing,
        expected_hash: None,
    }
}

/// Bound aggregate hashing parallelism across files and ranges on this host.
pub(crate) fn comparison_pool() -> anyhow::Result<&'static rayon::ThreadPool> {
    use std::sync::OnceLock;
    static POOL: OnceLock<Result<rayon::ThreadPool, String>> = OnceLock::new();
    POOL.get_or_init(|| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(
                std::thread::available_parallelism()
                    .map_or(1, usize::from)
                    .min(8),
            )
            .thread_name(|i| format!("syq-hash-{i}"))
            .build()
            .map_err(|e| e.to_string())
    })
    .as_ref()
    .map_err(|e| anyhow::anyhow!("start comparison hashing threads: {e}"))
}

#[cfg(target_os = "linux")]
mod direct;

/// BLAKE3's native tree hash over bounded, concurrently read extents. A
/// truncation is an I/O error, even if another thread has already read EOF.
pub(crate) fn parallel_file_hash(
    file: &std::fs::File,
    size: u64,
    check: &mut impl FnMut(&std::fs::File, u64) -> anyhow::Result<()>,
) -> anyhow::Result<[u8; 32]> {
    use rayon::prelude::*;
    use std::os::unix::fs::FileExt;
    const STRIPE: usize = 1 << 20;
    const BUFFER: usize = 8 * STRIPE;
    let pool = comparison_pool()?;
    let mut read = |input: &std::fs::File, buffer: &mut [u8]| -> anyhow::Result<[u8; 32]> {
        let mut hash = blake3::Hasher::new();
        let mut offset = 0;
        while offset < size {
            let n = (size - offset).min(buffer.len() as u64) as usize;
            check(file, offset)?;
            pool.install(|| -> std::io::Result<()> {
                buffer[..n]
                    .par_chunks_mut(STRIPE)
                    .enumerate()
                    .try_for_each(|(i, stripe)| {
                        // The last partial block may be unaligned for direct I/O.
                        let source = if stripe.len().is_multiple_of(4096) {
                            input
                        } else {
                            file
                        };
                        source.read_exact_at(stripe, offset + (i * STRIPE) as u64)
                    })?;
                hash.update_rayon(&buffer[..n]);
                Ok(())
            })?;
            offset += n as u64;
            check(file, offset)?;
        }
        Ok(*hash.finalize().as_bytes())
    };
    #[cfg(target_os = "linux")]
    if let Some(input) = direct::cold_input(file, size)? {
        return read(&input, direct::Buffer::new(BUFFER)?.as_mut());
    }
    read(file, &mut vec![0; BUFFER])
}

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    /// Lets a test take the second thread on a file whose reads never wait.
    pub(crate) static OVERLAP_CACHED_READS: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// Hash `file` from its current position in 1 MiB reads, calling
/// `check` with the bytes read so far before each read and before hashing
/// what the read returned. Returns the size hashed.
///
/// On Linux, from 8 MiB on, a file whose reads wait for storage has its
/// remaining chunks read on a second thread. A cached file stays on this
/// one: moving its chunks between cores costs more than reading them.
pub(crate) fn sequential_file_hash(
    file: &std::fs::File,
    hasher: &mut Hasher,
    scratch: &mut Option<Vec<u8>>,
    check: &mut impl FnMut(&std::fs::File, u64) -> anyhow::Result<()>,
) -> anyhow::Result<u64> {
    use std::io::Read;
    let mut input = file;
    // A preview can hash thousands of small files on one connection.
    // Reuse its range buffer instead of clearing a MiB for each file.
    let buffer = reusable_buffer(scratch, None);
    let mut size = 0u64;
    #[cfg(target_os = "linux")]
    let mut large = None;
    loop {
        check(file, size)?;
        let n = input.read(buffer)?;
        if n == 0 {
            return Ok(size);
        }
        size += n as u64;
        check(file, size)?;
        hasher.update(&buffer[..n]);
        #[cfg(target_os = "linux")]
        if size >= 8 << 20 {
            use crate::read_ahead::Activity;
            match large {
                None => {
                    // Advisory: the default read-ahead window is a fraction
                    // of one chunk.
                    unsafe {
                        use std::os::fd::AsRawFd;
                        libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_SEQUENTIAL);
                    }
                    large = Some(Activity::sample());
                }
                Some(before) => {
                    let waited = Activity::sample().read_wait_since(before);
                    #[cfg(test)]
                    let waited = waited || OVERLAP_CACHED_READS.get();
                    if waited {
                        let mut buffer = scratch.take().expect("reusable read buffer");
                        buffer.truncate(CHUNK);
                        return overlapped_file_hash(file, hasher, size, buffer, check);
                    }
                }
            }
        }
    }
}

/// Continue `sequential_file_hash` after `size` bytes, reading each next
/// chunk on a second thread while this one hashes the last. Two buffers
/// alternate, and a read still starts only after `check` accepted every
/// byte before it.
#[cfg(target_os = "linux")]
fn overlapped_file_hash(
    file: &std::fs::File,
    hasher: &mut Hasher,
    mut size: u64,
    buffer: Vec<u8>,
    check: &mut impl FnMut(&std::fs::File, u64) -> anyhow::Result<()>,
) -> anyhow::Result<u64> {
    use anyhow::Context;
    use std::io::Read;
    use std::sync::mpsc::sync_channel;
    std::thread::scope(|scope| {
        // The closure owns this thread's channel ends, so returning from it,
        // with an error too, releases the reader before the scope joins it.
        let (empty, reader_empty) = sync_channel::<Vec<u8>>(1);
        let (reader_filled, filled) = sync_channel(1);
        std::thread::Builder::new()
            .name("syq-hash-read".into())
            .spawn_scoped(scope, move || {
                let mut input = file;
                while let Ok(mut buffer) = reader_empty.recv() {
                    let read = input.read(&mut buffer);
                    let last = !matches!(read, Ok(n) if n > 0);
                    if reader_filled.send(read.map(|n| (buffer, n))).is_err() || last {
                        break;
                    }
                }
            })
            .context("start hash reader thread")?;
        let mut spare = vec![0; buffer.len()];
        check(file, size)?;
        let _ = empty.send(buffer);
        loop {
            let (buffer, n) = filled.recv().context("hash reader stopped")??;
            if n == 0 {
                return Ok(size);
            }
            size += n as u64;
            check(file, size)?;
            let _ = empty.send(spare);
            hasher.update(&buffer[..n]);
            spare = buffer;
        }
    })
}

#[cfg(test)]
mod verification_tests {
    use super::*;

    #[test]
    fn verification_sizes_are_hints_and_reads_can_reuse_a_range_buffer() {
        assert_eq!(verification_buffer(0).len(), 4096);
        assert_eq!(verification_buffer(7777).len(), 7777);
        assert_eq!(verification_buffer(u64::MAX).len(), CHUNK);
        let bytes = vec![0x5a; 10001];
        let expected = Digest::hash_bytes(HashAlgorithm::Sha256, &bytes);
        let mut short = verification_buffer(0);
        expected
            .verify_reader(&mut bytes.as_slice(), &mut short)
            .unwrap();
        let mut data = Some(short);
        assert_eq!(reusable_buffer(&mut data, Some(7777)).len(), 8192);
        let grown = reusable_buffer(&mut data, Some(u64::MAX));
        assert_eq!(grown.len(), CHUNK);
        let address = grown.as_ptr();
        expected
            .verify_reader(&mut bytes.as_slice(), grown)
            .unwrap();
        let same = reusable_buffer(&mut data, Some(17));
        assert_eq!(same.as_ptr(), address);
        assert_eq!(same.len(), 4096);
        let mut smaller = &bytes[..17];
        Digest::hash_bytes(HashAlgorithm::Blake3, smaller)
            .verify_reader(&mut smaller, same)
            .unwrap();
        let mut large = Some(vec![0x55; CHUNK + 1]);
        assert_eq!(reusable_buffer(&mut large, None).len(), CHUNK);
        assert_eq!(large.unwrap().len(), CHUNK + 1);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::Seek;

    const MIB: u64 = 1 << 20;

    fn fixture(len: u64) -> (tempfile::TempDir, std::path::PathBuf, Vec<u8>) {
        let dir = crate::test_support::tempdir().unwrap();
        let path = dir.path().join("file");
        let bytes: Vec<u8> = (0..len).map(|i| (i ^ (i >> 9) ^ (i >> 17)) as u8).collect();
        std::fs::write(&path, &bytes).unwrap();
        (dir, path, bytes)
    }

    /// Hash `path` with the second thread from 8 MiB on, requiring that no
    /// read has started beyond the bytes each `check` call is asked about.
    fn overlapped(
        path: &std::path::Path,
        algorithm: HashAlgorithm,
        check: &mut dyn FnMut(u64) -> anyhow::Result<()>,
    ) -> anyhow::Result<(u64, [u8; 32])> {
        OVERLAP_CACHED_READS.set(true);
        let file = File::open(path).unwrap();
        let mut hasher = algorithm.hasher();
        let size = sequential_file_hash(&file, &mut hasher, &mut None, &mut |mut file, size| {
            assert_eq!(file.stream_position().unwrap(), size);
            check(size)
        })?;
        Ok((size, hasher.finalize()))
    }

    #[test]
    fn overlapped_hash_matches_a_single_pass() {
        // The last chunk before the second thread starts, one byte and a
        // partial chunk after it, and whole chunks after it.
        for len in [8 * MIB, 8 * MIB + 1, 9 * MIB + 12345, 11 * MIB] {
            let (_dir, path, bytes) = fixture(len);
            let algorithms: &[HashAlgorithm] = if len == 9 * MIB + 12345 {
                &[
                    HashAlgorithm::Blake3,
                    HashAlgorithm::Sha256,
                    HashAlgorithm::Md5,
                    HashAlgorithm::Xxh3,
                ]
            } else {
                &[HashAlgorithm::Sha256]
            };
            for &algorithm in algorithms {
                assert_eq!(
                    overlapped(&path, algorithm, &mut |_| Ok(())).unwrap(),
                    (len, algorithm.hash(&bytes)),
                    "{algorithm:?} over {len} bytes"
                );
            }
        }
    }

    #[test]
    fn overlapped_hash_stops_at_a_failed_check() {
        let (_dir, path, _) = fixture(12 * MIB);
        let mut largest = 0;
        let error = overlapped(&path, HashAlgorithm::Sha256, &mut |size| {
            largest = size;
            anyhow::ensure!(size < 10 * MIB, "stopped at {size}");
            Ok(())
        })
        .unwrap_err();
        assert_eq!(error.to_string(), format!("stopped at {}", 10 * MIB));
        assert_eq!(largest, 10 * MIB);
    }

    #[test]
    fn overlapped_hash_reads_to_the_current_end_of_file() {
        for (at, new_len) in [(9 * MIB, 9 * MIB + 4096), (10 * MIB, 11 * MIB)] {
            let (_dir, path, mut bytes) = fixture(10 * MIB);
            bytes.resize(new_len as usize, 0);
            let mut resized = false;
            let result = overlapped(&path, HashAlgorithm::Sha256, &mut |size| {
                if size == at && !std::mem::replace(&mut resized, true) {
                    File::options().write(true).open(&path)?.set_len(new_len)?;
                }
                Ok(())
            });
            assert_eq!(
                result.unwrap(),
                (new_len, HashAlgorithm::Sha256.hash(&bytes))
            );
        }
    }
}
