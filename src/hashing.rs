pub(crate) use syq_proto::hashing::*;

pub(crate) fn copy_hashing_from_args(args: &crate::cli::Args) -> CopyHashing {
    CopyHashing {
        policy: args.hashing,
        expected_hash: None,
    }
}

/// Maximum number of threads in the shared comparison pool.
pub(crate) const COMPARISON_THREADS: usize = 8;

/// Bound aggregate hashing parallelism across files and ranges on this host.
pub(crate) fn comparison_pool() -> anyhow::Result<&'static rayon::ThreadPool> {
    use std::sync::OnceLock;
    static POOL: OnceLock<Result<rayon::ThreadPool, String>> = OnceLock::new();
    POOL.get_or_init(|| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(
                std::thread::available_parallelism()
                    .map_or(1, usize::from)
                    .min(COMPARISON_THREADS),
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

/// Minimum size of a BLAKE3 comparison that uses the shared pool.
pub(crate) const LARGE_FILE: u64 = 8 << 20;

/// Hash exactly the scanned size. Use the thread's own buffer when the
/// comparison is already parallel across files. The direct reader still
/// needs an aligned buffer and concurrent reads to keep the device busy.
pub(crate) fn large_file_hash(
    file: &std::fs::File,
    size: u64,
    split: impl Fn() -> bool + Sync,
    scratch: &mut Option<Vec<u8>>,
    check: &mut impl FnMut(&std::fs::File, u64) -> anyhow::Result<()>,
) -> anyhow::Result<[u8; 32]> {
    use rayon::prelude::*;
    use std::fs::File;
    use std::os::unix::fs::FileExt;
    const STRIPE: usize = 1 << 20;
    const BUFFER: usize = 8 * STRIPE;
    let pool = comparison_pool()?;
    let mut read = |input: &File,
                    mut aligned: Option<&mut [u8]>,
                    scratch: &mut Option<Vec<u8>>|
     -> anyhow::Result<_> {
        let mut hash = blake3::Hasher::new();
        let mut offset = 0;
        let mut ranges = Vec::new();
        while offset < size {
            let n = (size - offset).min(BUFFER as u64) as usize;
            check(file, offset)?;
            pool.install(|| -> std::io::Result<()> {
                let mut start = 0;
                if aligned.is_none() && ranges.is_empty() {
                    // A slow file may outlive its peers. Split the unread
                    // suffix when they finish, even in the first window.
                    while size - offset - start as u64 <= STRIPE as u64 || !split() {
                        let stripe = scratch.get_or_insert_with(Vec::new);
                        if stripe.len() < STRIPE {
                            stripe.reserve_exact(STRIPE - stripe.len());
                            stripe.resize(STRIPE, 0);
                        }
                        let stripe = &mut stripe[..STRIPE.min(n - start)];
                        file.read_exact_at(stripe, offset + start as u64)?;
                        hash.update(stripe);
                        start += stripe.len();
                        if start == n {
                            return Ok(());
                        }
                    }
                    *scratch = None;
                    let left = size - offset - start as u64;
                    ranges.resize(left.min(BUFFER as u64) as usize, 0);
                }
                let buffer = aligned.as_deref_mut().unwrap_or(&mut ranges);
                let remaining = &mut buffer[..n - start];
                remaining
                    .par_chunks_mut(STRIPE)
                    .enumerate()
                    .try_for_each(|(i, stripe)| {
                        // The last partial block may be unaligned for direct I/O.
                        let source = if stripe.len().is_multiple_of(4096) {
                            input
                        } else {
                            file
                        };
                        source.read_exact_at(stripe, offset + (start + i * STRIPE) as u64)
                    })?;
                hash.update_rayon(remaining);
                Ok(())
            })?;
            offset += n as u64;
            check(file, offset)?;
        }
        Ok(*hash.finalize().as_bytes())
    };
    #[cfg(target_os = "linux")]
    if let Some(input) = direct::cold_input(file, size)? {
        *scratch = None;
        return read(&input, Some(direct::Buffer::new(BUFFER)?.as_mut()), scratch);
    }
    read(file, None, scratch)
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
    const CHUNK: usize = 1 << 20;
    let mut buffer = scratch.take().unwrap_or_else(|| vec![0; CHUNK]);
    if buffer.len() < CHUNK {
        buffer.reserve_exact(CHUNK - buffer.len());
        buffer.resize(CHUNK, 0);
    }
    let mut size = 0u64;
    #[cfg(target_os = "linux")]
    let mut large = None;
    loop {
        check(file, size)?;
        let n = input.read(&mut buffer[..CHUNK])?;
        if n == 0 {
            *scratch = Some(buffer);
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
