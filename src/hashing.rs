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
    scratch: &mut Option<Vec<u8>>,
    check: &mut impl FnMut(&std::fs::File, u64) -> anyhow::Result<()>,
) -> anyhow::Result<[u8; 32]> {
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    const WINDOW: usize = 8 * STRIPE;

    // Count files using or waiting for the pool, from both sides of a
    // local comparison. This only influences how we divide the work.
    static ACTIVE: AtomicUsize = AtomicUsize::new(0);
    struct ActiveFile;
    impl Drop for ActiveFile {
        fn drop(&mut self) {
            ACTIVE.fetch_sub(1, Relaxed);
        }
    }

    let pool = comparison_pool()?;
    let readers = pool.current_num_threads();
    #[cfg(target_os = "linux")]
    let mut direct = if let Some(input) = direct::cold_input(file, size)? {
        *scratch = None;
        Some((input, direct::Buffer::new(WINDOW)?))
    } else {
        None
    };
    let mut storage = scratch.take().unwrap_or_default();
    let mut hash = blake3::Hasher::new();
    let mut offset = 0;
    ACTIVE.fetch_add(1, Relaxed);
    let _active = ActiveFile;
    while offset < size {
        let n = (size - offset).min(WINDOW as u64) as usize;
        check(file, offset)?;
        #[cfg(target_os = "linux")]
        let aligned = direct
            .as_mut()
            .map(|(input, buffer)| (&*input, buffer.as_mut()));
        #[cfg(not(target_os = "linux"))]
        let aligned: Option<(&std::fs::File, &mut [u8])> = None;
        if let Some((input, buffer)) = aligned {
            // Keep direct I/O concurrent and page aligned, as before.
            pool.install(|| hash_stripes(file, input, offset, &mut buffer[..n], &mut hash))?;
        } else {
            hash_buffered_window(pool, file, offset, n, &mut storage, &mut hash, || {
                readers > 1 && ACTIVE.load(Relaxed) <= readers
            })?;
        }
        offset += n as u64;
        check(file, offset)?;
    }
    if !storage.is_empty() && storage.capacity() <= STRIPE {
        *scratch = Some(storage);
    }
    Ok(*hash.finalize().as_bytes())
}

const STRIPE: usize = 1 << 20;

/// Use one stripe while other files can occupy the available readers.
/// A slow file may outlive its peers, so offer the rest of the window
/// to those readers as soon as they have time for it.
fn hash_buffered_window(
    pool: &rayon::ThreadPool,
    file: &std::fs::File,
    mut offset: u64,
    mut remaining: usize,
    storage: &mut Vec<u8>,
    hash: &mut blake3::Hasher,
    mut split: impl FnMut() -> bool + Send,
) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    fn buffer(storage: &mut Vec<u8>, size: usize) -> &mut [u8] {
        // Allocate on the calling thread, where this buffer is freed.
        // Moving large allocations among the readers costs memory on glibc.
        if storage.len() < size {
            drop(std::mem::take(storage));
            *storage = vec![0; size];
        }
        &mut storage[..size]
    }

    let window = remaining;
    if remaining <= STRIPE || !split() {
        let stripe = buffer(storage, remaining.min(STRIPE));
        pool.install(|| -> std::io::Result<()> {
            // The pool may have cleared its backlog while we waited.
            while remaining != 0 && (remaining <= STRIPE || !split()) {
                let read = remaining.min(STRIPE);
                file.read_exact_at(&mut stripe[..read], offset)?;
                hash.update(&stripe[..read]);
                offset += read as u64;
                remaining -= read;
            }
            Ok(())
        })?;
    }
    if remaining > 0 {
        // Leave room for the next window too if we split partway through.
        let bytes = &mut buffer(storage, window)[..remaining];
        pool.install(|| hash_stripes(file, file, offset, bytes, hash))?;
    }
    Ok(())
}

fn hash_stripes(
    file: &std::fs::File,
    input: &std::fs::File,
    offset: u64,
    bytes: &mut [u8],
    hash: &mut blake3::Hasher,
) -> std::io::Result<()> {
    use rayon::prelude::*;
    use std::os::unix::fs::FileExt;
    bytes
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
    hash.update_rayon(bytes);
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    /// Lets a test take the second thread on a file whose reads never wait.
    pub(crate) static OVERLAP_CACHED_READS: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// Hash `file` from its current position in reads of up to 1 MiB. The
/// length at open only sizes the buffer. Call `check` with the bytes read
/// so far before each read and before hashing what the read returned.
/// Return the size hashed.
///
/// On Linux, from 8 MiB on, a file whose reads wait for storage has its
/// remaining chunks read on a second thread. A cached file stays on this
/// one: moving its chunks between cores costs more than reading them.
pub(crate) fn sequential_file_hash(
    file: &std::fs::File,
    size_hint: u64,
    hasher: &mut Hasher,
    scratch: &mut Option<Vec<u8>>,
    check: &mut impl FnMut(&std::fs::File, u64) -> anyhow::Result<()>,
) -> anyhow::Result<u64> {
    use std::io::Read;
    let mut input = file;
    // A preview can hash small files on many connections. Reuse each
    // connection's range buffer without reserving a MiB on all of them.
    let mut buffer = reusable_buffer(scratch, Some(size_hint));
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
        if size > size_hint && buffer.len() < CHUNK {
            // The file grew or never reported its true size. Keep reading
            // to EOF with the usual chunk size, including on a second thread.
            buffer = reusable_buffer(scratch, None);
        }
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
        let size = sequential_file_hash(
            &file,
            file.metadata()?.len(),
            &mut hasher,
            &mut None,
            &mut |mut file, size| {
                assert_eq!(file.stream_position().unwrap(), size);
                check(size)
            },
        )?;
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

#[cfg(test)]
mod comparison_tests {
    use super::*;
    use std::fs::File;

    #[test]
    fn buffered_comparisons_can_split_mid_window() {
        let dir = crate::test_support::tempdir().unwrap();
        let path = dir.path().join("file");
        let bytes: Vec<_> = (0..9 * STRIPE + 71).map(|i| (i % 251) as u8).collect();
        std::fs::write(&path, &bytes).unwrap();
        let file = File::open(path).unwrap();
        let expected = blake3::hash(&bytes);
        let pool = comparison_pool().unwrap();
        // We check once before entering the pool and again before
        // each stripe that can still share work with another reader.
        for after in [0, 1, 2, 4, 7, 8, usize::MAX] {
            let mut storage = vec![0x5a; STRIPE];
            let original = storage.as_ptr();
            let mut hash = blake3::Hasher::new();
            let mut calls = 0;
            hash_buffered_window(pool, &file, 0, 8 * STRIPE, &mut storage, &mut hash, || {
                calls += 1;
                calls > after
            })
            .unwrap();
            if after >= 8 {
                assert_eq!(storage.as_ptr(), original);
                assert_eq!(storage.len(), STRIPE);
            } else {
                assert_eq!(storage.len(), 8 * STRIPE);
            }
            hash_buffered_window(
                pool,
                &file,
                (8 * STRIPE) as u64,
                STRIPE + 71,
                &mut storage,
                &mut hash,
                || after >= 8,
            )
            .unwrap();
            assert_eq!(hash.finalize(), expected);
        }
    }

    #[test]
    fn parallel_file_hash_checks_each_window_and_refuses_a_truncation() {
        let dir = crate::test_support::tempdir().unwrap();
        let path = dir.path().join("file");
        let write = File::create(&path).unwrap();
        let size = (9 << 20) + 71;
        write.set_len(size).unwrap();
        let file = File::open(path).unwrap();
        let mut scratch = Some(vec![1; 17]);
        let mut visits = Vec::new();
        let result = parallel_file_hash(&file, size, &mut scratch, &mut |_, read| {
            visits.push(read);
            Ok(())
        })
        .unwrap();
        assert_eq!(result, HashAlgorithm::Blake3.hash_zeros(size));
        assert_eq!(visits, [0, 8 << 20, 8 << 20, size]);
        assert!(scratch.as_ref().is_none_or(|v| v.capacity() <= STRIPE));
        let cancelled = parallel_file_hash(&file, size, &mut scratch, &mut |_, read| {
            anyhow::ensure!(read < 8 << 20, "cancelled at {read}");
            Ok(())
        })
        .unwrap_err();
        assert_eq!(cancelled.to_string(), "cancelled at 8388608");
        let short = parallel_file_hash(&file, size, &mut scratch, &mut |_, read| {
            if read == 8 << 20 {
                write.set_len(read)?;
            }
            Ok(())
        })
        .unwrap_err();
        assert_eq!(
            short.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::UnexpectedEof
        );
    }
}
