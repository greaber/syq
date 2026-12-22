//! Whole-object identities, and any provider part checksums, from one file read.
use super::{Algorithm, ComparisonAlgorithm, Digest, HashAlgorithm, Result};
use std::sync::{
    atomic::{AtomicUsize, Ordering::Relaxed},
    Mutex,
};

pub(super) struct Hashes {
    pub whole: String,
    pub comparison: Option<String>,
    /// One per part; empty when uploads send no request checksum.
    pub checksums: Vec<String>,
    /// Recheck the pathname once all parallel readers have finished.
    pub concurrent: bool,
}

struct PartHashes {
    checksums: Vec<String>,
    blake3: Option<[u8; 32]>,
}

#[derive(Clone, Copy)]
pub(super) struct PartChecksums {
    pub request: Algorithm,
    pub content_md5: bool,
    pub may_send_body: bool,
}

impl PartChecksums {
    fn for_upload(self) -> Algorithm {
        if self.request == Algorithm::None && self.content_md5 {
            Algorithm::Md5
        } else {
            self.request
        }
    }

    /// Keep delegated checksums and source checks even for a comparison.
    /// With aligned BLAKE3 parts, the tree alone retains the per-part
    /// checks and final pathname check.
    pub(super) fn needed(self, whole: HashAlgorithm, part_size: u64) -> Algorithm {
        if !self.may_send_body
            && whole == HashAlgorithm::Blake3
            && part_size.is_multiple_of(blake3::CHUNK_LEN as u64)
        {
            self.request
        } else {
            self.for_upload()
        }
    }
}

/// Hashes of contents already in memory, as consecutive chunks. They form a
/// single part.
pub(super) fn bytes<'a>(
    chunks: impl IntoIterator<Item = &'a [u8]>,
    native: Algorithm,
    whole: HashAlgorithm,
    comparison: Option<ComparisonAlgorithm>,
) -> Hashes {
    let mut whole_hash = whole.hasher();
    let mut comparison_hash = comparison
        .filter(|&algorithm| algorithm != ComparisonAlgorithm::Hash(whole))
        .map(ComparisonAlgorithm::hasher);
    let mut native_hash = native.hasher();
    for chunk in chunks {
        whole_hash.update(chunk);
        if let Some(hash) = &mut comparison_hash {
            hash.update(chunk);
        }
        if let Some(hash) = &mut native_hash {
            hash.update(chunk);
        }
    }
    let whole_digest = Digest::from_hash(whole, &whole_hash.finalize()).value;
    let comparison = comparison.map(|_| match comparison_hash.take() {
        Some(hash) => hash.finish(),
        None => whole_digest.clone(),
    });
    Hashes {
        whole: whole_digest,
        comparison,
        concurrent: false,
        checksums: native_hash.map(|hash| hash.finish()).into_iter().collect(),
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod batch;

/// Do `count` pieces of work on the hashing threads. They serve callers in the
/// order these came: a later file gets only the threads that earlier ones have
/// no more pieces for. An upload starts once its file is hashed, so the first
/// files can be sent while later ones are still read. Without the lock, files
/// that come together would share the threads.
///
/// A parallel iterator does not do this. A thread in it waits for the pieces
/// that others took, and rayon has it work on another file meanwhile, so the
/// first file would be done only after the last. Here only the caller waits. It
/// is one of these threads just for a file whose other hash cannot be divided.
fn in_order<T: Send>(count: usize, work: impl Fn(usize) -> Result<T> + Sync) -> Result<Vec<T>> {
    static QUEUE: Mutex<()> = Mutex::new(());
    let next = AtomicUsize::new(0);
    let done = Mutex::new(Vec::with_capacity(count));
    rayon::in_place_scope_fifo(|scope| {
        let _queue = QUEUE.lock().unwrap();
        for _ in 0..rayon::current_num_threads().min(count) {
            scope.spawn_fifo(|_| loop {
                let index = next.fetch_add(1, Relaxed);
                if index >= count {
                    return;
                }
                let result = work(index);
                if result.is_err() {
                    // Leave the rest: the file cannot be hashed.
                    next.store(count, Relaxed);
                }
                done.lock().unwrap().push((index, result));
            });
        }
    });
    let mut done = done.into_inner().unwrap();
    done.sort_unstable_by_key(|(index, _)| *index);
    done.into_iter().map(|(_, result)| result).collect()
}

fn read_part(
    source: &super::Source,
    file: &std::fs::File,
    end: u64,
    buffer: &mut [u8],
    offset: u64,
) -> Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buffer, offset)?;
    if offset + buffer.len() as u64 == end {
        source.check(file)?;
    }
    Ok(())
}

pub(super) fn file(
    source: &super::Source,
    file: &std::fs::File,
    _readers: Option<&tokio::sync::Semaphore>,
    part_size: u64,
    checksums: PartChecksums,
    whole: HashAlgorithm,
    comparison: Option<ComparisonAlgorithm>,
) -> Result<Hashes> {
    let size = source.meta.len;
    let open =
        |end| Ok(move |buffer: &mut [u8], offset| read_part(source, file, end, buffer, offset));
    let part_checksums = checksums.needed(whole, part_size);
    let read = || ranges(size, part_size, part_checksums, whole, comparison, open);
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    // Keep the upload reader's read-ahead on cold files even when a
    // comparison can omit the MD5 calculations.
    match batch::mode(
        size,
        part_size,
        checksums.request,
        checksums.for_upload(),
        whole,
        comparison,
    ) {
        Some(batch::Mode::BatchMd5) => {
            let need_md5 = part_checksums == Algorithm::Md5;
            if let Some(plan) = batch::for_file(source, file, part_size, need_md5, _readers) {
                return batch::hash(size, part_size, plan, comparison.is_some(), open);
            }
            if !need_md5 {
                // Too few groups can leave a cold comparison on the
                // ordinary BLAKE3 reader. Keep its read-ahead hint.
                return batch::blake3_reads(file, None, |_| read());
            }
        }
        Some(batch::Mode::Blake3) => {
            let streams = batch::blake3_streams(source, part_size, _readers);
            return batch::blake3_reads(file, streams, |plan| match plan {
                Some(plan) => batch::hash(size, part_size, plan, comparison.is_some(), open),
                None => read(),
            });
        }
        None => {}
    }
    read()
}

// Keep the small-file path to one read for every algorithm. Large files read
// parts in parallel for any request checksums and for BLAKE3, whose subtrees can
// reuse that read when each part starts at a BLAKE3 chunk boundary. Other whole
// hashes use one sequential read, alongside the parts when they have work.
// The factory gives each parallel part and whole-file pass its own reader. Its
// end offset lets the caller check source identity after the reader's final
// read. Readers may share one open file: the last check to run follows every
// read.
pub(super) fn ranges<R>(
    size: u64,
    part_size: u64,
    native: Algorithm,
    whole: HashAlgorithm,
    comparison: Option<ComparisonAlgorithm>,
    open: impl Fn(u64) -> Result<R> + Sync,
) -> Result<Hashes>
where
    R: FnMut(&mut [u8], u64) -> Result<()>,
{
    let blake3_cmp = ComparisonAlgorithm::Hash(HashAlgorithm::Blake3);
    let whole_cmp = ComparisonAlgorithm::Hash(whole);
    let tree = size > part_size
        && part_size.is_multiple_of(blake3::CHUNK_LEN as u64)
        && (whole == HashAlgorithm::Blake3 || comparison == Some(blake3_cmp));
    let parallel =
        size >= 32 * 1024 * 1024 && size > part_size && (native != Algorithm::None || tree);
    let reusable = |algorithm| parallel && tree && algorithm == blake3_cmp;
    let mut whole_hashes: Vec<_> = [Some(whole_cmp), comparison]
        .into_iter()
        .flatten()
        .filter(|&algorithm| !reusable(algorithm))
        .fold(Vec::new(), |mut hashes, algorithm| {
            if !hashes.iter().any(|(a, _)| *a == algorithm) {
                hashes.push((algorithm, algorithm.hasher()));
            }
            hashes
        });
    let PartHashes { checksums, blake3 } = if parallel && whole_hashes.is_empty() {
        parallel_parts(size, part_size, native, tree, &open)?
    } else if parallel {
        let (whole_result, parts) = rayon::join(
            || -> Result<()> {
                let mut read = open(size)?;
                let mut buffer = crate::s3::file_body::scratch();
                let mut offset = 0;
                while offset < size {
                    let length = (size - offset).min(buffer.len() as u64) as usize;
                    read(&mut buffer[..length], offset)?;
                    for (_, hash) in &mut whole_hashes {
                        hash.update(&buffer[..length]);
                    }
                    offset += length as u64;
                }
                Ok(())
            },
            || parallel_parts(size, part_size, native, tree, &open),
        );
        whole_result?;
        parts?
    } else {
        let mut read = open(size)?;
        let mut parts = Vec::new();
        // Most files are far smaller than the read size, and preparation
        // hashes many at once: a whole pooled buffer each costs far more
        // memory than one the file's size.
        let mut small;
        let mut pooled;
        let buffer: &mut [u8] = if size < 1024 * 1024 {
            small = vec![0; size as usize];
            &mut small
        } else {
            pooled = crate::s3::file_body::scratch();
            &mut pooled
        };
        for index in 0..size.div_ceil(part_size).max(1) {
            let mut hash = native.hasher();
            let mut offset = index * part_size;
            let end = (offset + part_size).min(size);
            while offset < end {
                let length = (end - offset).min(buffer.len() as u64) as usize;
                read(&mut buffer[..length], offset)?;
                if let Some(hash) = &mut hash {
                    hash.update(&buffer[..length]);
                }
                for (_, whole) in &mut whole_hashes {
                    whole.update(&buffer[..length]);
                }
                offset += length as u64;
            }
            parts.extend(hash.map(|hash| hash.finish()));
        }
        PartHashes {
            checksums: parts,
            blake3: None,
        }
    };
    let digests: Vec<_> = whole_hashes
        .into_iter()
        .map(|(algorithm, hash)| (algorithm, hash.finish()))
        .collect();
    let digest = |algorithm| {
        if let Some(hash) = blake3.filter(|_| algorithm == blake3_cmp) {
            Digest::from_hash(HashAlgorithm::Blake3, &hash).value
        } else {
            digests
                .iter()
                .find(|(candidate, _)| *candidate == algorithm)
                .unwrap()
                .1
                .clone()
        }
    };
    Ok(Hashes {
        concurrent: parallel,
        whole: digest(whole_cmp),
        comparison: comparison.map(digest),
        checksums,
    })
}

// Each aligned part is split into complete BLAKE3 subtrees, with a possibly
// short final chunk at EOF. No subtree crosses a provider part boundary.
fn parallel_parts<R>(
    size: u64,
    part_size: u64,
    native: Algorithm,
    tree: bool,
    open: impl Fn(u64) -> Result<R> + Sync,
) -> Result<PartHashes>
where
    R: FnMut(&mut [u8], u64) -> Result<()>,
{
    use super::subtrees::{self, Subtree};
    use blake3::hazmat::HasherExt;
    anyhow::ensure!(!tree || (size > part_size && part_size > 0 && part_size.is_multiple_of(1024)));
    let parts = in_order(size.div_ceil(part_size) as usize, |index| -> Result<_> {
        let start = index as u64 * part_size;
        let end = (start + part_size).min(size);
        let mut read = open(end)?;
        let mut native = native.hasher();
        let mut subtrees = Vec::new();
        let mut buffer = crate::s3::file_body::scratch();
        let length = buffer.len().min(part_size as usize);
        let buffer = &mut buffer[..length];
        let mut offset = start;
        while offset < end {
            let subtree_start = offset;
            let length = if tree {
                subtrees::length(offset, end)
            } else {
                end - offset
            };
            let subtree_end = offset + length;
            let mut subtree = tree.then(|| {
                let mut hash = blake3::Hasher::new();
                hash.set_input_offset(offset);
                hash
            });
            while offset < subtree_end {
                let length = (subtree_end - offset).min(buffer.len() as u64) as usize;
                read(&mut buffer[..length], offset)?;
                if let Some(native) = &mut native {
                    native.update(&buffer[..length]);
                }
                if let Some(subtree) = &mut subtree {
                    subtree.update(&buffer[..length]);
                }
                offset += length as u64;
            }
            if let Some(subtree) = subtree {
                subtrees.push(Subtree {
                    offset: subtree_start,
                    hash: subtree.finalize_non_root(),
                });
            }
        }
        Ok((native.map(|hash| hash.finish()), subtrees))
    })?;
    let mut checksums = Vec::with_capacity(parts.len());
    let mut subtrees = Vec::new();
    for (checksum, pieces) in parts {
        checksums.extend(checksum);
        subtrees.extend(pieces);
    }
    Ok(PartHashes {
        checksums,
        blake3: tree.then(|| subtrees::merge(&subtrees, size)),
    })
}

#[cfg(test)]
mod tests {
    use super::bytes as bytes_hashes;
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Two threads share the first file. Its last piece waits for the second
    /// file to start, which then goes on only once the first is done.
    #[test]
    fn a_file_is_done_while_later_ones_are_still_hashed() {
        use std::sync::mpsc;
        struct Event(mpsc::Sender<()>, Mutex<mpsc::Receiver<()>>);
        impl Event {
            fn new() -> Self {
                let (happened, wait) = mpsc::channel();
                Self(happened, Mutex::new(wait))
            }
            fn happened(&self) -> Result<()> {
                Ok(self.0.send(())?)
            }
            fn wait(&self) -> Result<()> {
                let limit = std::time::Duration::from_secs(5);
                Ok(self.1.lock().unwrap().recv_timeout(limit)?)
            }
        }
        // With more threads the first file might be done by chance.
        let _ = rayon::ThreadPoolBuilder::new()
            .num_threads(2)
            .build_global();
        let [first_started, shared, second_started, first_done] =
            std::array::from_fn(|_| Event::new());
        std::thread::scope(|threads| {
            let first = threads.spawn(|| {
                let pieces = in_order(3, |index| {
                    match index {
                        0 => first_started.happened().and_then(|()| shared.wait())?,
                        1 => shared.happened()?,
                        _ => second_started.wait()?,
                    }
                    Ok(index)
                });
                first_done.happened().unwrap();
                pieces
            });
            first_started.wait().unwrap();
            // A file in one piece would not need the hashing threads.
            let second = in_order(2, |index| {
                if index == 0 {
                    second_started.happened()?;
                    first_done.wait()?;
                }
                Ok(())
            });
            assert_eq!(first.join().unwrap().unwrap(), [0, 1, 2]);
            second.unwrap();
        });
    }

    #[test]
    fn a_failed_piece_fails_the_file_and_leaves_the_rest() {
        let tried = AtomicUsize::new(0);
        let result = in_order(1 << 20, |index| {
            tried.fetch_add(1, Relaxed);
            anyhow::ensure!(index != 3, "piece {index}");
            Ok(())
        });
        assert_eq!(result.unwrap_err().to_string(), "piece 3");
        assert!(tried.into_inner() < 1 << 20);
    }

    #[test]
    fn comparisons_can_omit_only_the_unused_content_md5() {
        let blake = HashAlgorithm::Blake3;
        let part = 16 << 20;
        let policy = |request, content_md5, may_send_body| PartChecksums {
            request,
            content_md5,
            may_send_body,
        };
        let ordinary =
            |sends, whole, size| policy(Algorithm::None, true, sends).needed(whole, size);
        assert_eq!(
            policy(Algorithm::None, true, false).for_upload(),
            Algorithm::Md5
        );
        assert_eq!(ordinary(false, blake, part), Algorithm::None);
        assert_eq!(ordinary(true, blake, part), Algorithm::Md5);
        assert_eq!(ordinary(false, blake, part + 1), Algorithm::Md5);
        assert_eq!(ordinary(false, HashAlgorithm::Sha256, part), Algorithm::Md5);
        for request in [Algorithm::Md5, Algorithm::Sha256] {
            assert_eq!(policy(request, true, false).needed(blake, part), request);
        }
        assert_eq!(
            policy(Algorithm::None, false, true).needed(blake, part),
            Algorithm::None
        );
    }

    #[test]
    fn parallel_subtrees_match_standard_blake3_with_one_read() {
        let bytes: Vec<_> = (0..5 * 1024 * 1024 + 31).map(|n| (n % 251) as u8).collect();
        for part_size in [
            1024usize,
            2048,
            3 * 1024,
            5 * 1024,
            1024 * 1024,
            5 * 1024 * 1024,
        ] {
            let sizes = [
                part_size + 1,
                2 * part_size,
                3 * part_size - 1,
                3 * part_size,
                4 * part_size,
                bytes.len(),
            ];
            for size in sizes.into_iter().filter(|&size| size <= bytes.len()) {
                for native in [Algorithm::None, Algorithm::Sha256, Algorithm::Md5] {
                    let read_bytes = AtomicUsize::new(0);
                    let PartHashes {
                        checksums: parts,
                        blake3: whole,
                    } = parallel_parts(size as u64, part_size as u64, native, true, |_| {
                        Ok(|buffer: &mut [u8], offset| {
                            buffer.copy_from_slice(
                                &bytes[offset as usize..offset as usize + buffer.len()],
                            );
                            read_bytes.fetch_add(buffer.len(), Ordering::Relaxed);
                            Ok(())
                        })
                    })
                    .unwrap();
                    assert_eq!(
                        Digest::from_hash(HashAlgorithm::Blake3, &whole.unwrap()).value,
                        blake3::hash(&bytes[..size]).to_hex().to_string(),
                        "size {size} part {part_size}"
                    );
                    assert_eq!(read_bytes.load(Ordering::Relaxed), size);
                    assert_eq!(
                        parts,
                        bytes[..size]
                            .chunks(part_size)
                            .filter_map(|b| native.digest(b))
                            .collect::<Vec<_>>()
                    );
                }
            }
        }
        assert!(parallel_parts(4096, 3073, Algorithm::None, true, |_| Ok(
            |_: &mut [u8], _| Ok(())
        ))
        .is_err());
    }

    #[test]
    fn whole_and_part_hashes_share_one_read() {
        let bytes: Vec<_> = (0..5 * 1024 * 1024 + 31).map(|n| (n % 251) as u8).collect();
        // Empty and single-part objects, multipart files below the parallel
        // threshold, and final parts with uneven lengths all share one read.
        for size in [0, 101, bytes.len()] {
            for part_size in [1024 * 1024 + 3, 3 * 1024 * 1024, 8 * 1024 * 1024] {
                for native in [Algorithm::None, Algorithm::Sha256, Algorithm::Md5] {
                    for whole in [
                        HashAlgorithm::Blake3,
                        HashAlgorithm::Sha256,
                        HashAlgorithm::Md5,
                        HashAlgorithm::Xxh3,
                    ] {
                        let read_bytes = AtomicUsize::new(0);
                        let opens = AtomicUsize::new(0);
                        let result = ranges(
                            size as u64,
                            part_size,
                            native,
                            whole,
                            Some(ComparisonAlgorithm::Hash(HashAlgorithm::Sha256)),
                            |_| {
                                opens.fetch_add(1, Ordering::Relaxed);
                                Ok(|buffer: &mut [u8], offset| {
                                    buffer.copy_from_slice(
                                        &bytes[offset as usize..offset as usize + buffer.len()],
                                    );
                                    read_bytes.fetch_add(buffer.len(), Ordering::Relaxed);
                                    Ok(())
                                })
                            },
                        )
                        .unwrap();
                        assert_eq!(read_bytes.load(Ordering::Relaxed), size);
                        assert_eq!(opens.load(Ordering::Relaxed), 1);
                        assert_eq!(
                            result.whole,
                            Digest::hash_bytes(whole, &bytes[..size]).value
                        );
                        assert_eq!(
                            result.comparison.unwrap(),
                            Digest::hash_bytes(HashAlgorithm::Sha256, &bytes[..size]).value
                        );
                        let expected: Vec<_> = if size == 0 {
                            native.digest(&[]).into_iter().collect()
                        } else {
                            bytes[..size]
                                .chunks(part_size as usize)
                                .filter_map(|b| native.digest(b))
                                .collect()
                        };
                        assert_eq!(result.checksums, expected);
                    }
                }
            }
        }
    }

    #[test]
    fn large_file_read_counts_distinguish_subtree_and_general_hash_paths() {
        let bytes: Vec<_> = (0..32 * 1024 * 1024 + 23)
            .map(|n| (n % 251) as u8)
            .collect();
        for native in [Algorithm::None, Algorithm::Sha256, Algorithm::Md5] {
            for (part_size, whole, comparison, reads) in [
                (16 * 1024 * 1024, HashAlgorithm::Blake3, None, 1),
                (5 * 1024 * 1024, HashAlgorithm::Blake3, None, 1),
                (5 * 1024 * 1024 + 1, HashAlgorithm::Blake3, None, 2),
                (
                    16 * 1024 * 1024,
                    HashAlgorithm::Blake3,
                    Some(ComparisonAlgorithm::Hash(HashAlgorithm::Sha256)),
                    2,
                ),
                (
                    16 * 1024 * 1024,
                    HashAlgorithm::Blake3,
                    Some(ComparisonAlgorithm::Crc64Nvme),
                    2,
                ),
                (
                    16 * 1024 * 1024,
                    HashAlgorithm::Sha256,
                    Some(ComparisonAlgorithm::Hash(HashAlgorithm::Blake3)),
                    2,
                ),
            ] {
                let read_bytes = AtomicUsize::new(0);
                let opens = AtomicUsize::new(0);
                let result = ranges(
                    bytes.len() as u64,
                    part_size,
                    native,
                    whole,
                    comparison,
                    |end| {
                        opens.fetch_add(1, Ordering::Relaxed);
                        let bytes = &bytes;
                        let read_bytes = &read_bytes;
                        let mut next = None;
                        Ok(move |buffer: &mut [u8], offset| {
                            assert!(next.is_none_or(|next| next == offset));
                            next = Some(offset + buffer.len() as u64);
                            assert!(next.unwrap() <= end);
                            buffer.copy_from_slice(
                                &bytes[offset as usize..offset as usize + buffer.len()],
                            );
                            read_bytes.fetch_add(buffer.len(), Ordering::Relaxed);
                            Ok(())
                        })
                    },
                )
                .unwrap();
                // Without request checksums or BLAKE3 subtrees, parts have no
                // work: one sequential read computes the whole-file hash.
                let parts_idle = native == Algorithm::None && !part_size.is_multiple_of(1024);
                assert_eq!(result.concurrent, !parts_idle);
                let (reads, expected_opens) = if parts_idle {
                    (1, 1)
                } else {
                    (reads, bytes.len().div_ceil(part_size as usize) + reads - 1)
                };
                assert_eq!(read_bytes.load(Ordering::Relaxed), reads * bytes.len());
                assert_eq!(opens.load(Ordering::Relaxed), expected_opens);
                assert_eq!(result.whole, Digest::hash_bytes(whole, &bytes).value);
                assert_eq!(
                    result.comparison,
                    comparison.map(|a| a.digest_bytes(&bytes))
                );
                assert_eq!(
                    result.checksums,
                    bytes
                        .chunks(part_size as usize)
                        .filter_map(|b| native.digest(b))
                        .collect::<Vec<_>>()
                );
            }
        }
    }

    /// Held contents hash the same however they are split into chunks.
    #[test]
    fn chunked_bytes_hash_like_one_slice() {
        let bytes: Vec<_> = (0..3 * 1024 * 1024 + 17).map(|n| (n % 251) as u8).collect();
        for split in [0, 1, 1024 * 1024, bytes.len()] {
            let chunks: Vec<&[u8]> = if split == 0 {
                Vec::new()
            } else {
                bytes.chunks(split).collect()
            };
            let content = if split == 0 { &[][..] } else { &bytes[..] };
            for native in [Algorithm::None, Algorithm::Sha256, Algorithm::Md5] {
                for (whole, comparison) in [
                    (HashAlgorithm::Blake3, None),
                    (
                        HashAlgorithm::Blake3,
                        Some(ComparisonAlgorithm::Hash(HashAlgorithm::Blake3)),
                    ),
                    (
                        HashAlgorithm::Sha256,
                        Some(ComparisonAlgorithm::Hash(HashAlgorithm::Xxh3)),
                    ),
                    (HashAlgorithm::Blake3, Some(ComparisonAlgorithm::Crc64Nvme)),
                ] {
                    let result = bytes_hashes(chunks.iter().copied(), native, whole, comparison);
                    assert_eq!(result.whole, Digest::hash_bytes(whole, content).value);
                    assert_eq!(
                        result.comparison,
                        comparison.map(|a| a.digest_bytes(content))
                    );
                    assert_eq!(
                        result.checksums,
                        native.digest(content).into_iter().collect::<Vec<_>>()
                    );
                }
            }
        }
    }

    #[test]
    fn short_reads_fail_before_returning_any_hash() {
        let result = ranges(
            100,
            50,
            Algorithm::Sha256,
            HashAlgorithm::Blake3,
            None,
            |_| {
                Ok(|_: &mut [u8], _| {
                    Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into())
                })
            },
        );
        assert!(result.is_err());
    }
}
