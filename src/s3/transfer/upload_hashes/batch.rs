//! Use independent Content-MD5 streams to fill SIMD lanes. A worker still
//! uses one scratch buffer, so it makes smaller reads at scattered offsets.
//! Keep the sequential 1 MiB reads within each part for uncached sources.
use super::super::subtrees::{self, Part};
use super::{Algorithm, ComparisonAlgorithm, Digest, HashAlgorithm, Hashes, Result};
use base64::Engine as _;
use md5_many::{Md5Many, Md5State};
use rayon::prelude::*;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::os::fd::AsRawFd;

pub(super) fn matches_request(
    request: Algorithm,
    part_checksums: Algorithm,
    whole: HashAlgorithm,
    comparison: Option<ComparisonAlgorithm>,
) -> bool {
    // Only ordinary uploads add Content-MD5 to an otherwise unchecked
    // request. Delegated uploads keep their authorization checksum path.
    request == Algorithm::None
        && part_checksums == Algorithm::Md5
        && whole == HashAlgorithm::Blake3
        && comparison.is_none_or(|algorithm| algorithm == ComparisonAlgorithm::Hash(whole))
}

fn enough_groups(parts: u64, lanes: usize, workers: usize) -> bool {
    // Trade some thread parallelism for vectorization, but keep enough
    // full groups for at least half the workers. Short tails run separately.
    lanes >= 8 && parts / lanes as u64 >= workers.div_ceil(2) as u64
}

pub(super) fn for_file(file: &File, size: u64, part_size: u64) -> Option<Md5Many> {
    if !part_size.is_multiple_of(1 << 20) || size / part_size < 32 {
        return None;
    }
    let engine = Md5Many::new();
    if !enough_groups(
        size / part_size,
        engine.lanes(),
        rayon::current_num_threads(),
    ) {
        return None;
    }
    // A syscall filter could kill the process on an unfamiliar syscall.
    // Check this worker's mode, and skip the hint if it is unknown.
    let status = std::fs::read("/proc/thread-self/status").ok()?;
    if !unfiltered(&status) {
        return None;
    }
    // fstatfs itself can cost a server round trip on a network mount.
    let id = syq_rooted::btrfs::fdinfo_mount_id(file)?;
    let mounts = BufReader::new(File::open("/proc/self/mountinfo").ok()?);
    (local_mount(mounts, id) && cached(file, size)).then_some(engine)
}

fn unfiltered(status: &[u8]) -> bool {
    status
        .split(|b| *b == b'\n')
        .any(|line| line == b"Seccomp:\t0")
}

fn local_mount(mounts: impl BufRead, id: u64) -> bool {
    let want = id.to_string();
    for line in mounts.split(b'\n') {
        let Ok(line) = line else { return false };
        let mut fields = line.split(|b| *b == b' ');
        if fields.next() == Some(want.as_bytes()) {
            return fields.any(|f| f == b"-")
                && matches!(
                    fields.next(),
                    Some(b"ext2" | b"ext3" | b"ext4" | b"xfs" | b"tmpfs")
                );
        }
    }
    false
}

fn cached(file: &File, size: u64) -> bool {
    use linux_raw_sys::general::{__NR_cachestat, cachestat, cachestat_range};
    let range = cachestat_range { off: 0, len: size };
    let mut stats = std::mem::MaybeUninit::<cachestat>::zeroed();
    // SAFETY: the kernel reads the range and on success initializes the
    // entire result. No pages are mapped or pinned. A stale hint can only
    // change the read order, never which data or checksums we use.
    unsafe {
        libc::syscall(
            __NR_cachestat as libc::c_long,
            file.as_raw_fd(),
            &range,
            stats.as_mut_ptr(),
            0u32,
        ) == 0
            && stats.assume_init().nr_cache == size.div_ceil(4096) // x86-64 base pages
    }
}

pub(super) fn hash<R>(
    size: u64,
    part_size: u64,
    engine: Md5Many,
    compare_blake3: bool,
    open: impl Fn(u64) -> Result<R> + Sync,
) -> Result<Hashes>
where
    R: FnMut(&mut [u8], u64) -> Result<()>,
{
    let width = engine.lanes();
    let count = size.div_ceil(part_size) as usize;
    // Only equal, full lanes use the library's fast kernel. A short group
    // can otherwise occupy a single worker longer than all the full groups.
    // Schedule its parts individually with the usual 1 MiB read size.
    let batched = (size / part_size) as usize / width * width;
    let jobs: Vec<_> = (0..batched)
        .step_by(width)
        .map(|i| i..i + width)
        .chain((batched..count).map(|i| i..i + 1))
        .collect();
    let groups = jobs
        .into_par_iter()
        .map(|indices| -> Result<_> {
            let length = part_size.min(size - indices.start as u64 * part_size);
            let mut parts = Vec::with_capacity(indices.len());
            for index in indices {
                let start = index as u64 * part_size;
                parts.push((start, open(start + length)?, Part::new(start, length)));
            }
            let mut states = vec![Md5State::new(); parts.len()];
            let mut scratch = crate::s3::file_body::scratch();
            let step = scratch.len() / parts.len();
            for offset in (0..length).step_by(step) {
                let n = (length - offset).min(step as u64) as usize;
                let mut slices = Vec::with_capacity(parts.len());
                for ((start, read, tree), chunk) in
                    parts.iter_mut().zip(scratch.chunks_exact_mut(step))
                {
                    read(&mut chunk[..n], *start + offset)?;
                    tree.update(&chunk[..n]);
                    slices.push(&chunk[..n]);
                }
                engine.update_many(&mut states, &slices);
            }
            Ok(states
                .into_iter()
                .zip(parts)
                .map(|(state, (_, _, tree))| {
                    (
                        base64::engine::general_purpose::STANDARD.encode(state.finalize()),
                        tree.finish(),
                    )
                })
                .collect::<Vec<_>>())
        })
        .collect::<Result<Vec<_>>>()?;
    let mut checksums = Vec::with_capacity(count);
    let mut pieces = Vec::new();
    for (checksum, subtrees) in groups.into_iter().flatten() {
        checksums.push(checksum);
        pieces.extend(subtrees);
    }
    let whole = Digest::from_hash(HashAlgorithm::Blake3, &subtrees::merge(&pieces, size)).value;
    Ok(Hashes {
        comparison: compare_blake3.then(|| whole.clone()),
        whole,
        concurrent: true,
        checksums,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn ordinary_md5_can_reuse_the_whole_blake3_for_comparison() {
        use Algorithm::{Md5, Sha256};
        let ordinary = Algorithm::None;
        let blake = HashAlgorithm::Blake3;
        assert!(matches_request(ordinary, Md5, blake, None));
        assert!(!matches_request(Md5, Md5, blake, None));
        assert!(!matches_request(Sha256, Sha256, blake, None));
        assert!(!matches_request(ordinary, Algorithm::None, blake, None));
        assert!(!matches_request(ordinary, Md5, HashAlgorithm::Sha256, None));
        assert!(matches_request(
            ordinary,
            Md5,
            blake,
            Some(ComparisonAlgorithm::Hash(blake))
        ));
        for comparison in [
            ComparisonAlgorithm::Hash(HashAlgorithm::Sha256),
            ComparisonAlgorithm::Hash(HashAlgorithm::Md5),
            ComparisonAlgorithm::Hash(HashAlgorithm::Xxh3),
            ComparisonAlgorithm::Crc64Nvme,
        ] {
            assert!(!matches_request(ordinary, Md5, blake, Some(comparison)));
        }
        assert!(!matches_request(
            Md5,
            Md5,
            blake,
            Some(ComparisonAlgorithm::Hash(blake))
        ));
    }

    #[test]
    fn require_full_groups_for_at_least_half_the_workers() {
        for lanes in [8, 16] {
            for workers in [1usize, 4, 5, 8, 16, 96] {
                let minimum = (lanes * workers.div_ceil(2)) as u64;
                assert!(enough_groups(minimum, lanes, workers));
                assert!(!enough_groups(minimum - 1, lanes, workers));
            }
        }
        assert!(!enough_groups(512, 4, 4));
    }

    #[test]
    fn comparison_matches_the_serial_hash_of_all_parts_including_the_tail() {
        let engine = Md5Many::new();
        let part = 128 * 1024;
        let data: Vec<_> = (0..engine.lanes() * part + 37)
            .map(|n| (n % 251) as u8)
            .collect();
        let hashes = hash(data.len() as u64, part as u64, engine, true, |_| {
            Ok(|buffer: &mut [u8], offset| {
                let start = offset as usize;
                buffer.copy_from_slice(&data[start..start + buffer.len()]);
                Ok(())
            })
        })
        .unwrap();
        let expected = blake3::hash(&data).to_hex().to_string();
        assert_eq!(hashes.whole, expected);
        assert_eq!(hashes.comparison.as_ref(), Some(&expected));
        assert_eq!(hashes.checksums.len(), engine.lanes() + 1);
    }

    #[test]
    fn skip_the_cache_probe_with_filters_or_unknown_or_remote_mounts() {
        assert!(unfiltered(b"Name:\tsyq\nSeccomp:\t0\n"));
        assert!(!unfiltered(b"Seccomp:\t2\nSeccomp_filters:\t0\n"));
        assert!(!unfiltered(b""));
        let mounts =
            &b"12 1 0:1 / / rw - nfs4 host:/ rw\n13 1 8:3 / /src rw shared:3 - xfs /dev/disk rw\n"
                [..];
        assert!(!local_mount(mounts, 12));
        assert!(local_mount(mounts, 13));
        assert!(!local_mount(mounts, 14));
    }

    #[test]
    fn one_read_and_one_end_check_per_part_with_short_lanes_and_groups() {
        let engine = Md5Many::new();
        let part = 256 * 1024;
        let group = engine.lanes() * part;
        let data: Vec<u8> = (0..(2 * group + part)).map(|i| (i % 251) as u8).collect();
        for size in [group + 1, group + part + 65_591, 2 * group - 1, 2 * group] {
            let bytes = &data[..size];
            let checked = Mutex::new(Vec::new());
            let hashes = hash(size as u64, part as u64, engine, false, |end| {
                let mut next = (end - 1) / part as u64 * part as u64;
                let checked = &checked;
                Ok(move |buffer: &mut [u8], offset| {
                    assert_eq!(offset, next);
                    // Each leftover part fits in one unsplit scratch buffer.
                    if offset >= (size / group * group) as u64 {
                        assert_eq!(offset + buffer.len() as u64, end);
                    }
                    next += buffer.len() as u64;
                    assert!(next <= end);
                    buffer.copy_from_slice(&bytes[offset as usize..next as usize]);
                    if next == end {
                        checked.lock().unwrap().push(end as usize);
                    }
                    Ok(())
                })
            })
            .unwrap();
            let mut ends = checked.into_inner().unwrap();
            ends.sort_unstable();
            let expected: Vec<_> = (part..size).step_by(part).chain([size]).collect();
            assert_eq!(ends, expected);
            assert!(hashes.concurrent && hashes.comparison.is_none());
            assert_eq!(hashes.whole, blake3::hash(bytes).to_hex().to_string());
            assert_eq!(
                hashes.checksums,
                bytes
                    .chunks(part)
                    .map(|b| Algorithm::Md5.digest(b).unwrap())
                    .collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn failure_checking_the_last_lane_fails_the_whole_read() {
        let engine = Md5Many::new();
        let full = engine.lanes() as u64 * 1024;
        for size in [full, full + 1] {
            let result = hash(size, 1024, engine, false, |end| {
                Ok(move |buffer: &mut [u8], offset| {
                    buffer.fill(0);
                    anyhow::ensure!(
                        offset + buffer.len() as u64 != end || end != size,
                        "changed"
                    );
                    Ok(())
                })
            });
            assert_eq!(result.err().unwrap().to_string(), "changed");
        }
    }
}
