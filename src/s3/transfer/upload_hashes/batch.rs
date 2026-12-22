//! Use independent Content-MD5 streams to fill SIMD lanes. A worker still
//! uses one scratch buffer, so it makes smaller reads at scattered offsets.
//! Keep the sequential 1 MiB reads within each part for uncached sources.
use super::super::subtrees::{self, Part};
use super::{Digest, HashAlgorithm, Hashes, Result};
use base64::Engine as _;
use md5_many::{Md5Many, Md5State};
use rayon::prelude::*;
use std::fs::File;
use std::os::fd::AsRawFd;

pub(super) fn for_file(file: &File, size: u64, part_size: u64) -> Option<Md5Many> {
    let parts = size / part_size;
    if parts < 32 {
        return None;
    }
    let engine = Md5Many::new();
    // Leave at least one full group for every worker on large machines.
    if engine.lanes() < 8 || parts / (engine.lanes() as u64) < rayon::current_num_threads() as u64 {
        return None;
    }
    let fs = crate::fsops::file_system_of(file).ok()?;
    (fs.facts().local_userspace_copy && cached(file, size)).then_some(engine)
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
    open: impl Fn(u64) -> Result<R> + Sync,
) -> Result<Hashes>
where
    R: FnMut(&mut [u8], u64) -> Result<()>,
{
    let width = engine.lanes() as u64;
    let count = size.div_ceil(part_size);
    let groups = (0..count.div_ceil(width))
        .into_par_iter()
        .map(|group| -> Result<_> {
            let first = group * width;
            let mut parts = Vec::new();
            for index in first..(first + width).min(count) {
                let start = index * part_size;
                let end = (start + part_size).min(size);
                parts.push((start, open(end)?, Part::new(start, end - start)));
            }
            let mut states = vec![Md5State::new(); parts.len()];
            let mut scratch = crate::s3::file_body::scratch();
            let step = scratch.len() / width as usize;
            for offset in (0..part_size.min(size - first * part_size)).step_by(step) {
                let mut slices = Vec::with_capacity(parts.len());
                for ((start, read, tree), chunk) in
                    parts.iter_mut().zip(scratch.chunks_exact_mut(step))
                {
                    let pos = *start + offset;
                    // Only the final part can run out before the others.
                    if pos >= size {
                        break;
                    }
                    let n = (part_size - offset).min(size - pos).min(step as u64) as usize;
                    read(&mut chunk[..n], pos)?;
                    tree.update(&chunk[..n]);
                    slices.push(&chunk[..n]);
                }
                engine.update_many(&mut states[..slices.len()], &slices);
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
    let mut checksums = Vec::with_capacity(count as usize);
    let mut pieces = Vec::new();
    for (checksum, subtrees) in groups.into_iter().flatten() {
        checksums.push(checksum);
        pieces.extend(subtrees);
    }
    Ok(Hashes {
        whole: Digest::from_hash(HashAlgorithm::Blake3, &subtrees::merge(&pieces, size)).value,
        comparison: None,
        concurrent: true,
        checksums,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s3::checksum::Algorithm;
    use std::sync::Mutex;

    #[test]
    fn one_read_and_one_end_check_per_part_with_short_lanes_and_groups() {
        let engine = Md5Many::new();
        let part = 256 * 1024;
        let group = engine.lanes() * part;
        let data: Vec<u8> = (0..(2 * group + part)).map(|i| (i % 251) as u8).collect();
        for size in [group + 1, group + part + 65_591, 2 * group - 1, 2 * group] {
            let bytes = &data[..size];
            let checked = Mutex::new(Vec::new());
            let hashes = hash(size as u64, part as u64, engine, |end| {
                let mut next = (end - 1) / part as u64 * part as u64;
                let checked = &checked;
                Ok(move |buffer: &mut [u8], offset| {
                    assert_eq!(offset, next);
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
        let result = hash(1024 * 3 + 1, 1024, Md5Many::new(), |end| {
            Ok(move |buffer: &mut [u8], offset| {
                buffer.fill(0);
                anyhow::ensure!(
                    offset + buffer.len() as u64 != end || end != 3073,
                    "changed"
                );
                Ok(())
            })
        });
        assert_eq!(result.err().unwrap().to_string(), "changed");
    }
}
