//! Read parts together to fill Content-MD5 SIMD lanes or overlap storage
//! reads for BLAKE3. Each worker divides one scratch buffer among parts.
//! For uncached sources, keep 1 MiB reads within each part unless the
//! device reports local PCIe NVMe. Scattered reads can cost much more on
//! rotating or network storage, even under a local filesystem.
use super::super::{
    subtrees::{self, Part},
    Source,
};
use super::{Algorithm, ComparisonAlgorithm, Digest, HashAlgorithm, Hashes, Result};
use base64::Engine as _;
use md5_many::{Md5Many, Md5State};
use rayon::prelude::*;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use tokio::sync::{Semaphore, SemaphorePermit};

pub(super) struct Plan<'a> {
    md5: Option<Md5Many>,
    layout: Layout,
    reads: Reads<'a>,
}

#[derive(Clone, Copy)]
enum Layout {
    FixedWidth(usize),
    Balanced { groups: usize },
}

impl Layout {
    fn jobs(self, full: usize, total: usize, md5: bool) -> Vec<std::ops::Range<usize>> {
        let mut jobs = Vec::new();
        let batched = match self {
            Self::FixedWidth(width) => {
                let mut end = full / width * width;
                jobs.extend((0..end).step_by(width).map(|i| i..i + width));
                // The sixteen-lane MD5 engine also has a fast eight-lane
                // kernel. Leave any smaller remainder and short part to
                // individual workers instead of running a partial group.
                if md5 && width == 16 && full - end >= 8 {
                    jobs.push(end..end + 8);
                    end += 8;
                }
                end
            }
            Self::Balanced { groups } => {
                let start = |i| i * full / groups;
                jobs.extend((0..groups).map(|i| start(i)..start(i + 1)));
                full
            }
        };
        jobs.extend((batched..total).map(|i| i..i + 1));
        jobs
    }
}

#[derive(Clone, Copy)]
enum Reads<'a> {
    Cached,
    Advise(&'a File),
    OnDemand(Option<Reopen<'a>>),
}

#[derive(Clone, Copy)]
struct Reopen<'a> {
    source: &'a Source,
    budget: &'a Semaphore,
    width: usize,
}

struct Streams<'a> {
    source: &'a Source,
    files: Vec<File>,
    width: usize,
    _slots: SemaphorePermit<'a>,
}

impl Streams<'_> {
    fn lane(&self, index: usize) -> Option<(&Source, &File)> {
        Some((self.source, self.files.get(index)?))
    }
}

impl<'a> Reopen<'a> {
    // dup would share Linux's read-ahead state. Open the selected source
    // again so each stream has its own sequential history. Never wait for
    // slots held by other files. The last lane can use our original file.
    fn streams(self) -> Result<Option<Streams<'a>>> {
        let acquire = |n: usize| {
            self.budget
                .try_acquire_many(n as u32)
                .or_else(|_| self.budget.try_acquire_many(n as u32 - 1))
                .ok()
                .map(|slots| (n, slots))
        };
        // Even a single sixteen-lane group can reuse eight streams when
        // another worker or a low file limit leaves fewer than 15 slots.
        let Some((width, slots)) =
            acquire(self.width).or_else(|| if self.width == 16 { acquire(8) } else { None })
        else {
            return Ok(None);
        };
        let mut files = Vec::with_capacity(slots.num_permits());
        for _ in 0..slots.num_permits() {
            match self.source.open() {
                Ok(file) => files.push(file),
                Err(e) if e.is::<crate::s3::local::SourceChanged>() => return Err(e),
                Err(_) => return Ok(None),
            }
        }
        Ok(Some(Streams {
            source: self.source,
            files,
            width,
            _slots: slots,
        }))
    }
}

impl Plan<'_> {
    fn cached(engine: Md5Many, width: usize) -> Self {
        Self {
            md5: Some(engine),
            layout: Layout::FixedWidth(width),
            reads: Reads::Cached,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Mode {
    BatchMd5,
    Blake3,
}

pub(super) fn mode(
    size: u64,
    part_size: u64,
    request: Algorithm,
    part_checksums: Algorithm,
    whole: HashAlgorithm,
    comparison: Option<ComparisonAlgorithm>,
) -> Option<Mode> {
    // Delegated uploads keep their authorization checksum path. Additional
    // comparison algorithms can also require a separate concurrent pass.
    // Automatic parts are at most 16 MiB, and smaller where that divides a
    // short upload better. Each worker reads them in whole scratch buffers.
    if size < 256 << 20
        || !part_size.is_multiple_of(1 << 20)
        || !crate::s3::tuning::automatic_upload_part(part_size, size)
        || request != Algorithm::None
        || whole != HashAlgorithm::Blake3
        || comparison.is_some_and(|algorithm| algorithm != ComparisonAlgorithm::Hash(whole))
    {
        return None;
    }
    match part_checksums {
        Algorithm::Md5 => Some(Mode::BatchMd5),
        Algorithm::None => Some(Mode::Blake3),
        Algorithm::Sha256 => None,
    }
}

fn group_width(parts: u64, lanes: usize, workers: usize) -> Option<usize> {
    // Keep at least half the workers busy with full groups. When 16 lanes
    // spread the work too thinly, the same engine can batch eight parts.
    let groups = workers.div_ceil(2) as u64;
    [16, 8]
        .into_iter()
        .find(|&width| width <= lanes && parts / width as u64 >= groups)
}

// At most 32 descriptors are available across uploads. If a third group
// can run, including a final group of eight, reuse the same eight streams
// for both halves of each sixteen-part group.
fn streams_per_group(parts: u64, width: usize, workers: usize) -> usize {
    if workers > 2 && parts >= 2 * width as u64 + 8 {
        8
    } else {
        width
    }
}

// For BLAKE3 alone, spread complete parts across the workers as evenly
// as possible. Each worker can interleave up to eight 128 KiB reads. One
// lane can use the original file. Reserve spare files only after seeing
// disk I/O and never wait if another transfer has claimed them.
const BLAKE3_STREAMS: usize = 8;

fn stream_groups(parts: usize, workers: usize, spare: usize) -> Option<usize> {
    let width = BLAKE3_STREAMS.min((spare + 1) / workers);
    if width < 4 || parts < 4 * workers {
        return None;
    }
    Some(parts.div_ceil(width * workers) * workers)
}

pub(super) fn blake3_streams<'a>(
    source: &'a Source,
    part_size: u64,
    readers: Option<&'a Semaphore>,
) -> Option<Plan<'a>> {
    let budget = readers?;
    let groups = stream_groups(
        (source.meta.len / part_size) as usize,
        rayon::current_num_threads(),
        budget.available_permits(),
    )?;
    Some(Plan {
        md5: None,
        layout: Layout::Balanced { groups },
        reads: Reads::OnDemand(Some(Reopen {
            source,
            budget,
            width: BLAKE3_STREAMS,
        })),
    })
}

pub(super) fn for_file<'a>(
    source: &'a Source,
    file: &'a File,
    part_size: u64,
    need_md5: bool,
    readers: Option<&'a Semaphore>,
) -> Option<Plan<'a>> {
    let size = source.meta.len;
    let engine = Md5Many::new();
    let workers = rayon::current_num_threads();
    let width = group_width(size / part_size, engine.lanes(), workers)?;
    let mount = source_mount(file)?;
    let probe = can_probe();
    // For BLAKE3 alone only the advisory read-ahead helps. Without it
    // use the ordinary reader with a full-size buffer per part.
    if !need_md5 && !probe {
        return None;
    }
    if probe && cached(file, size) {
        return need_md5.then(|| Plan::cached(engine, width));
    }
    local_nvme(file, mount).then_some(Plan {
        md5: need_md5.then_some(engine),
        layout: Layout::FixedWidth(width),
        reads: if probe {
            Reads::Advise(file)
        } else {
            Reads::OnDemand(readers.map(|budget| Reopen {
                source,
                budget,
                width: streams_per_group(size / part_size, width, workers),
            }))
        },
    })
}

fn source_mount(file: &File) -> Option<LocalMount> {
    // fstatfs itself can cost a server round trip on a network mount.
    let id = syq_rooted::btrfs::fdinfo_mount_id(file)?;
    let mounts = BufReader::new(File::open("/proc/self/mountinfo").ok()?);
    local_mount(mounts, id)
}

fn local_nvme(file: &File, mount: LocalMount) -> bool {
    // A guest can see a network volume as a PCIe device. Decline this
    // optimization when CPUID reports a hypervisor. As with the queue
    // attributes below, this is a performance hint, not a guarantee.
    if mount == LocalMount::CacheOnly || std::arch::x86_64::__cpuid(1).ecx & (1 << 31) != 0 {
        return false;
    }
    let Ok(meta) = file.metadata() else {
        return false;
    };
    let dev = meta.dev();
    let device = format!("/sys/dev/block/{}:{}", libc::major(dev), libc::minor(dev));
    allows_scattered_reads(Path::new(&device))
}

// Keep the sequential hint on the original descriptor even when streams
// are available. Workers that find only the start of each part cached can
// still need read-ahead for the rest. The upload may later reuse this
// descriptor for out-of-order parts, so restore it after preparation.
pub(super) fn blake3_reads<'a, T>(
    file: &File,
    streams: Option<Plan<'a>>,
    read: impl FnOnce(Option<Plan<'a>>) -> T,
) -> T {
    let probe = can_probe();
    if (!probe && streams.is_none())
        || !source_mount(file).is_some_and(|mount| local_nvme(file, mount))
    {
        return read(None);
    }
    // SAFETY: this is a live descriptor for the whole call. Neither hint
    // changes the file or replaces any checked reads.
    let advise = |mode| unsafe { libc::posix_fadvise(file.as_raw_fd(), 0, 0, mode) };
    if !probe || advise(libc::POSIX_FADV_SEQUENTIAL) != 0 {
        return read(streams);
    }
    let result = read(streams);
    advise(libc::POSIX_FADV_NORMAL);
    result
}

fn disk(device: &Path) -> PathBuf {
    // Use the partition's containing disk, following any sysfs link first.
    if device.join("partition").is_file() {
        device.join("..")
    } else {
        device.to_owned()
    }
}

fn nonrotational(disk: &Path) -> bool {
    std::fs::read(disk.join("queue/rotational")).is_ok_and(|value| value == b"0\n")
}

fn pcie_nvme(disk: &Path) -> bool {
    let controller = disk.join("device");
    // Read ordinary attributes without introducing readlink on filtered
    // uploads. Even bare-metal hosts can expose EBS as a PCIe namespace.
    controller.join("subsysnqn").is_file()
        && std::fs::read(controller.join("transport")).is_ok_and(|value| value == b"pcie\n")
        && std::fs::read(controller.join("model")).is_ok_and(|value| {
            let model = value.trim_ascii();
            !model.is_empty() && model != b"Amazon Elastic Block Store"
        })
}

// Network block devices can report a nonrotational queue too. Accept only
// PCIe NVMe namespaces or a Linux software RAID directly over such disks.
fn allows_scattered_reads(device: &Path) -> bool {
    let drive = disk(device);
    if !nonrotational(&drive) {
        return false;
    }
    if pcie_nvme(&drive) {
        return true;
    }
    if !drive.join("md").is_dir() {
        return false;
    }
    let Ok(members) = std::fs::read_dir(drive.join("slaves")) else {
        return false;
    };
    let mut found = false;
    for member in members {
        let Ok(member) = member else { return false };
        let drive = disk(&member.path());
        if !nonrotational(&drive) || !pcie_nvme(&drive) {
            return false;
        }
        found = true;
    }
    found
}

fn can_probe() -> bool {
    // A syscall filter can kill a thread on an unfamiliar syscall. Check
    // on the thread making the call, including each advising Rayon worker.
    std::fs::read("/proc/thread-self/status").is_ok_and(|s| unfiltered(&s))
}

fn unfiltered(status: &[u8]) -> bool {
    status
        .split(|b| *b == b'\n')
        .any(|line| line == b"Seccomp:\t0")
}

#[derive(Debug, PartialEq, Eq)]
enum LocalMount {
    Block,
    CacheOnly,
}

fn local_mount(mounts: impl BufRead, id: u64) -> Option<LocalMount> {
    let want = id.to_string();
    for line in mounts.split(b'\n') {
        let line = line.ok()?;
        let mut fields = line.split(|b| *b == b' ');
        if fields.next() == Some(want.as_bytes()) {
            fields.find(|f| *f == b"-")?;
            return match fields.next()? {
                b"ext2" | b"ext3" | b"ext4" => Some(LocalMount::Block),
                b"tmpfs" => Some(LocalMount::CacheOnly),
                b"xfs" => {
                    // Realtime files may live on a different device.
                    let options = fields.nth(1)?;
                    if options
                        .split(|b| *b == b',')
                        .any(|o| o.starts_with(b"rtdev="))
                    {
                        Some(LocalMount::CacheOnly)
                    } else {
                        Some(LocalMount::Block)
                    }
                }
                _ => None,
            };
        }
    }
    None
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

// Cover the current read and the following one. Eight lanes consume a
// full window per round, so they need two windows at the start. Sixteen
// lanes read half a window and keep the same overlap with one initial hint.
const WINDOW: u64 = 128 << 10;

fn next_window(next: &mut u64, offset: u64, step: usize, length: u64) -> Option<(u64, u64)> {
    if *next >= length || *next >= offset + 2 * step as u64 {
        return None;
    }
    let start = *next;
    let count = WINDOW.min(length - start);
    *next += count;
    Some((start, count))
}

fn advise(file: &File, offset: u64, len: u64) {
    // SAFETY: the open file outlives this call and the range lies within
    // one part. Reads still check their results if advice is ignored.
    unsafe {
        libc::posix_fadvise(
            file.as_raw_fd(),
            offset as libc::off_t,
            len as libc::off_t,
            libc::POSIX_FADV_WILLNEED,
        );
    }
}

// Unlike rchar, read_bytes counts storage I/O, not reads from the page
// cache. Use only this worker's counter. Missing accounting is harmless.
fn storage_read_bytes() -> Option<u64> {
    std::fs::read_to_string("/proc/thread-self/io")
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("read_bytes: ")?.parse().ok())
}

pub(super) fn hash<R>(
    size: u64,
    part_size: u64,
    plan: Plan<'_>,
    compare_blake3: bool,
    open: impl Fn(u64) -> Result<R> + Sync,
) -> Result<Hashes>
where
    R: FnMut(&mut [u8], u64) -> Result<()>,
{
    hash_with_io(
        size,
        part_size,
        plan,
        compare_blake3,
        open,
        storage_read_bytes,
    )
}

fn hash_with_io<R>(
    size: u64,
    part_size: u64,
    plan: Plan<'_>,
    compare_blake3: bool,
    open: impl Fn(u64) -> Result<R> + Sync,
    read_bytes: impl Fn() -> Option<u64> + Sync,
) -> Result<Hashes>
where
    R: FnMut(&mut [u8], u64) -> Result<()>,
{
    let Plan { md5, layout, reads } = plan;
    let count = size.div_ceil(part_size) as usize;
    let jobs = layout.jobs((size / part_size) as usize, count, md5.is_some());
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
            let lanes = parts.len();
            let chunk_size = scratch.len();
            let mut step = match layout {
                Layout::Balanced { .. } if lanes > 1 => chunk_size / BLAKE3_STREAMS,
                _ => chunk_size / lanes,
            };
            let (prefetch, reopen) = match reads {
                Reads::Advise(file) if parts.len() > 1 && step as u64 <= WINDOW && can_probe() => {
                    (Some(file), None)
                }
                Reads::OnDemand(reopen) if lanes > 1 => (None, reopen),
                _ => (None, None),
            };
            let mut next = 0;
            let mut round = |indices: std::ops::Range<usize>,
                             offset: u64,
                             step: usize,
                             streams: Option<&Streams>|
             -> Result<u64> {
                if let Some(file) = prefetch {
                    while let Some((at, len)) = next_window(&mut next, offset, step, length) {
                        for (start, _, _) in &parts {
                            advise(file, start + at, len);
                        }
                    }
                }
                let n = (length - offset).min(step as u64) as usize;
                let mut slices = Vec::with_capacity(if md5.is_some() { indices.len() } else { 0 });
                for (lane, ((start, read, tree), chunk)) in parts[indices.clone()]
                    .iter_mut()
                    .zip(scratch.chunks_exact_mut(step))
                    .enumerate()
                {
                    if let Some((source, input)) = streams.and_then(|s| s.lane(lane)) {
                        super::read_part(
                            source,
                            input,
                            *start + length,
                            &mut chunk[..n],
                            *start + offset,
                        )?;
                    } else {
                        read(&mut chunk[..n], *start + offset)?;
                    }
                    tree.update(&chunk[..n]);
                    if md5.is_some() {
                        slices.push(&chunk[..n]);
                    }
                }
                if let Some(engine) = md5 {
                    engine.update_many(&mut states[indices], &slices);
                }
                Ok(offset + n as u64)
            };
            // Only pay for independent read-ahead when the first round
            // needed disk I/O.
            let mut first = 0;
            let mut streams = None;
            let before = if prefetch.is_none()
                && !matches!(reads, Reads::Cached)
                && (lanes == 8 || reopen.is_some())
            {
                read_bytes()
            } else {
                None
            };
            if let Some(start) = before {
                first = round(0..lanes, 0, step, None)?;
                if first < length && read_bytes().is_some_and(|end| end > start) {
                    if let Some(reopen) = reopen {
                        streams = Reopen {
                            width: reopen.width.min(lanes),
                            ..reopen
                        }
                        .streams()?;
                    }
                    // Shorter reads can overlap the next pages of a shared
                    // file with hashing on other lanes.
                    if streams.is_none() && lanes == 8 {
                        step = step.min(32 * 1024);
                    }
                }
            }
            let group = if matches!(layout, Layout::Balanced { .. }) && streams.is_none() {
                // Cached bytes or no spare descriptors. Finish each part
                // with the ordinary reader's full buffer, without rereading
                // the prefix that supplied the I/O sample.
                step = chunk_size;
                1
            } else {
                streams.as_ref().map_or(lanes, |s| s.width)
            };
            for start in (0..lanes).step_by(group) {
                let mut offset = first;
                while offset < length {
                    offset = round(start..start + group, offset, step, streams.as_ref())?;
                }
            }
            Ok(states
                .into_iter()
                .zip(parts)
                .map(|(state, (_, _, tree))| {
                    (
                        md5.map(|_| {
                            base64::engine::general_purpose::STANDARD.encode(state.finalize())
                        }),
                        tree.finish(),
                    )
                })
                .collect::<Vec<_>>())
        })
        .collect::<Result<Vec<_>>>()?;
    let mut checksums = Vec::with_capacity(if md5.is_some() { count } else { 0 });
    let mut pieces = Vec::new();
    for (checksum, subtrees) in groups.into_iter().flatten() {
        checksums.extend(checksum);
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
    fn ordinary_uploads_can_reuse_the_whole_blake3_for_comparison() {
        use Algorithm::{Md5, None as Plain, Sha256};
        use ComparisonAlgorithm::Hash;
        use HashAlgorithm::Blake3;
        let select =
            |request, parts, whole, cmp| mode(256 << 20, 16 << 20, request, parts, whole, cmp);
        assert_eq!(select(Sha256, Sha256, Blake3, None), None);
        assert_eq!(select(Plain, Sha256, Blake3, None), None);
        for (parts, expected) in [(Md5, Mode::BatchMd5), (Plain, Mode::Blake3)] {
            for cmp in [None, Some(Hash(Blake3))] {
                assert_eq!(select(Plain, parts, Blake3, cmp), Some(expected));
                assert_eq!(select(Md5, parts, Blake3, cmp), None);
                assert_eq!(select(Sha256, parts, Blake3, cmp), None);
            }
            assert_eq!(select(Plain, parts, HashAlgorithm::Sha256, None), None);
            for cmp in [
                Hash(HashAlgorithm::Sha256),
                Hash(HashAlgorithm::Md5),
                Hash(HashAlgorithm::Xxh3),
                ComparisonAlgorithm::Crc64Nvme,
            ] {
                assert_eq!(select(Plain, parts, Blake3, Some(cmp)), None);
            }
        }
    }

    #[test]
    fn read_optimizations_require_large_files_with_automatic_parts() {
        use Algorithm::{Md5, None as Plain};
        use HashAlgorithm::Blake3;
        for checksum in [Plain, Md5] {
            let select = |size, part| mode(size, part, Plain, checksum, Blake3, None);
            for part in [5, 8, 9, 13, 16] {
                assert!(select(256 << 20, part << 20).is_some(), "{part}");
                assert_eq!(select((256 << 20) - 1, part << 20), None);
            }
            assert_eq!(select(512 << 20, 4 << 20), None);
            assert_eq!(select(512 << 20, 32 << 20), None);
            assert_eq!(select(512 << 20, (8 << 20) + 1024), None);
        }
    }

    #[test]
    fn require_full_groups_for_at_least_half_the_workers() {
        for (workers, minimum, wide) in [
            (1, 8, 16),
            (2, 8, 16),
            (4, 16, 32),
            (5, 24, 48),
            (8, 32, 64),
            (16, 64, 128),
            (96, 384, 768),
        ] {
            for lanes in [8, 16] {
                assert_eq!(group_width(minimum - 1, lanes, workers), None);
            }
            assert_eq!(group_width(minimum, 8, workers), Some(8));
            assert_eq!(group_width(wide, 8, workers), Some(8));
            assert_eq!(group_width(minimum, 16, workers), Some(8));
            assert_eq!(group_width(wide - 1, 16, workers), Some(8));
            assert_eq!(group_width(wide, 16, workers), Some(16));
        }
        assert_eq!(group_width(512, 4, 4), None);
    }

    #[test]
    fn comparison_matches_the_serial_hash_of_all_parts_including_the_tail() {
        let engine = Md5Many::new();
        let part = 128 * 1024;
        let data: Vec<_> = (0..engine.lanes() * part + 37)
            .map(|n| (n % 251) as u8)
            .collect();
        let plan = Plan::cached(engine, engine.lanes());
        let hashes = hash(data.len() as u64, part as u64, plan, true, |_| {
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
        assert_eq!(local_mount(mounts, 12), None);
        assert_eq!(local_mount(mounts, 13), Some(LocalMount::Block));
        assert_eq!(local_mount(mounts, 14), None);
    }

    #[test]
    fn xfs_with_separate_realtime_storage_only_batches_cached_files() {
        let mounts = &b"5 1 8:3 / / rw - xfs /dev/disk rw,rtdev=/dev/other,attr2\n\
                        6 1 8:4 / /rtdev=foo rw - xfs /dev/disk rw,attr2\n\
                        7 1 0:7 / /ram rw - tmpfs tmpfs rw\n"[..];
        assert_eq!(local_mount(mounts, 5), Some(LocalMount::CacheOnly));
        assert_eq!(local_mount(mounts, 6), Some(LocalMount::Block));
        assert_eq!(local_mount(mounts, 7), Some(LocalMount::CacheOnly));
    }

    #[test]
    fn scattered_reads_require_a_nonrotational_pcie_nvme_disk_or_partition() {
        use std::fs;
        let tmp = crate::test_support::tempdir().unwrap();
        let disk = tmp.path().join("disk");
        let queue = disk.join("queue");
        fs::create_dir_all(&queue).unwrap();
        let partition = disk.join("p1");
        fs::create_dir(&partition).unwrap();
        let device = tmp.path().join("device");
        std::os::unix::fs::symlink(&partition, &device).unwrap();
        fs::create_dir(disk.join("device")).unwrap();
        fs::write(disk.join("device/subsysnqn"), "test").unwrap();
        let model = disk.join("device/model");
        fs::write(&model, "test disk\n").unwrap();
        let transport = disk.join("device/transport");
        fs::write(&transport, b"pcie\n").unwrap();
        assert!(!allows_scattered_reads(&disk));
        fs::write(queue.join("rotational"), b"0\n").unwrap();
        assert!(allows_scattered_reads(&disk));
        assert!(!allows_scattered_reads(&device));
        fs::write(partition.join("partition"), b"1\n").unwrap();
        assert!(allows_scattered_reads(&device));
        for kind in ["tcp\n", "rdma\n", "fc\n", ""] {
            fs::write(&transport, kind).unwrap();
            assert!(!allows_scattered_reads(&device));
        }
        fs::write(&transport, "pcie\n").unwrap();
        for value in ["", "Amazon Elastic Block Store       \n"] {
            fs::write(&model, value).unwrap();
            assert!(!allows_scattered_reads(&device));
        }
        fs::write(&model, "test disk\n").unwrap();
        for value in ["1\n", "", "00\n", "?\n"] {
            fs::write(queue.join("rotational"), value).unwrap();
            assert!(!allows_scattered_reads(&disk));
            assert!(!allows_scattered_reads(&device));
        }
    }

    #[test]
    fn reject_network_disks_and_mixed_or_unknown_raid_members() {
        use std::{fs, os::unix::fs::symlink};
        let tmp = crate::test_support::tempdir().unwrap();
        let make = |name| {
            let path = tmp.path().join(name);
            fs::create_dir_all(path.join("queue")).unwrap();
            fs::write(path.join("queue/rotational"), b"0\n").unwrap();
            path
        };
        let nbd = make("nbd0");
        let rbd = make("rbd0");
        assert!(!allows_scattered_reads(&nbd));
        assert!(!allows_scattered_reads(&rbd));
        let array = make("md0");
        fs::create_dir(array.join("md")).unwrap();
        let members = array.join("slaves");
        fs::create_dir(&members).unwrap();
        assert!(!allows_scattered_reads(&array));
        for name in ["nvme0n1", "nvme1n1"] {
            let drive = make(name);
            fs::create_dir(drive.join("device")).unwrap();
            fs::write(drive.join("device/subsysnqn"), "test").unwrap();
            fs::write(drive.join("device/model"), "test disk\n").unwrap();
            fs::write(drive.join("device/transport"), b"pcie\n").unwrap();
            let part = drive.join("p1");
            fs::create_dir(&part).unwrap();
            fs::write(part.join("partition"), b"1\n").unwrap();
            symlink(part, members.join(name)).unwrap();
        }
        assert!(allows_scattered_reads(&array));
        symlink(rbd, members.join("rbd0")).unwrap();
        assert!(!allows_scattered_reads(&array));
    }

    #[test]
    fn advisory_windows_stay_ahead_of_reads_and_inside_one_part() {
        for step in [64 << 10, 128 << 10] {
            for length in [16 << 20, 3 * WINDOW + 17] {
                let mut next = 0;
                let mut covered = 0;
                for offset in (0..length).step_by(step) {
                    let through = (offset + 2 * step as u64).min(length);
                    while let Some((at, len)) = next_window(&mut next, offset, step, length) {
                        assert_eq!(covered, at);
                        assert!(at >= offset && at < through);
                        assert!((1..=WINDOW).contains(&len));
                        covered += len;
                        assert!(covered <= length);
                    }
                    assert!(covered >= through);
                }
                assert_eq!(covered, length);
            }
        }
    }

    #[test]
    fn advised_file_ranges_produce_the_same_hashes_as_cached_ranges() {
        use std::os::unix::fs::FileExt;
        let engine = Md5Many::new();
        let part = 3 * WINDOW;
        let size = part * engine.lanes() as u64 + 37;
        let root = crate::test_support::tempdir().unwrap();
        let file = File::create_new(root.path().join("input")).unwrap();
        let data: Vec<_> = (0..size).map(|i| (i % 251) as u8).collect();
        file.write_all_at(&data, 0).unwrap();
        let read = |_| {
            Ok(|buffer: &mut [u8], offset| {
                file.read_exact_at(buffer, offset)?;
                Ok(())
            })
        };
        let cached = Plan::cached(engine, engine.lanes());
        let ordinary = hash(size, part, cached, false, read).unwrap();
        let plan = Plan {
            md5: Some(engine),
            layout: Layout::FixedWidth(engine.lanes()),
            reads: Reads::Advise(&file),
        };
        let advised = hash(size, part, plan, false, read).unwrap();
        assert_eq!(ordinary.whole, advised.whole);
        assert_eq!(ordinary.checksums, advised.checksums);
        let comparison = Plan {
            md5: None,
            layout: Layout::FixedWidth(engine.lanes()),
            reads: Reads::Advise(&file),
        };
        let checked = hash(size, part, comparison, true, read).unwrap();
        assert_eq!(checked.whole, ordinary.whole);
        assert_eq!(checked.comparison.as_ref(), Some(&ordinary.whole));
        assert!(checked.checksums.is_empty());
        assert!(checked.concurrent);
    }

    #[test]
    fn wide_md5_jobs_take_a_final_group_of_eight_full_parts() {
        let wide = Layout::FixedWidth(16);
        for full in 32..48 {
            for total in full..=full + 1 {
                for md5 in [false, true] {
                    let jobs = wide.jobs(full, total, md5);
                    assert_eq!(&jobs[..2], &[0..16, 16..32]);
                    let rest = if md5 && full >= 40 {
                        assert_eq!(jobs[2], 32..40);
                        &jobs[3..]
                    } else {
                        &jobs[2..]
                    };
                    assert!(rest.iter().all(|job| job.len() == 1));
                    assert!(jobs.into_iter().flatten().eq(0..total));
                }
            }
        }
    }

    #[test]
    fn one_read_and_one_end_check_per_part_with_short_lanes_and_groups() {
        let engine = Md5Many::new();
        let chunk = crate::s3::file_body::scratch().len();
        let unused = || panic!("unexpected storage I/O probe");
        check_parts(
            engine,
            engine.lanes(),
            Reads::Cached,
            chunk / engine.lanes(),
            unused,
        );
        if engine.lanes() > 8 {
            check_parts(engine, 8, Reads::Cached, chunk / 8, unused);
        }
        // Exercise the mixed layout even on machines with fewer lanes.
        // Only the final eight-part group in the 31-full-part case
        // samples storage I/O when no spare readers are available.
        let probes = std::sync::atomic::AtomicUsize::new(0);
        check_parts(engine, 16, Reads::OnDemand(None), chunk / 16, || {
            probes.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            None
        });
        assert_eq!(probes.into_inner(), 1);
    }

    #[test]
    fn eight_lanes_shorten_unadvised_reads_only_after_storage_io() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let engine = Md5Many::new();
        if engine.lanes() >= 8 {
            let bytes = AtomicU64::new(0);
            check_parts(engine, 8, Reads::OnDemand(None), 32 * 1024, || {
                Some(bytes.fetch_add(4096, Ordering::Relaxed))
            });
            check_parts(engine, 8, Reads::OnDemand(None), 128 * 1024, || Some(4096));
            check_parts(engine, 8, Reads::OnDemand(None), 128 * 1024, || None);
        }
    }

    fn selected_file(path: &Path) -> Source {
        let args = crate::cli::Args::parse_args(
            &[
                "cp",
                path.to_str().unwrap(),
                "--to",
                "s3://bucket",
                "--as",
                "object",
            ]
            .map(std::ffi::OsString::from),
        )
        .unwrap();
        crate::s3::local::upload_plan(&args, Default::default())
            .unwrap()
            .sources
            .pop()
            .unwrap()
    }

    #[test]
    fn blake3_groups_balance_reads_within_spare_file_limits() {
        assert_eq!(stream_groups(16, 2, 15), Some(2));
        assert_eq!(stream_groups(32, 4, 31), Some(4));
        assert_eq!(stream_groups(40, 4, 31), Some(8));
        assert_eq!(stream_groups(32, 4, 30), Some(8));
        assert_eq!(stream_groups(64, 8, 31), Some(16));
        assert_eq!(stream_groups(64, 8, 30), None);
        assert_eq!(stream_groups(31, 8, 31), None);
        for workers in 1..=8 {
            for full in 4 * workers..=128 {
                let groups = stream_groups(full, workers, 31).unwrap();
                let jobs = Layout::Balanced { groups }.jobs(full, full + 1, false);
                assert!(groups.is_multiple_of(workers));
                let width = full.div_ceil(groups);
                assert!(width <= 8 && width * workers <= 32);
                assert!(jobs[..groups]
                    .iter()
                    .all(|job| (width - 1..=width).contains(&job.len())));
                assert_eq!(jobs[groups], full..full + 1);
                assert!(jobs.into_iter().flatten().eq(0..full + 1));
            }
        }
    }

    #[test]
    fn blake3_only_reuses_the_first_read_and_finishes_warm_parts_one_at_a_time() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let part = 512 << 10;
        let size = part * 8 + 1;
        let bytes: Vec<_> = (0..size).map(|i| (i % 251) as u8).collect();
        let root = crate::test_support::tempdir().unwrap();
        let path = root.path().join("input");
        std::fs::write(&path, &bytes).unwrap();
        let source = selected_file(&path);
        let file = source.open().unwrap();
        let whole = blake3::hash(&bytes).to_hex().to_string();
        let prefix = 128 << 10;
        for (groups, cold, slots, shared) in [
            (1, None, 8, size),
            (1, Some(false), 8, size),
            (1, Some(true), 6, size),
            (1, Some(true), 7, 7 * prefix + part + 1),
            (1, Some(true), 8, 8 * prefix + 1),
            // Two, three and three full parts, followed by one byte.
            (3, Some(true), 8, 8 * prefix + 1),
            (3, Some(false), 8, size),
        ] {
            let budget = Semaphore::new(slots);
            let plan = Plan {
                md5: None,
                layout: Layout::Balanced { groups },
                reads: Reads::OnDemand(Some(Reopen {
                    source: &source,
                    budget: &budget,
                    width: 8,
                })),
            };
            let original = AtomicU64::new(0);
            let open = |end: u64| {
                let (original, source, file) = (&original, &source, &file);
                Ok(move |buffer: &mut [u8], offset: u64| {
                    if shared == size && offset % part == prefix {
                        assert_eq!(offset + buffer.len() as u64, end);
                    }
                    original.fetch_add(buffer.len() as u64, Ordering::Relaxed);
                    super::super::read_part(source, file, end, buffer, offset)
                })
            };
            let counter = || {
                cold.map(|disk| {
                    if disk {
                        original.load(Ordering::Relaxed)
                    } else {
                        0
                    }
                })
            };
            let hashes = hash_with_io(size, part, plan, true, open, counter).unwrap();
            assert_eq!(original.load(Ordering::Relaxed), shared);
            assert_eq!(budget.available_permits(), slots);
            assert!(hashes.concurrent && hashes.checksums.is_empty());
            assert_eq!(hashes.whole, whole);
            assert_eq!(hashes.comparison.as_ref(), Some(&whole));
        }
    }

    #[test]
    fn cold_groups_reuse_checked_streams_within_the_file_budget() {
        let part = 256 << 10;
        let size = part * 16;
        // Every lane reads its first 64 KiB from the original file. With
        // seven spare slots the last lane of each half keeps using it.
        check_cold_groups(
            part,
            size,
            &[
                (false, 8, 8, size),
                (true, 8, 6, size),
                (true, 8, 7, (1 << 20) + 2 * (part - (64 << 10))),
                (true, 8, 8, 1 << 20),
                (true, 16, 6, size),
                (true, 16, 7, (1 << 20) + 2 * (part - (64 << 10))),
                (true, 16, 14, 1 << 20),
                (true, 16, 15, (1 << 20) + part - (64 << 10)),
                (true, 16, 16, 1 << 20),
            ],
        );
    }

    #[test]
    fn leave_readers_for_a_third_group_of_eight() {
        assert_eq!(streams_per_group(39, 16, 4), 16);
        assert_eq!(streams_per_group(40, 16, 2), 16);
        assert_eq!(streams_per_group(40, 8, 4), 8);
        let width = streams_per_group(40, 16, 3);
        assert_eq!(width, 8);
        // Each group reads its first MiB from the original file. With
        // 30 spare slots, all three can finish on independent readers.
        let part = 256 << 10;
        check_cold_groups(part, part * 40, &[(true, width, 30, 3 << 20)]);
    }

    fn check_cold_groups(part: u64, size: u64, cases: &[(bool, usize, usize, u64)]) {
        use std::sync::atomic::{AtomicU64, Ordering};
        let bytes: Vec<_> = (0..size).map(|i| (i % 251) as u8).collect();
        let root = crate::test_support::tempdir().unwrap();
        let path = root.path().join("input");
        std::fs::write(&path, &bytes).unwrap();
        let source = selected_file(&path);
        let file = source.open().unwrap();
        let whole = blake3::hash(&bytes).to_hex().to_string();
        let checksums: Vec<_> = bytes
            .chunks(part as usize)
            .map(|b| Algorithm::Md5.digest(b).unwrap())
            .collect();
        for &(cold, width, slots, shared) in cases {
            let budget = Semaphore::new(slots);
            let plan = Plan {
                md5: Some(Md5Many::new()),
                layout: Layout::FixedWidth(16),
                reads: Reads::OnDemand(Some(Reopen {
                    source: &source,
                    budget: &budget,
                    width,
                })),
            };
            let original = AtomicU64::new(0);
            let open = |end| {
                let (original, source, file) = (&original, &source, &file);
                Ok(move |buffer: &mut [u8], offset| {
                    original.fetch_add(buffer.len() as u64, Ordering::Relaxed);
                    super::super::read_part(source, file, end, buffer, offset)
                })
            };
            let counter = || {
                Some(if cold {
                    original.load(Ordering::Relaxed)
                } else {
                    0
                })
            };
            let hashes = hash_with_io(size, part, plan, true, open, counter).unwrap();
            assert_eq!(original.load(Ordering::Relaxed), shared);
            assert_eq!(budget.available_permits(), slots);
            assert!(hashes.concurrent);
            assert_eq!(hashes.whole, whole);
            assert_eq!(hashes.comparison.as_ref(), Some(&whole));
            assert_eq!(hashes.checksums, checksums);
        }
        std::fs::write(&path, b"changed").unwrap();
        let budget = Semaphore::new(8);
        let reopen = Reopen {
            source: &source,
            budget: &budget,
            width: 8,
        };
        let result = reopen.streams();
        assert!(result.is_err_and(|e| e.is::<crate::s3::local::SourceChanged>()));
        assert_eq!(budget.available_permits(), 8);
        std::fs::remove_file(&path).unwrap();
        assert!(reopen.streams().unwrap().is_none());
        assert_eq!(budget.available_permits(), 8);
    }

    fn check_parts(
        engine: Md5Many,
        width: usize,
        reads: Reads<'_>,
        step: usize,
        read_bytes: impl Fn() -> Option<u64> + Sync,
    ) {
        let part = 256 * 1024;
        let group = width * part;
        let initial = crate::s3::file_body::scratch().len() / width;
        let data: Vec<u8> = (0..(2 * group + part)).map(|i| (i % 251) as u8).collect();
        for size in [group + 1, group + part + 65_591, 2 * group - 1, 2 * group] {
            let bytes = &data[..size];
            let wide_end = size / group * group;
            let batched_end = if width == 16 {
                size / (8 * part) * (8 * part)
            } else {
                wide_end
            };
            let checked = Mutex::new(Vec::new());
            let plan = Plan {
                md5: Some(engine),
                layout: Layout::FixedWidth(width),
                reads,
            };
            let open = |end: u64| {
                let mut next = (end - 1) / part as u64 * part as u64;
                let checked = &checked;
                Ok(move |buffer: &mut [u8], offset: u64| {
                    assert_eq!(offset, next);
                    // Each leftover part fits in one unsplit scratch buffer.
                    if offset >= batched_end as u64 {
                        assert_eq!(offset + buffer.len() as u64, end);
                    } else if offset >= wide_end as u64 {
                        assert_eq!(buffer.len(), 128 * 1024);
                    } else if offset.is_multiple_of(part as u64) {
                        assert_eq!(buffer.len(), part.min(initial));
                    } else {
                        assert_eq!(buffer.len(), part.min(step));
                    }
                    next += buffer.len() as u64;
                    assert!(next <= end);
                    buffer.copy_from_slice(&bytes[offset as usize..next as usize]);
                    if next == end {
                        checked.lock().unwrap().push(end as usize);
                    }
                    Ok(())
                })
            };
            let hashes =
                hash_with_io(size as u64, part as u64, plan, false, open, &read_bytes).unwrap();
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
            let plan = Plan::cached(engine, engine.lanes());
            let result = hash(size, 1024, plan, false, |end| {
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
