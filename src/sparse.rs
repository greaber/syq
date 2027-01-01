//! Sparse writes preserve bytes, not an exact source extent layout. Callers
//! establish the final length separately: skipping trailing zeros cannot grow it.
use std::{
    fs::File,
    io,
    os::fd::AsRawFd,
    os::unix::fs::{FileExt, MetadataExt},
};

#[cfg(target_os = "macos")]
mod growth;
#[cfg(target_os = "macos")]
pub(crate) use growth::Growth;

/// Smallest read length worth probing with `SEEK_DATA`/`SEEK_HOLE`.
pub(crate) const MIN_SPARSE_PROBE_BYTES: u64 = 4096;
/// Maximum number of data spans on the wire and in the source read plan.
pub(crate) const MAX_SPARSE_EXTENTS: usize = 256;

const ZERO_CHUNK_BYTES: usize = 64 * 1024;
static ZEROS: [u8; ZERO_CHUNK_BYTES] = [0u8; ZERO_CHUNK_BYTES];

/// Summary of the allocated extents inside one requested read interval.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum ExtentScan {
    /// Read the interval densely (no holes or tiny savings).
    Dense,
    /// `SEEK_DATA`/`SEEK_HOLE` is unsupported on this filesystem.
    Unsupported,
    /// Absolute `(start, stop)` data sub-intervals inside `[off, end)`. Empty
    /// means the entire interval is a hole.
    Sparse(Vec<(u64, u64)>),
}

#[allow(unreachable_patterns)]
pub(crate) fn extent_unsupported(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        // HFS+ answers `F_PUNCHHOLE` with the last.
        Some(libc::EINVAL | libc::ENOTSUP | libc::EOPNOTSUPP | libc::ENOSYS | libc::ENOTTY)
    )
}

pub(crate) fn seek_extent(file: &File, off: u64, whence: i32) -> io::Result<u64> {
    let off = libc::off_t::try_from(off)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "extent offset overflow"))?;
    loop {
        // SAFETY: live descriptor and representable offset. Callers perform I/O
        // with explicit offsets instead of relying on the open file offset.
        let result = unsafe { libc::lseek(file.as_raw_fd(), off, whence) };
        if result >= 0 {
            return Ok(result as u64);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Whether an ext2, ext3 or ext4 filesystem keeps this file in extents. Without them,
/// as in a file that is left from ext3, ext4 can take data that is not written out yet
/// for a hole. (Linux commit aed43f47e1ed corrects that.)
#[cfg(target_os = "linux")]
fn has_extents(file: &File) -> bool {
    const FS_EXTENT_FL: libc::c_int = 0x0008_0000;
    // GETFLAGS encodes sizeof(long) in its request but returns an int.
    let mut flags: libc::c_int = 0;
    let result = unsafe { libc::ioctl(file.as_raw_fd(), libc::FS_IOC_GETFLAGS, &mut flags) };
    result == 0 && flags & FS_EXTENT_FL != 0
}

/// Whether the file's logical data is represented by the extents the OS reports.
pub(crate) fn reliable_extent_map(_file: &File, _metadata: &std::fs::Metadata) -> bool {
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt;
        _metadata.st_flags() & libc::UF_COMPRESSED == 0
    }
    #[cfg(target_os = "linux")]
    {
        const EXT4: u32 = libc::EXT4_SUPER_MAGIC as u32;
        const TMPFS: u32 = libc::TMPFS_MAGIC as u32;
        const OVERLAY: u32 = libc::OVERLAYFS_SUPER_MAGIC as u32;
        crate::fsops::file_system_of(_file).is_ok_and(|fs| match fs.magic() {
            EXT4 => has_extents(_file),
            // Before Linux 6.4 (commit a2e17cc2efc7) data can seem to be missing while
            // the kernel puts a huge page together.
            TMPFS | OVERLAY => false,
            kind => !crate::fsops::is_ntfs(kind),
        })
    }
}

#[derive(Default)]
pub(crate) struct SourceExtents {
    enabled: Option<bool>,
    // Only cache data. Reading a stale data extent still returns the current bytes.
    data: std::ops::Range<u64>,
}

impl SourceExtents {
    pub(crate) fn scan(&mut self, file: &File, off: u64, end: u64) -> io::Result<ExtentScan> {
        if end.saturating_sub(off) < MIN_SPARSE_PROBE_BYTES {
            return Ok(ExtentScan::Dense);
        }
        let enabled = self.enabled.get_or_insert_with(|| {
            file.metadata().is_ok_and(|md| {
                // XFS speculative allocation beyond EOF can cover the block count
                // of a hole. In that case a dense read just misses wire savings.
                md.blocks().saturating_mul(512) < md.len() && reliable_extent_map(file, &md)
            })
        });
        if !*enabled {
            return Ok(ExtentScan::Dense);
        }
        let scan = collect_data_extents(file, off, end, MAX_SPARSE_EXTENTS, &mut self.data)?;
        if scan == ExtentScan::Unsupported {
            *enabled = false;
        }
        Ok(scan)
    }
}

/// What a copy finds at a place in its source, and where that ends.
#[cfg(target_os = "linux")]
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Span {
    Data(u64),
    Hole(u64),
}

/// The data and holes of a source that is copied from its start to its end.
#[cfg(target_os = "linux")]
#[derive(Default)]
pub(crate) struct Spans {
    extents: SourceExtents,
    /// The data that was found up to `end`.
    data: std::collections::VecDeque<(u64, u64)>,
    end: u64,
}

#[cfg(target_os = "linux")]
impl Spans {
    /// Look ahead this far at a time. A source that changes meanwhile is then
    /// seen much as one that is read.
    const WINDOW: u64 = 64 << 20;

    /// Whether to look for holes in a file. The kernel itself knows them for these
    /// filesystems, also while data is not written out yet. A network filesystem
    /// or FUSE relies on others for that. OpenZFS before 2.1.14 and 2.2.2 can take
    /// data for a hole that was written just before (openzfs/zfs#15526).
    pub(crate) fn worthwhile(file: &File, kind: u32, metadata: &std::fs::Metadata) -> bool {
        use syq_rooted::fs_caps::{BTRFS_SUPER_MAGIC, XFS_SUPER_MAGIC};
        const EXT4: u32 = libc::EXT4_SUPER_MAGIC as u32;
        matches!(kind, EXT4 | XFS_SUPER_MAGIC | BTRFS_SUPER_MAGIC)
            && metadata.blocks().saturating_mul(512) < metadata.len()
            && reliable_extent_map(file, metadata)
    }

    /// What is at `pos` in a source of `size` bytes. `pos` never goes back.
    pub(crate) fn at(&mut self, file: &File, pos: u64, size: u64) -> io::Result<Span> {
        debug_assert!(pos < size);
        if pos >= self.end {
            self.end = size.min(pos.saturating_add(Self::WINDOW));
            let data = match self.extents.scan(file, pos, self.end)? {
                ExtentScan::Sparse(data) => data,
                ExtentScan::Dense | ExtentScan::Unsupported => vec![(pos, self.end)],
            };
            self.data = data.into();
        }
        while self.data.front().is_some_and(|&(_, stop)| stop <= pos) {
            self.data.pop_front();
        }
        Ok(match self.data.front() {
            Some(&(start, stop)) if start <= pos => Span::Data(stop),
            Some(&(start, _)) => Span::Hole(start),
            None => Span::Hole(self.end),
        })
    }
}

/// Keep the largest holes. Each joined span will be read in full, so a
/// plan that drops a gap can only read more source bytes.
fn join_short_gaps(extents: &mut Vec<(u64, u64)>, limit: usize) {
    debug_assert!(limit > 0 && limit < extents.len());
    let mut gaps = extents
        .windows(2)
        .map(|p| (p[0].1, p[1].0))
        .collect::<Vec<_>>();
    gaps.select_nth_unstable_by_key(limit - 1, |&(start, stop)| std::cmp::Reverse(stop - start));
    gaps.truncate(limit - 1);
    gaps.sort_unstable();
    let mut start = extents[0].0;
    let end = extents.last().unwrap().1;
    extents.clear();
    for (before, after) in gaps {
        extents.push((start, before));
        start = after;
    }
    extents.push((start, end));
}

/// Discover data in [off, end), keeping the full last data extent across ranges.
fn collect_data_extents(
    file: &File,
    off: u64,
    end: u64,
    max_extents: usize,
    known_data: &mut std::ops::Range<u64>,
) -> io::Result<ExtentScan> {
    collect_data_extents_with(file, off, end, max_extents, known_data, seek_extent)
}

fn collect_data_extents_with(
    file: &File,
    off: u64,
    end: u64,
    max_extents: usize,
    known_data: &mut std::ops::Range<u64>,
    mut seek: impl FnMut(&File, u64, i32) -> io::Result<u64>,
) -> io::Result<ExtentScan> {
    if end.saturating_sub(off) < MIN_SPARSE_PROBE_BYTES {
        return Ok(ExtentScan::Dense);
    }
    let mut extents = Vec::new();
    let mut pos = off;
    while pos < end {
        let start = if known_data.contains(&pos) {
            pos
        } else {
            let data = match seek(file, pos, libc::SEEK_DATA) {
                Ok(data) if data < pos => return Ok(ExtentScan::Dense),
                Ok(data) if data >= end => break,
                Ok(data) => data,
                Err(e) if e.raw_os_error() == Some(libc::ENXIO) => {
                    if file.metadata()?.len() < end {
                        return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                    }
                    break;
                }
                Err(e) if extent_unsupported(&e) => return Ok(ExtentScan::Unsupported),
                Err(e) => return Err(e),
            };
            let hole = match seek(file, data, libc::SEEK_HOLE) {
                Ok(hole) if hole > data => hole,
                Ok(_) => return Ok(ExtentScan::Dense),
                Err(e) if e.raw_os_error() == Some(libc::ENXIO) => return Ok(ExtentScan::Dense),
                Err(e) if extent_unsupported(&e) => return Ok(ExtentScan::Unsupported),
                Err(e) => return Err(e),
            };
            *known_data = data..hole;
            data
        };
        let stop = known_data.end.min(end);
        if (start == off && stop == end) || max_extents == 0 {
            return Ok(ExtentScan::Dense);
        }
        // Once the exact map fills, cover at least one plan slot's worth
        // of bytes per new extent. This bounds the rest of the scan to at
        // most max_extents more probes, even for alternating tiny holes.
        let stop = if extents.len() >= max_extents {
            let stride = (end - off).div_ceil(max_extents as u64);
            stop.max(start + stride.min(end - start))
        } else {
            stop
        };
        extents.push((start, stop));
        pos = stop;
    }
    if extents.len() > max_extents {
        join_short_gaps(&mut extents, max_extents);
    }
    let len = end - off;
    let total_data = extents
        .iter()
        .map(|(start, stop)| stop - start)
        .sum::<u64>();
    let hole_bytes = len - total_data;
    if hole_bytes >= 64 * 1024 || hole_bytes.saturating_mul(4) >= len {
        Ok(ExtentScan::Sparse(extents))
    } else {
        Ok(ExtentScan::Dense)
    }
}

fn write_zeros_at(file: &File, mut offset: u64, mut remaining: u64) -> io::Result<()> {
    while remaining > 0 {
        let n = remaining.min(ZEROS.len() as u64) as usize;
        file.write_all_at(&ZEROS[..n], offset)?;
        offset += n as u64;
        remaining -= n as u64;
    }
    Ok(())
}

/// How to store a hole described by the sender on this destination.
#[derive(Clone, Copy)]
pub(crate) enum HoleWrite {
    Punch,
    /// A hole if the filesystem has them and it is not shorter than `least`, or else
    /// zeros. At the end of a file, neither sets the length.
    Keep {
        least: u64,
    },
    #[cfg(target_os = "linux")]
    AllocateZeros {
        xfs: bool,
    },
    WriteZeros,
}

// XFS zero-range calls between short writes can cost more than writing
// the zeros. For gaps of one to four chunks, increase the share of
// zero-range calls gradually. Carry the remainder across a request so a
// small size change in a repeated gap does not switch every operation.
#[cfg(target_os = "linux")]
const XFS_TRANSITION: u64 = 3 * ZERO_CHUNK_BYTES as u64;

#[cfg(target_os = "linux")]
fn xfs_write_zeros(len: u64, remainder: &mut u64) -> bool {
    const CHUNK: u64 = ZERO_CHUNK_BYTES as u64;
    if len >= CHUNK + XFS_TRANSITION {
        return false;
    }
    *remainder += len.saturating_sub(CHUNK);
    if *remainder < XFS_TRANSITION {
        true
    } else {
        *remainder -= XFS_TRANSITION;
        false
    }
}

/// How long a hole has to be to be made. NFS writes out the whole file before that and
/// waits for the server's disk, so zeros take less time than a short one. A higher limit
/// would fill much of the long holes too, which arrive in pieces.
pub(crate) fn least_hole(_file: &File) -> u64 {
    #[cfg(target_os = "linux")]
    if crate::fsops::on_nfs(_file) {
        return 256 << 10;
    }
    0
}

impl HoleWrite {
    pub(crate) fn keep(file: &File) -> Self {
        Self::Keep {
            least: least_hole(file),
        }
    }

    pub(crate) fn dense(_file: &File) -> Self {
        #[cfg(target_os = "linux")]
        if let Some(kind) = crate::fsops::zero_range_file_system(_file) {
            return Self::AllocateZeros {
                xfs: kind == syq_rooted::fs_caps::XFS_SUPER_MAGIC,
            };
        }
        Self::WriteZeros
    }

    pub(crate) fn writer(self, file: &File) -> RangeWriter<'_> {
        RangeWriter {
            file,
            mode: self,
            limit: None,
            #[cfg(target_os = "linux")]
            remainder: XFS_TRANSITION / 2,
            #[cfg(target_os = "macos")]
            pending: None,
            #[cfg(target_os = "macos")]
            old_len: None,
            #[cfg(target_os = "macos")]
            growth: None,
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Called before each request that this thread's writes make.
    pub(crate) static BEFORE_REQUEST: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn before_request() {
    BEFORE_REQUEST.with_borrow_mut(|hook| {
        if let Some(hook) = hook {
            hook()
        }
    });
}

/// One ordered request, including both its wire gaps and its scanned extents.
pub(crate) struct RangeWriter<'a> {
    file: &'a File,
    mode: HoleWrite,
    /// `punch_limit`, once that is known.
    limit: Option<u64>,
    #[cfg(target_os = "linux")]
    remainder: u64,
    #[cfg(target_os = "macos")]
    pending: Option<std::ops::Range<u64>>,
    #[cfg(target_os = "macos")]
    old_len: Option<u64>,
    #[cfg(target_os = "macos")]
    growth: Option<(&'a Growth, u64)>,
}

impl RangeWriter<'_> {
    /// Clear old bytes before writing past them. On macOS even a trailing
    /// hole beyond EOF must be punched, both for delayed allocation and
    /// to propagate an error if the volume doesn't support sparse files.
    fn clear(&mut self, start: u64, end: u64) -> io::Result<()> {
        #[cfg(target_os = "macos")]
        if self.old_len.is_none() {
            self.old_len = Some(self.file.metadata()?.len());
        }
        punch(self.file, start, end - start)?;
        #[cfg(target_os = "macos")]
        {
            // Adjacent holes can come from several all-zero extents.
            // Remember only blocks we have actually cleared.
            match &mut self.pending {
                Some(range) if range.end == start => range.end = end,
                _ => self.pending = Some(start..end),
            }
        }
        Ok(())
    }

    /// APFS can allocate the preceding hole even if a write at or beyond
    /// EOF only partly succeeds. Try to release it before returning.
    fn finish_write(&mut self, result: io::Result<()>) -> io::Result<()> {
        #[cfg(target_os = "macos")]
        {
            let pending = self.take_pending();
            // Always attempt cleanup, preserving any original write error.
            if let Some((growth, generation)) = self.growth {
                return result.and(growth.after_write(self.file, generation, pending));
            }
            if let Some(range) = pending {
                return result.and(punch(self.file, range.start, range.end - range.start));
            }
        }
        result
    }

    #[cfg(target_os = "macos")]
    fn take_pending(&mut self) -> Option<std::ops::Range<u64>> {
        self.pending
            .take()
            .filter(|hole| self.old_len.is_some_and(|len| hole.end >= len))
    }

    /// Return the bytes filled with writes, excluding allocated or punched gaps.
    pub(crate) fn gap(&mut self, offset: u64, len: u64) -> io::Result<u64> {
        let file = self.file;
        let end = offset
            .checked_add(len)
            .filter(|end| *end <= i64::MAX as u64)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EFBIG))?;
        if len == 0 {
            return Ok(0);
        }
        #[cfg(test)]
        before_request();
        #[cfg(target_os = "linux")]
        let zeros = || write_zeros_at(file, offset, len).map(|()| len);
        match self.mode {
            HoleWrite::WriteZeros => {
                self.finish_write(write_zeros_at(file, offset, len))?;
                return Ok(len);
            }
            #[cfg(target_os = "linux")]
            HoleWrite::AllocateZeros { xfs } => {
                if xfs && xfs_write_zeros(len, &mut self.remainder) {
                    return zeros();
                }
                // ZERO_RANGE allocates holes, clears old in-place bytes, and grows
                // EOF if needed. Ordinary preallocation alone cannot clear data.
                return match crate::fsops::fallocate_at(
                    file,
                    libc::FALLOC_FL_ZERO_RANGE,
                    offset as i64,
                    len as i64,
                ) {
                    Err(e) if extent_unsupported(&e) => zeros(),
                    result => result.map(|()| 0),
                };
            }
            HoleWrite::Keep { least } => {
                if len >= least {
                    // The limit can only grow meanwhile, by what this request itself writes.
                    let limit = match self.limit {
                        Some(limit) => limit,
                        None => *self.limit.insert(punch_limit(file)?),
                    };
                    if make_hole(file, offset, end, limit)? {
                        return Ok(0);
                    }
                }
                self.finish_write(write_zeros_at(file, offset, len))?;
                return Ok(len);
            }
            HoleWrite::Punch => {}
        }
        let block = block_size(file)?;
        let aligned_start = offset
            .checked_next_multiple_of(block)
            .unwrap_or(end)
            .min(end);
        let aligned_end = end - (end % block);
        if aligned_end <= aligned_start {
            self.finish_write(write_zeros_at(file, offset, len))?;
            return Ok(len);
        }
        if aligned_start > offset {
            self.finish_write(write_zeros_at(file, offset, aligned_start - offset))?;
        }
        if aligned_start < punch_limit(file)? {
            self.clear(aligned_start, aligned_end)?;
        }
        if end > aligned_end {
            self.finish_write(write_zeros_at(file, aligned_end, end - aligned_end))?;
        }
        Ok(len - (aligned_end - aligned_start))
    }

    /// See that the file reaches to `end`, which a hole there leaves open. Unlike setting the
    /// length, this cannot cut off what another worker writes further on.
    pub(crate) fn reach(&mut self, end: u64) -> io::Result<()> {
        if end > self.file.metadata()?.len() {
            self.file.write_all_at(&[0], end - 1)?;
        }
        Ok(())
    }

    pub(crate) fn write_plan(&mut self, plan: &Planned<'_>) -> io::Result<u64> {
        let file = self.file;
        plan.apply_with(self, |data, offset| file.write_all_at(data, offset))
    }

    pub(crate) fn write_data(&mut self, data: &[u8], offset: u64) -> io::Result<()> {
        #[cfg(test)]
        before_request();
        self.finish_write(self.file.write_all_at(data, offset))
    }
}

/// `clear_existing` is false only for a newly created or truncated output. Old
/// bytes must be punched out, never merely skipped, on resumed/in-place writes.
pub(crate) fn write_at(
    file: &File,
    data: &[u8],
    offset: u64,
    clear_existing: bool,
) -> io::Result<()> {
    plan(file, data, offset, clear_existing)?.apply(file)
}

/// All workers have stopped growing this private stage. XFS can leave
/// speculative, unwritten extents inside it when later writes extend EOF.
/// Only XFS needs this pass on Linux.
#[cfg(target_os = "linux")]
pub(crate) fn finish_stream(
    file: &File,
    size: u64,
    check: impl Fn() -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    if crate::fsops::file_system_of(file)?.magic() != syq_rooted::fs_caps::XFS_SUPER_MAGIC {
        return Ok(());
    }
    // Finish writeback and extent conversion before relying on the map.
    // The usual sync before publication also covers the punches below.
    file.sync_data()?;
    let mut offset = 0;
    while offset < size {
        check()?;
        let start = seek_extent(file, offset, libc::SEEK_HOLE)?;
        if start >= size {
            break;
        }
        let end = match seek_extent(file, start, libc::SEEK_DATA) {
            Ok(data) => data.min(size),
            Err(error) if error.raw_os_error() == Some(libc::ENXIO) => size,
            Err(error) => return Err(error.into()),
        };
        anyhow::ensure!(start >= offset && end > start, "invalid stream extent map");
        punch(file, start, end - start)?;
        offset = end;
    }
    Ok(())
}

/// One SSH worker cannot know which trailing holes another worker's
/// extending write allocated on APFS. SEEK_DATA can still skip gaps
/// with delayed allocation. Check every block once the length is final,
/// including blocks split across short requests.
#[cfg(target_os = "macos")]
pub(crate) fn finish_stream(
    file: &File,
    size: u64,
    check: impl Fn() -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let block = block_size(file)?;
    let mut buffer = vec![0; (1_u64 << 20).next_multiple_of(block) as usize];
    let mut offset = 0;
    while offset < size {
        check()?;
        let end = size.min(offset + buffer.len() as u64);
        let data = &mut buffer[..(end - offset) as usize];
        file.read_exact_at(data, offset)?;
        for request in plan(file, data, offset, true)?.requests {
            if let Request::Punch(range) = request {
                punch(file, offset + range.start as u64, range.len() as u64)?;
            }
        }
        offset = end;
    }
    Ok(())
}

/// A private, sequential stream has only one possible gap to carry
/// between pieces. Even if the prefix is extended with set_len, APFS
/// can allocate its trailing hole when the next piece writes data.
#[cfg(target_os = "macos")]
pub(crate) fn append_piece(
    file: &File,
    data: &[u8],
    offset: u64,
    trailing: &mut Option<std::ops::Range<u64>>,
) -> io::Result<()> {
    let plan = plan(file, data, offset, false)?;
    file.set_len(offset + data.len() as u64)?;
    let mut writer = HoleWrite::Punch.writer(file);
    writer.old_len = Some(offset);
    writer.pending = trailing.take();
    writer.write_plan(&plan)?;
    *trailing = writer.take_pending();
    Ok(())
}

/// One sparse write, planned: the requests that store `data` at `offset`,
/// found by scanning it for zero blocks. Planning only reads `data`, so a
/// caller that serializes writes to one file (`write_gate`) scans outside
/// its lock and holds it only while `apply` makes the requests.
pub(crate) struct Planned<'a> {
    data: &'a [u8],
    offset: u64,
    requests: Vec<Request>,
}

/// One request of a planned write, as a range of its data.
enum Request {
    Write(std::ops::Range<usize>),
    Punch(std::ops::Range<usize>),
}

fn all_zero(bytes: &[u8]) -> bool {
    // Reject most dense blocks immediately. Slice equality lets the compiler
    // use a bulk comparison for blocks with long runs of zeros.
    bytes.first().is_none_or(|&byte| byte == 0)
        && bytes
            .chunks(ZEROS.len())
            .all(|chunk| chunk == &ZEROS[..chunk.len()])
}

/// Plan writing `data` at `offset` as `write_at` does.
pub(crate) fn plan<'a>(
    file: &File,
    data: &'a [u8],
    offset: u64,
    clear_existing: bool,
) -> io::Result<Planned<'a>> {
    offset
        .checked_add(data.len() as u64)
        .filter(|end| *end <= i64::MAX as u64)
        .ok_or_else(|| io::Error::from_raw_os_error(libc::EFBIG))?;
    let clear_existing = clear_existing || cfg!(target_os = "macos");
    let block = block_size(file)?;
    let mut requests = Vec::new();
    let mut cursor = 0;
    let mut written = 0;
    while cursor < data.len() {
        let absolute = offset + cursor as u64;
        let len = (block - absolute % block).min((data.len() - cursor) as u64) as usize;
        let hole = (!clear_existing || (absolute.is_multiple_of(block) && len as u64 == block))
            && all_zero(&data[cursor..cursor + len]);
        if !hole {
            cursor += len;
            continue;
        }
        if written < cursor {
            requests.push(Request::Write(written..cursor));
        }
        let start = cursor;
        cursor += len;
        while cursor < data.len() {
            let len = block.min((data.len() - cursor) as u64) as usize;
            if (clear_existing && len as u64 != block) || !all_zero(&data[cursor..cursor + len]) {
                break;
            }
            cursor += len;
        }
        if clear_existing {
            requests.push(Request::Punch(start..cursor));
        }
        written = cursor;
    }
    if written < data.len() {
        requests.push(Request::Write(written..data.len()));
    }
    Ok(Planned {
        data,
        offset,
        requests,
    })
}

impl Planned<'_> {
    /// Bytes skipped at the end of a new, growing stream range.
    #[cfg(target_os = "linux")]
    pub(crate) fn trailing_gap(&self) -> std::ops::Range<u64> {
        let written = match self.requests.last() {
            Some(Request::Write(range)) => range.end,
            Some(Request::Punch(range)) => range.start,
            None => 0,
        };
        self.offset + written as u64..self.offset + self.data.len() as u64
    }

    /// Make the planned requests, in order.
    pub(crate) fn apply(&self, file: &File) -> io::Result<()> {
        self.apply_counted(file).map(|_| ())
    }

    pub(crate) fn apply_counted(&self, file: &File) -> io::Result<u64> {
        HoleWrite::Punch.writer(file).write_plan(self)
    }

    fn apply_with(
        &self,
        writer: &mut RangeWriter<'_>,
        write: impl Fn(&[u8], u64) -> io::Result<()>,
    ) -> io::Result<u64> {
        // Ranges do not overlap and the output can only grow during the
        // writes. One length check covers all holes in this request.
        let limit = if self.requests.iter().any(|r| matches!(r, Request::Punch(_))) {
            punch_limit(writer.file)?
        } else {
            0
        };
        let mut written = 0;
        for request in &self.requests {
            #[cfg(test)]
            before_request();
            match request {
                Request::Write(range) => {
                    let result = write(&self.data[range.clone()], self.offset + range.start as u64);
                    writer.finish_write(result)?;
                    written += range.len() as u64;
                }
                Request::Punch(range) => {
                    let offset = self.offset + range.start as u64;
                    if offset < limit {
                        writer.clear(offset, offset + range.len() as u64)?;
                    }
                }
            }
        }
        Ok(written)
    }
}

/// Callers serialize resizing with writes to the same output.
pub(crate) fn set_len(file: &File, size: u64) -> io::Result<()> {
    file.set_len(size)
}

#[cfg(not(target_os = "macos"))]
fn block_size(_: &File) -> io::Result<u64> {
    Ok(4096)
}

#[cfg(target_os = "macos")]
fn block_size(file: &File) -> io::Result<u64> {
    // F_PUNCHHOLE requires filesystem block alignment, unlike Linux fallocate.
    Ok(crate::fsops::file_system_of(file)?.block_size())
}

/// The first offset where a punch is unnecessary. The caller establishes
/// the final length separately, including for a trailing hole.
#[cfg(target_os = "linux")]
pub(crate) fn punch_limit(file: &File) -> io::Result<u64> {
    // XFS speculatively allocates blocks beyond EOF on growth. A punch
    // there frees those unwritten extents without changing the length.
    let (_, traits) = crate::fsops::opened_file_system(file)?;
    if traits.file_system_type == syq_rooted::fs_caps::XFS_SUPER_MAGIC {
        return Ok(u64::MAX);
    }
    // On OpenZFS a punch starting exactly at EOF can turn into a
    // zero-length free (truncate), cutting off a concurrent range.
    // There are no old bytes at or beyond EOF to clear.
    Ok(file.metadata()?.len())
}

#[cfg(target_os = "macos")]
pub(crate) fn punch_limit(_: &File) -> io::Result<u64> {
    // APFS accepts punches across and beyond EOF. Punch even fresh
    // ranges to clear delayed zero allocations.
    Ok(u64::MAX)
}

/// Make a hole of what the file has in `offset..end`, which then reads as zeros. `limit` is
/// its `punch_limit`. Returns whether the filesystem could and had the room that even this
/// can take.
pub(crate) fn make_hole(file: &File, offset: u64, end: u64, limit: u64) -> io::Result<bool> {
    if offset >= limit {
        return Ok(true);
    }
    // Old bytes that end inside a block are cleared with all of it.
    let end = end.min(limit.checked_next_multiple_of(4096).unwrap_or(limit));
    // Linux clears the parts of blocks at the ends itself.
    let block = if cfg!(target_os = "macos") {
        block_size(file)?
    } else {
        1
    };
    let start = offset.next_multiple_of(block).min(end);
    let stop = (end - end % block).max(start);
    if start < stop {
        #[cfg(target_os = "linux")]
        let refused = crate::fsops::test_fallocate_errno();
        #[cfg(not(target_os = "linux"))]
        let refused = None;
        let punched = match refused {
            Some(errno) => Err(io::Error::from_raw_os_error(errno)),
            None => try_punch(file, start, stop - start),
        };
        match punched {
            Err(error) if extent_unsupported(&error) => return Ok(false),
            #[cfg(target_os = "linux")]
            Err(error) if matches!(error.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT)) => {
                // As in a local copy that fills holes (`SourceHoles`).
                return crate::fsops::check_written(file).map(|()| false);
            }
            punched => punched?,
        }
    }
    write_zeros_at(file, offset, start - offset)?;
    write_zeros_at(file, stop, end - stop)?;
    Ok(true)
}

fn punch(file: &File, offset: u64, len: u64) -> io::Result<()> {
    try_punch(file, offset, len).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("sparse hole creation failed at {offset} for {len} bytes: {error}"),
        )
    })
}

fn try_punch(file: &File, offset: u64, len: u64) -> io::Result<()> {
    let offset = i64::try_from(offset).map_err(|_| io::Error::from_raw_os_error(libc::EFBIG))?;
    let len = i64::try_from(len).map_err(|_| io::Error::from_raw_os_error(libc::EFBIG))?;
    #[cfg(target_os = "linux")]
    let result = unsafe {
        libc::fallocate(
            file.as_raw_fd(),
            libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
            offset,
            len,
        )
    };
    #[cfg(target_os = "macos")]
    let result = unsafe {
        let hole = libc::fpunchhole_t {
            fp_flags: 0,
            reserved: 0,
            fp_offset: offset,
            fp_length: len,
        };
        libc::fcntl(file.as_raw_fd(), libc::F_PUNCHHOLE, &hole)
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_scan_checks_every_byte_including_partial_chunks() {
        let boundary = ZEROS.len();
        let mut data = vec![0; boundary + 19];
        let bytes = &mut data[1..];
        assert!(all_zero(bytes));
        for i in [0, 1, 4095, 4096, boundary - 1, boundary, bytes.len() - 1] {
            bytes[i] = 0x80;
            assert!(all_zero(&bytes[..i]));
            assert!(!all_zero(&bytes[..=i]));
            assert!(!all_zero(bytes));
            bytes[i] = 0;
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_source_is_data_and_holes_in_turn() {
        const MIB: u64 = 1 << 20;
        let directory = crate::test_support::tempdir().unwrap();
        let path = directory.path().join("source");
        let file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)
            .unwrap();
        let size = 3 * Spans::WINDOW + 10;
        file.set_len(size).unwrap();
        for at in [2 * MIB, Spans::WINDOW - MIB, 2 * Spans::WINDOW + MIB] {
            file.write_all_at(&vec![1; 2 << 20], at).unwrap();
        }
        file.sync_all().unwrap();
        let metadata = file.metadata().unwrap();
        let kind = syq_rooted::fs_caps::file_system_of(&file).unwrap().magic();
        // The filesystem decides whether there are holes at all, and where they end.
        assert!(!Spans::worthwhile(&file, 0, &metadata));
        let sees_holes = metadata.blocks() * 512 < size && reliable_extent_map(&file, &metadata);
        let mut spans = Spans::default();
        let (mut at, mut data) = (0, 0);
        while at < size {
            let end = match spans.at(&file, at, size).unwrap() {
                Span::Data(end) => {
                    data += end - at;
                    end
                }
                Span::Hole(end) => {
                    let mut hole = vec![9; (end - at) as usize];
                    file.read_exact_at(&mut hole, at).unwrap();
                    assert!(hole.iter().all(|byte| *byte == 0), "{at}..{end}");
                    end
                }
            };
            assert!(at < end && end <= size);
            // Asking again, or within it, gives the same.
            let again = spans.at(&file, end - 1, size).unwrap();
            assert!(matches!(again, Span::Data(e) | Span::Hole(e) if e == end));
            at = end;
        }
        assert!(data >= 6 * MIB);
        if Spans::worthwhile(&file, kind, &metadata) {
            assert!(data < 8 * MIB, "{data} bytes on {kind:#x}");
        }
        // A source that ends before it should.
        file.set_len(size - MIB).unwrap();
        let end = Spans::default().at(&file, size - 8192, size);
        assert_eq!(end.is_err(), sees_holes, "{end:?}");
    }

    fn write_hole_at(file: &File, offset: u64, len: u64, mode: HoleWrite) -> io::Result<u64> {
        mode.writer(file).gap(offset, len)
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_sparse_prefix_keeps_its_received_length_across_zero_pieces() {
        let directory = crate::test_support::tempdir().unwrap();
        let path = directory.path().join("prefix");
        let file = File::create(&path).unwrap();
        let mut trailing = None;
        let mut expected = Vec::new();
        let mut first = vec![0; 1 << 20];
        first[..4].copy_from_slice(b"head");
        for piece in [&first[..], &vec![0; 1 << 20], b"tail"] {
            append_piece(&file, piece, expected.len() as u64, &mut trailing).unwrap();
            expected.extend_from_slice(piece);
            assert_eq!(file.metadata().unwrap().len(), expected.len() as u64);
        }
        file.sync_all().unwrap();
        assert!(file.metadata().unwrap().blocks() * 512 < expected.len() as u64 / 4);
        assert!(std::fs::read(path).unwrap() == expected);
    }

    #[test]
    fn unaligned_sparse_updates_clear_old_bytes_without_touching_neighbors() {
        let directory = crate::test_support::tempdir().unwrap();
        let path = directory.path().join("file");
        let file = File::options()
            .create_new(true)
            .write(true)
            .open(&path)
            .unwrap();
        let mut expected = vec![0x53; 256 * 1024];
        file.write_all_at(&expected, 0).unwrap();
        let mut data = vec![0; 192 * 1024 + 71];
        data[7000..7020].fill(0x29);
        data[120_000..120_004].fill(0x72);
        write_at(&file, &data, 23, true).unwrap();
        expected[23..23 + data.len()].copy_from_slice(&data);
        assert_eq!(std::fs::read(path).unwrap(), expected);
    }

    #[test]
    fn fresh_sparse_writes_keep_trailing_zeros_and_small_zero_files() {
        let directory = crate::test_support::tempdir().unwrap();
        for size in [0, 17, 4096, 65_539, 8 * 1024 * 1024] {
            let path = directory.path().join(size.to_string());
            let file = File::create(&path).unwrap();
            let mut data = vec![0; size];
            if size > 4096 {
                data[4090..4100].fill(7);
            }
            write_at(&file, &data, 0, false).unwrap();
            set_len(&file, size as u64).unwrap();
            if size > 1024 * 1024 {
                use std::os::unix::fs::MetadataExt;
                file.sync_all().unwrap();
                assert!(file.metadata().unwrap().blocks() * 512 < size as u64 / 4);
            }
            assert_eq!(std::fs::read(path).unwrap(), data);
        }
    }

    #[test]
    fn sparse_range_order_does_not_allocate_unwritten_zero_ranges() {
        use std::os::unix::fs::MetadataExt;
        let directory = crate::test_support::tempdir().unwrap();
        let chunk = 1024 * 1024;
        for reverse in [false, true] {
            let path = directory.path().join(reverse.to_string());
            let file = File::create(&path).unwrap();
            set_len(&file, 8 * chunk as u64).unwrap();
            let mut expected = vec![0; 8 * chunk];
            for index in 0..8 {
                let index = if reverse { 7 - index } else { index };
                let offset = index * chunk;
                // Data at both ends exercises holes followed by later writes.
                expected[offset..offset + 4096].fill(7);
                expected[offset + chunk - 4096..offset + chunk].fill(9);
                write_at(
                    &file,
                    &expected[offset..offset + chunk],
                    offset as u64,
                    false,
                )
                .unwrap();
            }
            file.sync_all().unwrap();
            assert!(file.metadata().unwrap().blocks() * 512 < expected.len() as u64 / 4);
            assert_eq!(std::fs::read(path).unwrap(), expected);
        }
    }

    #[test]
    fn planning_touches_nothing_and_applying_writes_what_write_at_would() {
        let directory = crate::test_support::tempdir().unwrap();
        let block = 4096;
        let mut data = vec![0; 9 * block + 333];
        data[17..40].fill(3);
        data[2 * block..3 * block].fill(5);
        data[5 * block + 9] = 1;
        data[9 * block + 100] = 8;
        for clear_existing in [false, true] {
            for offset in [0, 23, block as u64] {
                let old = vec![0x6b; offset as usize + data.len() + block];
                let path = directory.path().join(format!("{clear_existing}-{offset}"));
                std::fs::write(&path, &old).unwrap();
                // A read-only descriptor: planning makes no request.
                let planned =
                    plan(&File::open(&path).unwrap(), &data, offset, clear_existing).unwrap();
                assert_eq!(std::fs::read(&path).unwrap(), old);
                let file = File::options().write(true).open(&path).unwrap();
                planned.apply(&file).unwrap();
                let applied = std::fs::read(&path).unwrap();
                std::fs::write(&path, &old).unwrap();
                write_at(&file, &data, offset, clear_existing).unwrap();
                assert_eq!(applied, std::fs::read(&path).unwrap());
                if clear_existing {
                    let mut expected = old.clone();
                    expected[offset as usize..offset as usize + data.len()].copy_from_slice(&data);
                    assert_eq!(applied, expected);
                }
            }
        }
    }

    #[test]
    fn failing_before_a_trailing_hole_does_not_extend_the_file() {
        let directory = crate::test_support::tempdir().unwrap();
        let path = directory.path().join("file");
        std::fs::write(&path, b"old contents").unwrap();
        let file = File::options().write(true).open(&path).unwrap();
        let block = block_size(&file).unwrap() as usize;
        let mut data = vec![1; block * 2];
        data[block..].fill(0);
        let planned = plan(&file, &data, 0, true).unwrap();
        assert!(matches!(
            planned.requests.as_slice(),
            [Request::Write(_), Request::Punch(_)]
        ));
        let error = planned
            .apply_with(&mut HoleWrite::Punch.writer(&file), |_, _| {
                Err(io::Error::from_raw_os_error(libc::ENOSPC))
            })
            .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ENOSPC));
        assert_eq!(std::fs::read(path).unwrap(), b"old contents");
    }

    #[test]
    fn a_planned_hole_clears_old_bytes_without_extending_the_file() {
        let directory = crate::test_support::tempdir().unwrap();
        let path = directory.path().join("file");
        let file = File::create(&path).unwrap();
        let block = block_size(&file).unwrap() as usize;
        let mut data = vec![0; 3 * block];
        data[..block].fill(1);
        for old_len in [0, block + 17] {
            std::fs::write(&path, vec![2; old_len]).unwrap();
            write_at(&file, &data[2 * block..], (2 * block) as u64, true).unwrap();
            assert_eq!(file.metadata().unwrap().len(), old_len as u64);
            write_at(&file, &data, 0, true).unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), data[..old_len.max(block)]);
            set_len(&file, data.len() as u64).unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), data);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn planned_and_transmitted_holes_at_eof_only_punch_xfs_preallocation() {
        let dir = crate::test_support::tempdir().unwrap();
        let path = dir.path().join("file");
        std::fs::write(&path, [1; 4096]).unwrap();
        // A read-only descriptor makes any actual punch or write fail.
        // Only XFS needs to punch speculative allocations beyond EOF.
        let file = File::open(&path).unwrap();
        let xfs = crate::fsops::file_system_of(&file).unwrap().magic()
            == syq_rooted::fs_caps::XFS_SUPER_MAGIC;
        for offset in [4096, 8192] {
            assert_eq!(write_at(&file, &[0; 4096], offset, true).is_err(), xfs);
            assert_eq!(
                write_hole_at(&file, offset, 4096, HoleWrite::Punch).is_err(),
                xfs
            );
        }
        assert_eq!(std::fs::read(path).unwrap(), [1; 4096]);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_later_write_failure_does_not_leave_an_earlier_gap_allocated() {
        let dir = crate::test_support::tempdir().unwrap();
        let path = dir.path().join("file");
        let file = File::create(&path).unwrap();
        let block = block_size(&file).unwrap();
        let mut writer = HoleWrite::Punch.writer(&file);
        file.write_all_at(b"head", 0).unwrap();
        let first = 2 << 20;
        writer.gap(4, first - 4).unwrap();
        let data = vec![1; block as usize];
        let earlier = plan(&file, &data, first, true).unwrap();
        writer.write_plan(&earlier).unwrap();
        let second = first * 2;
        writer.gap(first + block, second - first - block).unwrap();
        let later = plan(&file, b"tail", second, true).unwrap();
        let error = later
            .apply_with(&mut writer, |_, _| {
                Err(io::Error::from_raw_os_error(libc::ENOSPC))
            })
            .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ENOSPC));
        file.sync_all().unwrap();
        let meta = file.metadata().unwrap();
        assert_eq!(meta.len(), first + block);
        assert!(meta.blocks() * 512 < meta.len() / 4);
        let bytes = std::fs::read(path).unwrap();
        assert_eq!(&bytes[..4], b"head");
        assert!(bytes[4..first as usize].iter().all(|&b| b == 0));
        assert_eq!(&bytes[first as usize..], data);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_partial_write_failure_releases_the_preceding_gap() {
        let dir = crate::test_support::tempdir().unwrap();
        let path = dir.path().join("file");
        let file = File::create(&path).unwrap();
        file.write_all_at(b"head", 0).unwrap();
        let end = 2 << 20;
        let mut writer = HoleWrite::Punch.writer(&file);
        writer.gap(4, end - 4).unwrap();
        let block = block_size(&file).unwrap() as usize;
        let data = vec![1; block * 2];
        let error = plan(&file, &data, end, true)
            .unwrap()
            .apply_with(&mut writer, |bytes, offset| {
                file.write_all_at(&bytes[..block], offset)?;
                Err(io::Error::from_raw_os_error(libc::ENOSPC))
            })
            .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ENOSPC));
        file.sync_all().unwrap();
        let meta = file.metadata().unwrap();
        assert_eq!(meta.len(), end + block as u64);
        assert!(meta.blocks() * 512 < meta.len() / 4);
        let bytes = std::fs::read(path).unwrap();
        assert_eq!(&bytes[..4], b"head");
        assert!(bytes[4..end as usize].iter().all(|&b| b == 0));
        assert_eq!(&bytes[end as usize..], &data[..block]);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_trailing_hole_still_reports_a_refused_punch_past_eof() {
        let dir = crate::test_support::tempdir().unwrap();
        let path = dir.path().join("file");
        std::fs::write(&path, b"head").unwrap();
        // A read-only descriptor rejects the punch even on APFS.
        let file = File::open(&path).unwrap();
        let block = block_size(&file).unwrap();
        assert!(write_at(&file, &vec![0; block as usize], block, true).is_err());
        assert!(write_hole_at(&file, block, block, HoleWrite::Punch).is_err());
        assert_eq!(std::fs::read(path).unwrap(), b"head");
    }

    #[test]
    fn a_failed_hole_punch_is_an_error() {
        let directory = crate::test_support::tempdir().unwrap();
        let path = directory.path().join("file");
        std::fs::write(&path, vec![1; 128 * 1024]).unwrap();
        let file = File::open(&path).unwrap();
        assert!(write_at(&file, &[0; 128 * 1024], 0, true).is_err());
        assert_eq!(std::fs::read(path).unwrap(), vec![1; 128 * 1024]);
    }

    #[test]
    fn fragmented_ranges_keep_large_holes_at_and_beyond_the_wire_limit() {
        let directory = crate::test_support::tempdir().unwrap();
        let file = File::options()
            .create_new(true)
            .read(true)
            .write(true)
            .open(directory.path().join("fragmented"))
            .unwrap();
        let leading = 128 * 1024;
        let stride = 16 * 1024;
        let offset = 123;
        let count = 4 * MAX_SPARSE_EXTENTS;
        let end = leading + (count as u64 + 1) * stride;
        set_len(&file, end).unwrap();
        for n in 1..=count {
            let at = leading + n as u64 * stride;
            file.write_all_at(&[0x5a], at).unwrap();
        }
        // Report a fixed 4 KiB data span around each write. Filesystems
        // differ in allocation units and when they expose holes. Read the
        // actual file below so a plan that missed a write fails on bytes.
        let scan = |stop, limit| {
            let mut probes = 0;
            let result = collect_data_extents_with(
                &file,
                offset,
                stop,
                limit,
                &mut (0..0),
                |_, pos, kind| {
                    let pos = pos.max(leading + stride);
                    let block = pos - pos % stride;
                    match kind {
                        libc::SEEK_DATA => {
                            probes += 1;
                            Ok(if pos < block + 4096 {
                                pos
                            } else {
                                block + stride
                            })
                        }
                        libc::SEEK_HOLE => Ok(block + 4096),
                        _ => unreachable!(),
                    }
                },
            )
            .unwrap();
            assert!(
                probes <= 2 * limit + 1,
                "{probes} data probes with a budget of {limit}"
            );
            result
        };
        let mut previous = 0;
        for n in [
            MAX_SPARSE_EXTENTS - 1,
            MAX_SPARSE_EXTENTS,
            MAX_SPARSE_EXTENTS + 1,
            MAX_SPARSE_EXTENTS + 2,
            count,
        ] {
            let stop = leading + n as u64 * stride + stride / 2;
            let scan = scan(stop, MAX_SPARSE_EXTENTS);
            let ExtentScan::Sparse(spans) = scan else {
                panic!("lost the known holes for {n} data blocks");
            };
            assert!(spans.len() <= MAX_SPARSE_EXTENTS);
            assert!(spans.windows(2).all(|p| p[0].1 <= p[1].0));
            assert!(spans
                .iter()
                .all(|&(a, b)| offset <= a && a < b && b <= stop));
            for i in 1..=n {
                let at = leading + i as u64 * stride;
                assert!(spans.iter().any(|&(a, b)| (a..b).contains(&at)));
            }
            let bytes = spans.iter().map(|(a, b)| b - a).sum::<u64>();
            if n == count {
                // Even at four times the limit, the original gaps in
                // the exactly mapped prefix can all be preserved.
                assert!(stop - offset - bytes >= (MAX_SPARSE_EXTENTS - 1) as u64 * (stride - 4096));
                continue;
            }
            assert!(bytes < stop / 2);
            if n <= MAX_SPARSE_EXTENTS {
                assert_eq!(spans.len(), n);
            }
            if previous > 0 {
                assert!(bytes <= previous + 3 * stride);
            }
            previous = bytes;
        }
        // Tight budgets force some probes to skip over several blocks.
        // Reading the returned spans must still reproduce every byte.
        let stop = leading + 18 * stride + 1;
        let mut expected = vec![0; (stop - offset) as usize];
        file.read_exact_at(&mut expected, offset).unwrap();
        for limit in [1, 2, 3, 5, 7] {
            let ExtentScan::Sparse(spans) = scan(stop, limit) else {
                panic!("lost the leading hole with a budget of {limit}");
            };
            assert!(spans.len() <= limit);
            let mut actual = vec![0; expected.len()];
            for (start, end) in spans {
                let slice = (start - offset) as usize..(end - offset) as usize;
                file.read_exact_at(&mut actual[slice], start).unwrap();
            }
            assert!(
                actual == expected,
                "different contents with a budget of {limit}"
            );
        }
    }

    #[test]
    fn joining_data_spans_keeps_the_largest_gaps_and_all_data() {
        let mut touching = vec![(0, 4), (4, 6), (10, 12)];
        join_short_gaps(&mut touching, 2);
        assert_eq!(touching, [(0, 6), (10, 12)]);

        let original = [(3, 6), (7, 8), (108, 113), (115, 118), (128, 137)];
        for (limit, want) in [
            (1, vec![(3, 137)]),
            (2, vec![(3, 8), (108, 137)]),
            (3, vec![(3, 8), (108, 118), (128, 137)]),
            (4, vec![(3, 8), (108, 113), (115, 118), (128, 137)]),
        ] {
            let mut extents = original.to_vec();
            join_short_gaps(&mut extents, limit);
            assert_eq!(extents, want);
        }
    }
    #[test]
    fn extent_unsupported_recognizes_platform_errnos() {
        for errno in [
            libc::EINVAL,
            libc::ENOTSUP,
            libc::EOPNOTSUPP,
            libc::ENOSYS,
            libc::ENOTTY,
        ] {
            assert!(
                extent_unsupported(&io::Error::from_raw_os_error(errno)),
                "errno {errno}"
            );
        }
        for errno in [libc::ENXIO, libc::EIO, libc::EBADF] {
            assert!(
                !extent_unsupported(&io::Error::from_raw_os_error(errno)),
                "errno {errno}"
            );
        }
    }

    #[test]
    fn dense_files_and_cached_data_extents_leave_the_seek_position_untouched() {
        use std::io::{Seek, SeekFrom};
        let directory = crate::test_support::tempdir().unwrap();
        // Avoid compressing the dense fixture down to a single block.
        let mut data = vec![0; 64 << 10];
        blake3::Hasher::new().finalize_xof().fill(&mut data);
        for sparse in [false, true] {
            let path = directory.path().join(sparse.to_string());
            std::fs::write(&path, &data).unwrap();
            let mut file = File::options().read(true).write(true).open(path).unwrap();
            if sparse {
                file.set_len(8 << 20).unwrap();
            }
            file.sync_all().unwrap();
            let metadata = file.metadata().unwrap();
            let fully_allocated = metadata.blocks() * 512 >= metadata.len();
            let mut extents = SourceExtents::default();
            file.seek(SeekFrom::Start(123)).unwrap();
            assert_eq!(extents.scan(&file, 0, 8192).unwrap(), ExtentScan::Dense);
            if fully_allocated {
                assert_eq!(file.stream_position().unwrap(), 123);
            }
            if sparse && reliable_extent_map(&file, &metadata) {
                // A short request discovers the whole data extent.
                assert!(extents.data.end >= 16384);
            }
            // Compression can trigger an initial probe even for the dense fixture.
            file.seek(SeekFrom::Start(123)).unwrap();
            assert_eq!(extents.scan(&file, 8192, 16384).unwrap(), ExtentScan::Dense);
            assert_eq!(file.stream_position().unwrap(), 123);
        }
    }

    #[test]
    fn collect_data_extents_finds_holes_dirty_data_and_rejects_truncation() {
        let directory = crate::test_support::tempdir().unwrap();
        let path = directory.path().join("sparse");
        let file = File::options()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let len = 4 * 1024 * 1024u64;
        set_len(&file, len).unwrap();
        // Pure trailing hole after set_len.
        assert_eq!(
            collect_data_extents(&file, 0, len, MAX_SPARSE_EXTENTS, &mut (0..0)).unwrap(),
            ExtentScan::Sparse(Vec::new())
        );
        // Unaligned sub-range inside a hole.
        assert_eq!(
            collect_data_extents(&file, 123, 200_000, MAX_SPARSE_EXTENTS, &mut (0..0)).unwrap(),
            ExtentScan::Sparse(Vec::new())
        );
        // Short read below MIN_SPARSE_PROBE_BYTES skips probing.
        assert_eq!(
            collect_data_extents(
                &file,
                0,
                MIN_SPARSE_PROBE_BYTES - 1,
                MAX_SPARSE_EXTENTS,
                &mut (0..0)
            )
            .unwrap(),
            ExtentScan::Dense
        );
        // Reading past EOF fails with UnexpectedEof instead of fabricating zeros.
        assert_eq!(
            collect_data_extents(
                &file,
                len - 4096,
                len + 4096,
                MAX_SPARSE_EXTENTS,
                &mut (0..0)
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::UnexpectedEof
        );
        // Dirty (unsynced) non-zero write must be reported as data, never a hole.
        file.write_all_at(&[0x42; 65_536], 1024 * 1024).unwrap();
        if !reliable_extent_map(&file, &file.metadata().unwrap()) {
            // An ext filesystem without extents can miss it until it is written out.
            file.sync_all().unwrap();
        }
        let scan = collect_data_extents(&file, 0, len, MAX_SPARSE_EXTENTS, &mut (0..0)).unwrap();
        let ExtentScan::Sparse(extents) = scan else {
            panic!("expected sparse scan, got {scan:?}");
        };
        assert!(!extents.is_empty());
        assert!(extents
            .iter()
            .any(|&(s, e)| s <= 1024 * 1024 && e >= 1024 * 1024 + 65_536));
        // A zero span budget still requires a dense read.
        assert_eq!(
            collect_data_extents(&file, 0, len, 0, &mut (0..0)).unwrap(),
            ExtentScan::Dense
        );
        // Truncating past the single data extent fails with UnexpectedEof.
        assert_eq!(
            collect_data_extents(&file, 0, len + 8192, MAX_SPARSE_EXTENTS, &mut (0..0))
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
        // A dense file takes the fast Dense path.
        let dense_path = directory.path().join("dense");
        std::fs::write(&dense_path, vec![0x7f; 256 * 1024]).unwrap();
        let dense = File::open(&dense_path).unwrap();
        assert_eq!(
            collect_data_extents(&dense, 0, 256 * 1024, MAX_SPARSE_EXTENTS, &mut (0..0)).unwrap(),
            ExtentScan::Dense
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn repeated_xfs_gaps_change_one_operation_at_a_time() {
        let c = ZERO_CHUNK_BYTES as u64;
        let allocations = |len| {
            let mut remainder = XFS_TRANSITION / 2;
            (0..256)
                .filter(|_| !xfs_write_zeros(len, &mut remainder))
                .count()
        };
        for size in [0, c - 1, c, c + 1] {
            assert_eq!(allocations(size), 0);
        }
        for size in [4 * c - 1, 4 * c, 4 * c + 1, u64::MAX] {
            assert_eq!(allocations(size), 256);
        }
        for n in 0..=256 {
            let size = c + n * XFS_TRANSITION / 256;
            assert_eq!(allocations(size), n as usize);
        }
    }

    #[test]
    fn dense_gap_writes_preserve_neighbors_at_zero_write_boundaries() {
        let directory = crate::test_support::tempdir().unwrap();
        let file = File::options()
            .create_new(true)
            .read(true)
            .write(true)
            .open(directory.path().join("gaps"))
            .unwrap();
        let mut writer = HoleWrite::dense(&file).writer(&file);
        for size in [
            ZEROS.len() - 1,
            ZEROS.len(),
            ZEROS.len() + 1,
            4 * ZEROS.len() - 1,
            4 * ZEROS.len(),
            4 * ZEROS.len() + 1,
        ] {
            for start in [0, 7, 4096] {
                let mut expected = vec![0x5a; start + size + 8];
                set_len(&file, 0).unwrap();
                file.write_all_at(&expected, 0).unwrap();
                writer.gap(start as u64, size as u64).unwrap();
                expected[start..start + size].fill(0);
                assert!(std::fs::read(directory.path().join("gaps")).unwrap() == expected);

                set_len(&file, start as u64).unwrap();
                writer.gap(start as u64, size as u64).unwrap();
                expected.truncate(start + size);
                assert!(std::fs::read(directory.path().join("gaps")).unwrap() == expected);
            }
        }
    }

    #[test]
    fn write_hole_at_clears_existing_data_and_preserves_neighbors_for_both_modes() {
        use std::os::unix::fs::MetadataExt;
        let directory = crate::test_support::tempdir().unwrap();
        for sparse_mode in [false, true] {
            for (offset, hole_len) in [(0u64, 128 * 1024u64), (23, 192 * 1024 + 71), (17, 500)] {
                let path = directory
                    .path()
                    .join(format!("overwrite-{sparse_mode}-{offset}-{hole_len}"));
                let mut expected = vec![0x5au8; 256 * 1024];
                let file = File::options()
                    .create_new(true)
                    .read(true)
                    .write(true)
                    .open(&path)
                    .unwrap();
                file.write_all_at(&expected, 0).unwrap();
                write_hole_at(
                    &file,
                    offset,
                    hole_len,
                    if sparse_mode {
                        HoleWrite::Punch
                    } else {
                        HoleWrite::dense(&file)
                    },
                )
                .unwrap();
                expected[offset as usize..(offset + hole_len) as usize].fill(0);
                assert_eq!(
                    std::fs::read(&path).unwrap(),
                    expected,
                    "sparse={sparse_mode} offset={offset} len={hole_len}"
                );
            }

            // Extending a shorter file with a hole sets exact EOF and zeros.
            let extend_path = directory.path().join(format!("extend-{sparse_mode}"));
            let file = File::options()
                .create_new(true)
                .read(true)
                .write(true)
                .open(&extend_path)
                .unwrap();
            file.write_all_at(b"head", 0).unwrap();
            write_hole_at(
                &file,
                4,
                2 * 1024 * 1024,
                if sparse_mode {
                    HoleWrite::Punch
                } else {
                    HoleWrite::dense(&file)
                },
            )
            .unwrap();
            file.sync_all().unwrap();
            let meta = file.metadata().unwrap();
            assert_eq!(meta.len(), 2 * 1024 * 1024 + 4);
            if sparse_mode {
                assert!(meta.blocks() * 512 < meta.len() / 4);
            }
            let content = std::fs::read(&extend_path).unwrap();
            assert_eq!(&content[..4], b"head");
            assert!(content[4..].iter().all(|&b| b == 0));
        }

        // A failed hole punch on a read-only fd is still an error in sparse mode.
        let ro_path = directory.path().join("readonly");
        std::fs::write(&ro_path, vec![1u8; 128 * 1024]).unwrap();
        let ro = File::open(&ro_path).unwrap();
        assert!(write_hole_at(&ro, 0, 128 * 1024, HoleWrite::Punch).is_err());
        assert_eq!(std::fs::read(&ro_path).unwrap(), vec![1u8; 128 * 1024]);
    }
}
