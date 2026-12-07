//! Sparse writes preserve bytes, not an exact source extent layout. Callers
//! establish the final length separately: skipping trailing zeros cannot grow it.
use std::{fs::File, io, os::fd::AsRawFd, os::unix::fs::FileExt};

/// Smallest read length worth probing with `SEEK_DATA`/`SEEK_HOLE`.
pub(crate) const MIN_SPARSE_PROBE_BYTES: u64 = 4096;
/// Cap per-range extent fragmentation so alternating tiny holes fall back to
/// one dense read rather than hundreds of `lseek`/`pread` calls.
pub(crate) const MAX_SPARSE_EXTENTS: usize = 256;

const ZERO_CHUNK_BYTES: usize = 64 * 1024;
static ZEROS: [u8; ZERO_CHUNK_BYTES] = [0u8; ZERO_CHUNK_BYTES];

/// Result of probing `[off, end)` from `off` with `SEEK_DATA`/`SEEK_HOLE`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Extent {
    /// `[off, next)` is an explicit filesystem hole.
    Hole(u64),
    /// `[off, next)` holds allocated data.
    Data(u64),
    /// The filesystem does not support `SEEK_DATA`/`SEEK_HOLE`.
    Unsupported,
}

/// Summary of the allocated extents inside one requested read interval.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum ExtentScan {
    /// Read the interval densely (no holes, tiny savings, or too fragmented).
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
        Some(libc::EINVAL | libc::ENOTSUP | libc::EOPNOTSUPP | libc::ENOSYS)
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

/// Probe the extent starting at `off` within `[off, end)`. Returns
/// `UnexpectedEof` when `SEEK_DATA` reports `ENXIO` and the file is shorter
/// than `end`, so truncated reads are never mistaken for trailing holes.
pub(crate) fn probe_extent(file: &File, off: u64, end: u64) -> io::Result<Extent> {
    debug_assert!(off < end);
    match seek_extent(file, off, libc::SEEK_DATA) {
        Ok(data) if data > off => Ok(Extent::Hole(data.min(end))),
        Ok(data) if data == off => match seek_extent(file, off, libc::SEEK_HOLE) {
            Ok(hole) if hole > off => Ok(Extent::Data(hole.min(end))),
            Ok(_) => Ok(Extent::Unsupported),
            Err(error) if error.raw_os_error() == Some(libc::ENXIO) => Ok(Extent::Unsupported),
            Err(error) if extent_unsupported(&error) => Ok(Extent::Unsupported),
            Err(error) => Err(error),
        },
        Ok(_) => Ok(Extent::Unsupported),
        Err(error) if error.raw_os_error() == Some(libc::ENXIO) => {
            if file.metadata()?.len() < end {
                Err(io::Error::from(io::ErrorKind::UnexpectedEof))
            } else {
                Ok(Extent::Hole(end))
            }
        }
        Err(error) if extent_unsupported(&error) => Ok(Extent::Unsupported),
        Err(error) => Err(error),
    }
}

/// Discover allocated data extents inside `[off, end)` using `SEEK_DATA` and
/// `SEEK_HOLE`. Returns `UnexpectedEof` when a trailing `ENXIO` indicates the
/// file is shorter than `end`.
pub(crate) fn collect_data_extents(
    file: &File,
    off: u64,
    end: u64,
    max_extents: usize,
) -> io::Result<ExtentScan> {
    if end <= off || end - off < MIN_SPARSE_PROBE_BYTES {
        return Ok(ExtentScan::Dense);
    }
    let first_data = match seek_extent(file, off, libc::SEEK_DATA) {
        Ok(data) if data < off => return Ok(ExtentScan::Dense),
        Ok(data) if data >= end => return Ok(ExtentScan::Sparse(Vec::new())),
        Ok(data) => data,
        Err(error) if error.raw_os_error() == Some(libc::ENXIO) => {
            return if file.metadata()?.len() < end {
                Err(io::Error::from(io::ErrorKind::UnexpectedEof))
            } else {
                Ok(ExtentScan::Sparse(Vec::new()))
            };
        }
        Err(error) if extent_unsupported(&error) => return Ok(ExtentScan::Unsupported),
        Err(error) => return Err(error),
    };
    let first_hole = match seek_extent(file, first_data, libc::SEEK_HOLE) {
        Ok(hole) if hole <= first_data => return Ok(ExtentScan::Dense),
        Ok(hole) if first_data == off && hole >= end => return Ok(ExtentScan::Dense),
        Ok(hole) => hole.min(end),
        Err(error) if error.raw_os_error() == Some(libc::ENXIO) => return Ok(ExtentScan::Dense),
        Err(error) if extent_unsupported(&error) => return Ok(ExtentScan::Unsupported),
        Err(error) => return Err(error),
    };
    if max_extents == 0 {
        return Ok(ExtentScan::Dense);
    }
    let mut extents = vec![(first_data, first_hole)];
    let mut total_data = first_hole - first_data;
    let mut pos = first_hole;
    while pos < end {
        let data = match seek_extent(file, pos, libc::SEEK_DATA) {
            Ok(data) if data < pos => return Ok(ExtentScan::Dense),
            Ok(data) if data >= end => break,
            Ok(data) => data,
            Err(error) if error.raw_os_error() == Some(libc::ENXIO) => {
                if file.metadata()?.len() < end {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                }
                break;
            }
            Err(error) if extent_unsupported(&error) => return Ok(ExtentScan::Unsupported),
            Err(error) => return Err(error),
        };
        if extents.len() >= max_extents {
            return Ok(ExtentScan::Dense);
        }
        let hole = match seek_extent(file, data, libc::SEEK_HOLE) {
            Ok(hole) if hole <= data => return Ok(ExtentScan::Dense),
            Ok(hole) => hole.min(end),
            Err(error) if error.raw_os_error() == Some(libc::ENXIO) => {
                return Ok(ExtentScan::Dense)
            }
            Err(error) if extent_unsupported(&error) => return Ok(ExtentScan::Unsupported),
            Err(error) => return Err(error),
        };
        extents.push((data, hole));
        total_data += hole - data;
        pos = hole;
    }
    let len = end - off;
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

fn zero_range_at(file: &File, offset: u64, len: u64) -> io::Result<()> {
    if len == 0 {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        let off = i64::try_from(offset).map_err(|_| io::Error::from_raw_os_error(libc::EFBIG))?;
        let length = i64::try_from(len).map_err(|_| io::Error::from_raw_os_error(libc::EFBIG))?;
        loop {
            // SAFETY: live descriptor and checked non-negative bounds.
            let result = unsafe {
                libc::fallocate(
                    file.as_raw_fd(),
                    libc::FALLOC_FL_ZERO_RANGE | libc::FALLOC_FL_KEEP_SIZE,
                    off,
                    length,
                )
            };
            if result == 0 {
                return Ok(());
            }
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if extent_unsupported(&error) {
                break;
            }
            return Err(error);
        }
    }
    write_zeros_at(file, offset, len)
}

/// Materialize a logical zero range `[offset, offset + len)` without allocating
/// a full zero buffer.
///
/// With `sparse == true`, aligned interior blocks are punched out (clearing any
/// pre-existing non-zero bytes and freeing disk space) while unaligned edges
/// are explicitly zeroed. With `sparse == false`, already-unallocated/unwritten
/// hole extents are left untouched (preserving `fallocate` reservations), while
/// any allocated extent (such as existing non-zero bytes under `--in-place=update`)
/// is cleared with `FALLOC_FL_ZERO_RANGE` or positioned zero writes.
pub(crate) fn write_hole_at(file: &File, offset: u64, len: u64, sparse: bool) -> io::Result<()> {
    let end = offset
        .checked_add(len)
        .filter(|end| *end <= i64::MAX as u64)
        .ok_or_else(|| io::Error::from_raw_os_error(libc::EFBIG))?;
    if len == 0 {
        return Ok(());
    }
    if sparse {
        if end > file.metadata()?.len() {
            // Extend with pwrite rather than set_len so concurrent range writes
            // cannot shrink the file back to a smaller offset.
            file.write_all_at(&[0], end - 1)?;
        }
        let block = block_size(file)?;
        let aligned_start = offset
            .checked_next_multiple_of(block)
            .unwrap_or(end)
            .min(end);
        let aligned_end = end - (end % block);
        if aligned_end <= aligned_start {
            return write_zeros_at(file, offset, len);
        }
        if aligned_start > offset {
            write_zeros_at(file, offset, aligned_start - offset)?;
        }
        punch(file, aligned_start, aligned_end - aligned_start)?;
        if end > aligned_end {
            write_zeros_at(file, aligned_end, end - aligned_end)?;
        }
        return Ok(());
    }
    let mut pos = offset;
    while pos < end {
        match probe_extent(file, pos, end) {
            Ok(Extent::Hole(next)) => pos = next,
            Ok(Extent::Data(next)) => {
                zero_range_at(file, pos, next - pos)?;
                pos = next;
            }
            Ok(Extent::Unsupported) => return write_zeros_at(file, pos, end - pos),
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                // `[pos, file_len)` is already a hole; grow EOF atomically.
                file.write_all_at(&[0], end - 1)?;
                return Ok(());
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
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
            && data[cursor..cursor + len].iter().all(|byte| *byte == 0);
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
            if (clear_existing && len as u64 != block)
                || data[cursor..cursor + len].iter().any(|byte| *byte != 0)
            {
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
    /// Make the planned requests, in order.
    pub(crate) fn apply(&self, file: &File) -> io::Result<()> {
        // Establish EOF before writes on APFS. Explicitly punch even fresh
        // zero ranges: merely skipping writes can leave delayed zero
        // allocations.
        #[cfg(target_os = "macos")]
        {
            let end = self.offset + self.data.len() as u64;
            if end > file.metadata()?.len() {
                set_len(file, end)?;
            }
        }
        for request in &self.requests {
            match request {
                Request::Write(range) => {
                    file.write_all_at(&self.data[range.clone()], self.offset + range.start as u64)?
                }
                Request::Punch(range) => {
                    punch(file, self.offset + range.start as u64, range.len() as u64)?
                }
            }
        }
        Ok(())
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

fn punch(file: &File, offset: u64, len: u64) -> io::Result<()> {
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
        let error = io::Error::last_os_error();
        Err(io::Error::new(
            error.kind(),
            format!("sparse hole creation failed at {offset} for {len} bytes: {error}"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn a_failed_hole_punch_is_an_error() {
        let directory = crate::test_support::tempdir().unwrap();
        let path = directory.path().join("file");
        std::fs::write(&path, vec![1; 128 * 1024]).unwrap();
        let file = File::open(&path).unwrap();
        assert!(write_at(&file, &[0; 128 * 1024], 0, true).is_err());
        assert_eq!(std::fs::read(path).unwrap(), vec![1; 128 * 1024]);
    }

    #[test]
    fn extent_unsupported_recognizes_platform_errnos() {
        for errno in [libc::EINVAL, libc::ENOTSUP, libc::EOPNOTSUPP, libc::ENOSYS] {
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
            collect_data_extents(&file, 0, len, MAX_SPARSE_EXTENTS).unwrap(),
            ExtentScan::Sparse(Vec::new())
        );
        // Unaligned sub-range inside a hole.
        assert_eq!(
            collect_data_extents(&file, 123, 200_000, MAX_SPARSE_EXTENTS).unwrap(),
            ExtentScan::Sparse(Vec::new())
        );
        // Short read below MIN_SPARSE_PROBE_BYTES skips probing.
        assert_eq!(
            collect_data_extents(&file, 0, MIN_SPARSE_PROBE_BYTES - 1, MAX_SPARSE_EXTENTS).unwrap(),
            ExtentScan::Dense
        );
        // Reading past EOF fails with UnexpectedEof instead of fabricating zeros.
        assert_eq!(
            collect_data_extents(&file, len - 4096, len + 4096, MAX_SPARSE_EXTENTS)
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
        // Dirty (unsynced) non-zero write must be reported as data, never a hole.
        file.write_all_at(&[0x42; 65_536], 1024 * 1024).unwrap();
        let scan = collect_data_extents(&file, 0, len, MAX_SPARSE_EXTENTS).unwrap();
        let ExtentScan::Sparse(extents) = scan else {
            panic!("expected sparse scan, got {scan:?}");
        };
        assert!(!extents.is_empty());
        assert!(extents
            .iter()
            .any(|&(s, e)| s <= 1024 * 1024 && e >= 1024 * 1024 + 65_536));
        // Exceeding max_extents falls back cleanly to dense read.
        assert_eq!(
            collect_data_extents(&file, 0, len, 0).unwrap(),
            ExtentScan::Dense
        );
        // Truncating past the single data extent fails with UnexpectedEof.
        assert_eq!(
            collect_data_extents(&file, 0, len + 8192, MAX_SPARSE_EXTENTS)
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
        // A dense file takes the fast Dense path.
        let dense_path = directory.path().join("dense");
        std::fs::write(&dense_path, vec![0x7f; 256 * 1024]).unwrap();
        let dense = File::open(&dense_path).unwrap();
        assert_eq!(
            collect_data_extents(&dense, 0, 256 * 1024, MAX_SPARSE_EXTENTS).unwrap(),
            ExtentScan::Dense
        );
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
                write_hole_at(&file, offset, hole_len, sparse_mode).unwrap();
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
            write_hole_at(&file, 4, 2 * 1024 * 1024, sparse_mode).unwrap();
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
        assert!(write_hole_at(&ro, 0, 128 * 1024, true).is_err());
        assert_eq!(std::fs::read(&ro_path).unwrap(), vec![1u8; 128 * 1024]);
    }
}
