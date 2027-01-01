//! Populate private output before comparing it. A donor is only a hint: all
//! hashes are subsequently read from the private output, never from the donor.
use std::fs::File;
use std::io;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    /// Refuses the clones this thread asks for, as a filesystem that
    /// cannot clone would.
    pub(super) static REFUSE_CLONES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The kernel says that it copied nothing, as some versions do for some
    /// filesystems.
    pub(super) static COPIES_NOTHING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The bytes this thread's last seed copied or cloned.
    pub(super) static SEEDED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(target_os = "linux")]
pub(super) fn try_clone(input: &File, output: &File, len: u64) -> bool {
    #[cfg(debug_assertions)]
    if std::env::var_os("SYQ_TEST_BASIS_CLONE_UNSUPPORTED").is_some() {
        return false;
    }
    #[cfg(test)]
    if REFUSE_CLONES.get() {
        return false;
    }
    crate::local_copy::try_clone(input, output, len)
}

pub(super) fn seed(
    input: &File,
    output: &File,
    len: u64,
    prepare_copy: impl FnOnce() -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    seed_stage(input, output, len, false, None, prepare_copy)
}

pub(super) fn seed_stage(
    input: &File,
    output: &File,
    len: u64,
    dense_stage: bool,
    stop: Option<&super::Stop>,
    prepare_copy: impl FnOnce() -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let metadata = input.metadata()?;
    let len = len.min(metadata.len());
    #[cfg(all(test, target_os = "linux"))]
    SEEDED.set(len);
    if len == 0 {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    if try_clone(input, output, len) {
        return Ok(());
    }
    prepare_copy()?;
    // The donor's next data extent may follow an arbitrarily large hole.
    // Size the private output before APFS sees a write across that gap.
    #[cfg(target_os = "macos")]
    if output.metadata()?.len() < len {
        output.set_len(len)?;
    }
    let probe = crate::sparse::reliable_extent_map(input, &metadata);
    let mut copy = DonorCopy::new(input, output);
    copy.stop = stop.cloned();
    #[cfg(target_os = "linux")]
    if dense_stage {
        copy.pace(super::writeback::Target::on_file(
            output,
            std::os::unix::fs::MetadataExt::dev(&output.metadata()?),
        ));
    }
    #[cfg(not(target_os = "linux"))]
    let _ = dense_stage;
    copy.data(0, len, probe)?;
    #[cfg(target_os = "linux")]
    copy.finish()?;
    Ok(())
}

/// Keep accounting with the copy, so neither holes nor successful NFS
/// offloads get charged as client writes. A fallback can start mid-extent.
pub(super) struct DonorCopy<'a> {
    input: &'a File,
    output: &'a File,
    stop: Option<super::Stop>,
    #[cfg(target_os = "linux")]
    pending: Option<super::writeback::Stream>,
    #[cfg(target_os = "linux")]
    kernel_step: Option<u64>,
    #[cfg(target_os = "linux")]
    defer_until_checked: bool,
    /// Whether the kernel can copy the input, once that is known.
    #[cfg(target_os = "linux")]
    settled: Option<bool>,
}

impl<'a> DonorCopy<'a> {
    pub(super) fn new(input: &'a File, output: &'a File) -> Self {
        Self {
            input,
            output,
            stop: None,
            #[cfg(target_os = "linux")]
            pending: None,
            #[cfg(target_os = "linux")]
            kernel_step: None,
            #[cfg(target_os = "linux")]
            defer_until_checked: false,
            #[cfg(target_os = "linux")]
            settled: None,
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn pace(&mut self, target: Option<super::writeback::Target>) {
        self.kernel_step = target
            .and_then(|t| t.kernel_copy_step(|| super::writeback::nfs_client_copy(self.output)));
        self.pending = target.map(super::writeback::Target::stream);
    }

    #[cfg(target_os = "linux")]
    pub(super) fn defer_until_checked(&mut self) {
        self.defer_until_checked = true;
    }

    #[cfg(target_os = "linux")]
    pub(super) fn after_check(&mut self) -> io::Result<()> {
        if let Some(p) = &mut self.pending {
            p.checkpoint(self.output)?;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(super) fn finish(self) -> io::Result<()> {
        if let Some(mut pending) = self.pending {
            pending.finish(self.output)?;
        }
        Ok(())
    }

    /// Copy the donor's data at its original offsets, keeping holes as holes.
    pub(super) fn data(&mut self, start: u64, end: u64, probe: bool) -> io::Result<()> {
        let input = self.input;
        if !probe {
            return self.buffered(start, end);
        }
        // Whole-file copy_file_range can materialize holes on ext4. Discover data
        // extents first; filesystems without SEEK_DATA use bounded sparse writes.
        let len = end;
        let mut off = start;
        while off < len {
            let data = match crate::sparse::seek_extent(input, off, libc::SEEK_DATA) {
                Ok(data) => data.min(len),
                Err(e) if e.raw_os_error() == Some(libc::ENXIO) => break,
                Err(e) if crate::sparse::extent_unsupported(&e) => return self.buffered(off, len),
                Err(e) => return Err(e),
            };
            if data == len {
                break;
            }
            let end = match crate::sparse::seek_extent(input, data, libc::SEEK_HOLE) {
                Ok(end) => end.min(len),
                // A donor can shrink between extent queries. Missing bytes are
                // obtained from the source after the staged file is compared.
                Err(e) if e.raw_os_error() == Some(libc::ENXIO) => break,
                Err(e) if crate::sparse::extent_unsupported(&e) => return self.buffered(off, len),
                Err(e) => return Err(e),
            };
            if data < off || end <= data {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid donor extent",
                ));
            }
            self.extent(data, end)?;
            off = end;
        }
        Ok(())
    }

    fn check_stop(&self) -> io::Result<()> {
        self.stop.as_ref().map_or(Ok(()), super::Stop::check)
    }

    fn extent(&mut self, start: u64, end: u64) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        let start = self.kernel(start, end)?;
        if start == end {
            return Ok(());
        }
        self.buffered(start, end)
    }

    /// Return the first byte left to copy after any short kernel copies.
    /// The caller decides how to read the rest. A donor may end early,
    /// whereas a new file needs every byte its source promised.
    #[cfg(target_os = "linux")]
    pub(super) fn kernel(&mut self, start: u64, end: u64) -> io::Result<u64> {
        let input = self.input;
        let output = self.output;
        let settle = || crate::local_copy::settle(input, output).is_ok();
        if !*self.settled.get_or_insert_with(settle) {
            return Ok(start);
        }
        let limit = self.kernel_step.unwrap_or(16 << 20);
        let mut pos = start;
        while pos < end {
            self.check_stop()?;
            let mut src = pos as libc::loff_t;
            let mut dst = src;
            #[cfg(test)]
            let limit = if COPIES_NOTHING.get() { 0 } else { limit };
            // SAFETY: both descriptors and explicit offsets remain live; no
            // userspace buffers are passed to the kernel.
            let n = unsafe {
                libc::copy_file_range(
                    input.as_raw_fd(),
                    &mut src,
                    output.as_raw_fd(),
                    &mut dst,
                    (end - pos).min(limit) as usize,
                    0,
                )
            };
            if n > 0 {
                if let Some(p) = self.pending.as_mut().filter(|_| self.kernel_step.is_some()) {
                    p.piece(output, n as u64, self.defer_until_checked)?;
                }
                pos += n as u64;
                continue;
            }
            if n == 0 {
                // The donor ends here, or this kernel or filesystem copied
                // nothing without saying so. Reading tells which. A
                // concurrent truncation must not fail a copy whose source
                // still has all the required bytes.
                break;
            }
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if matches!(
                error.raw_os_error(),
                Some(libc::EXDEV | libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP)
            ) {
                break;
            }
            return Err(error);
        }
        Ok(pos)
    }

    fn buffered(&mut self, mut off: u64, end: u64) -> io::Result<()> {
        let input = self.input;
        let output = self.output;
        let mut buf = vec![0; (end - off).min(4 << 20) as usize];
        while off < end {
            self.check_stop()?;
            let n = (end - off).min(buf.len() as u64) as usize;
            let n = match input.read_at(&mut buf[..n], off) {
                Ok(0) => break,
                Ok(n) => n,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            let plan = crate::sparse::plan(output, &buf[..n], off, false)?;
            #[cfg(target_os = "linux")]
            {
                let bytes = plan.apply_counted(output)?;
                if let Some(p) = &mut self.pending {
                    p.piece(output, bytes, self.defer_until_checked)?;
                }
            }
            #[cfg(not(target_os = "linux"))]
            plan.apply(output)?;
            off += n as u64;
        }
        Ok(())
    }
}

pub(super) fn copy_extent(input: &File, output: &File, start: u64, end: u64) -> io::Result<()> {
    DonorCopy::new(input, output).extent(start, end)
}

/// The same without the kernel's help.
pub(super) fn buffered(input: &File, output: &File, start: u64, end: u64) -> io::Result<()> {
    DonorCopy::new(input, output).buffered(start, end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    #[cfg(target_os = "linux")]
    #[test]
    fn a_checked_copy_can_tell_when_the_kernel_left_bytes_uncopied() {
        let tree = crate::test_support::tempdir().unwrap();
        let input = tree.path().join("input");
        std::fs::write(&input, [0x73; 4096]).unwrap();
        let input = File::open(input).unwrap();
        let output = File::create_new(tree.path().join("output")).unwrap();
        let mut copy = DonorCopy::new(&input, &output);
        // A filesystem can refuse the whole range, or copy to EOF.
        let next = copy.kernel(0, 8192).unwrap();
        assert!(next <= 4096);
        assert_eq!(output.metadata().unwrap().len(), next);
        COPIES_NOTHING.set(true);
        let remaining = copy.kernel(1024, 4096);
        COPIES_NOTHING.set(false);
        assert_eq!(remaining.unwrap(), 1024);
        assert_eq!(output.metadata().unwrap().len(), next);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn checked_donor_keeps_the_current_chunk_until_verification() {
        use crate::fsops::writeback::{Target, INTERVAL};

        let tree = crate::test_support::tempdir().unwrap();
        let input = File::create_new(tree.path().join("input")).unwrap();
        let output = File::create_new(tree.path().join("output")).unwrap();
        let block = [0x73; 4096];
        for offset in (0..INTERVAL).step_by(block.len()) {
            input.write_all_at(&block, offset).unwrap();
        }
        let mut copy = DonorCopy::new(&input, &output);
        copy.pace(Some(Target::Disk));
        copy.defer_until_checked();
        let half = INTERVAL / 2;
        for start in [0, half] {
            copy.data(start, start + half, false).unwrap();
            assert_eq!(copy.pending.as_ref().unwrap().pending_bytes(), start + half);
            let mut last = [0; 4096];
            output
                .read_exact_at(&mut last, start + half - block.len() as u64)
                .unwrap();
            assert_eq!(last, block);
            copy.after_check().unwrap();
            assert_eq!(
                copy.pending.as_ref().unwrap().pending_bytes(),
                (start + half) % INTERVAL
            );
        }
        copy.finish().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn what_the_kernel_does_not_copy_is_read() {
        let tree = crate::test_support::tempdir().unwrap();
        let input = File::create_new(tree.path().join("input")).unwrap();
        let data: Vec<u8> = (0..300_000u32).map(|n| (n % 251) as u8).collect();
        input.write_all_at(&data, 0).unwrap();
        let output = File::create_new(tree.path().join("output")).unwrap();
        COPIES_NOTHING.set(true);
        // It still ends quietly where the donor does.
        DonorCopy::new(&input, &output).extent(0, 400_000).unwrap();
        assert!(std::fs::read(tree.path().join("output")).unwrap() == data);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn buffered_nfs_donor_counts_only_written_bytes() {
        let tree = crate::test_support::tempdir().unwrap();
        let data = [7; 4096];
        let input = File::create_new(tree.path().join("input")).unwrap();
        input.write_all_at(&data, 0).unwrap();
        input.set_len(8192).unwrap();
        let output = File::create_new(tree.path().join("output")).unwrap();
        output.set_len(8192).unwrap();
        let mut copy = DonorCopy::new(&input, &output);
        copy.pace(Some(crate::fsops::writeback::Target::Nfs));
        // Without an extent map, the client copies the first block and
        // leaves the following zero block untouched.
        copy.data(0, 4096, false).unwrap();
        copy.data(4096, 8192, false).unwrap();
        assert_eq!(copy.pending.as_ref().unwrap().pending_bytes(), 4096);
        copy.finish().unwrap();
        let mut result = [0; 8192];
        output.read_exact_at(&mut result, 0).unwrap();
        assert_eq!(&result[..4096], &data);
        assert_eq!(&result[4096..], &[0; 4096]);
    }

    #[test]
    fn donor_truncated_after_extent_discovery_keeps_available_bytes() {
        for copy in [copy_extent, buffered] {
            let tree = crate::test_support::tempdir().unwrap();
            let input = File::options()
                .read(true)
                .write(true)
                .create_new(true)
                .open(tree.path().join("input"))
                .unwrap();
            let output = File::options()
                .read(true)
                .write(true)
                .create_new(true)
                .open(tree.path().join("output"))
                .unwrap();
            input.write_all_at(&[7; 8192], 0).unwrap();
            output.set_len(8192).unwrap();
            // The copy interval was selected while all 8192 bytes existed.
            input.set_len(4096).unwrap();
            copy(&input, &output, 0, 8192).unwrap();
            let mut bytes = [0; 8192];
            output.read_exact_at(&mut bytes, 0).unwrap();
            assert_eq!(&bytes[..4096], &[7; 4096]);
            assert_eq!(&bytes[4096..], &[0; 4096]);
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn seeding_across_a_short_donor_hole_keeps_it_sparse_after_sync() {
        let tree = crate::test_support::tempdir().unwrap();
        let path = tree.path().join("input");
        let input = File::create(&path).unwrap();
        let end = 2 << 20;
        input.set_len(end + 4).unwrap();
        input.write_all_at(b"head", 0).unwrap();
        input.write_all_at(b"tail", end).unwrap();
        input.sync_all().unwrap();
        let output = File::create(tree.path().join("output")).unwrap();
        seed(&File::open(&path).unwrap(), &output, end + 4, || Ok(())).unwrap();
        output.sync_all().unwrap();
        assert!(output.metadata().unwrap().blocks() * 512 < end / 4);
        assert!(std::fs::read(tree.path().join("output")).unwrap() == std::fs::read(path).unwrap());
    }

    #[test]
    fn seed_preserves_holes_and_is_independent_of_donor_writes() {
        let tree = crate::test_support::tempdir().unwrap();
        let input = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(tree.path().join("input"))
            .unwrap();
        let output = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(tree.path().join("output"))
            .unwrap();
        let len = 64 << 20;
        input.set_len(len).unwrap();
        input.write_all_at(b"start", 0).unwrap();
        input.write_all_at(b"end", len - 3).unwrap();
        seed(&input, &output, len, || Ok(())).unwrap();
        output.set_len(len).unwrap();
        input.write_all_at(b"other", 0).unwrap();
        let mut bytes = [0; 5];
        output.read_exact_at(&mut bytes, 0).unwrap();
        assert_eq!(&bytes, b"start");
        output.read_exact_at(&mut bytes, len - 5).unwrap();
        assert_eq!(&bytes, b"\0\0end");
        if input.metadata().unwrap().blocks() * 512 < len / 2 {
            assert!(output.metadata().unwrap().blocks() * 512 < len / 2);
        }
    }
}
