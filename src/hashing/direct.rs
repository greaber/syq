//! Read cold blocks without populating the page cache. Warm files use their
//! cached pages and filesystems without advertised direct I/O use normal reads.
use anyhow::{ensure, Context, Result};
use std::fs::{File, OpenOptions};
use std::os::{
    fd::AsRawFd,
    unix::fs::{MetadataExt, OpenOptionsExt},
};

pub(super) fn cold_input(file: &File, size: u64) -> Result<Option<File>> {
    if size < 64 << 20 || crate::sys::direct_io_supported(file) != Some(true) {
        return Ok(None);
    }
    // Ask about one aligned page midway through the file. The mapping is
    // never accessed: a concurrent truncation cannot fault the process.
    let offset = (size / 2) & !0xffff;
    let mut resident = 0u8;
    let cold = unsafe {
        let page = libc::mmap(
            std::ptr::null_mut(),
            1,
            libc::PROT_NONE,
            libc::MAP_PRIVATE,
            file.as_raw_fd(),
            offset as libc::off_t,
        );
        if page == libc::MAP_FAILED {
            return Ok(None);
        }
        let status = libc::mincore(page, 1, &mut resident);
        libc::munmap(page, 1);
        status == 0 && resident & 1 == 0
    };
    if !cold {
        return Ok(None);
    }
    // A separate open description leaves the registered source's flags intact.
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let input = match OpenOptions::new()
        .read(true)
        .custom_flags(
            libc::O_DIRECT | libc::O_NONBLOCK | libc::O_NOCTTY | (flags & libc::O_NOATIME),
        )
        .open(crate::sys::proc_fd_path(file))
    {
        Ok(input) => input,
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::EOPNOTSUPP | libc::EINVAL | libc::ENOENT | libc::EACCES | libc::EPERM)
            ) =>
        {
            return Ok(None)
        }
        Err(e) => return Err(e).context("open direct comparison reader"),
    };
    let a = file.metadata()?;
    let b = input.metadata()?;
    ensure!(
        (a.dev(), a.ino()) == (b.dev(), b.ino()),
        "direct source identity differs"
    );
    Ok(Some(input))
}

/// A shared anonymous mapping is page aligned and remains valid during a
/// concurrent fork while the kernel fills it using direct I/O.
pub(super) struct Buffer {
    data: std::ptr::NonNull<u8>,
    len: usize,
}
impl Buffer {
    pub(super) fn new(len: usize) -> Result<Self> {
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if p == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(Self {
            data: std::ptr::NonNull::new(p.cast()).context("null direct I/O buffer")?,
            len,
        })
    }
    pub(super) fn as_mut(&mut self) -> &mut [u8] {
        // The zero-initialized mapping is owned exclusively for this borrow.
        unsafe { std::slice::from_raw_parts_mut(self.data.as_ptr(), self.len) }
    }
}
impl Drop for Buffer {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.data.as_ptr().cast(), self.len);
        }
    }
}
