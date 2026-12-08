//! A copy's source helpers share only a pacing counter, never payload buffers.
//! The unnamed file is handed out through the existing authenticated descriptor
//! broker. It lives only until the last helper releases its mapping.
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, AtomicU64};

const MAGIC: u64 = 0x5359514257303031;
#[repr(C, align(64))]
struct Layout {
    magic: u64,
    rate: u64,
    next: AtomicU64,
    closed: AtomicBool,
}

pub(super) struct Shared {
    address: NonNull<Layout>,
}
// All mutable shared fields are native, aligned, lock-free atomics on syq's
// supported 64-bit platforms. The mapping stays valid for this object's life.
unsafe impl Send for Shared {}
unsafe impl Sync for Shared {}

impl Shared {
    pub(super) fn create(rate: u64) -> io::Result<(Self, File)> {
        Self::create_in(anonymous_file()?, rate)
    }

    pub(super) fn create_in(file: File, rate: u64) -> io::Result<(Self, File)> {
        file.set_len(size_of::<Layout>() as u64)?;
        let mapping = Self::map(&file)?;
        unsafe {
            mapping.address.as_ptr().write(Layout {
                magic: MAGIC,
                rate,
                next: AtomicU64::new(0),
                closed: AtomicBool::new(false),
            });
        }
        Ok((mapping, file))
    }

    pub(super) fn open(file: &File) -> io::Result<Self> {
        if file.metadata()?.len() != size_of::<Layout>() as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid bandwidth budget size",
            ));
        }
        let mapping = Self::map(file)?;
        if mapping.layout().magic != MAGIC || mapping.layout().rate == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid bandwidth budget header",
            ));
        }
        Ok(mapping)
    }

    fn map(file: &File) -> io::Result<Self> {
        let address = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size_of::<Layout>(),
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if address == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            address: NonNull::new(address.cast()).expect("mmap returned null"),
        })
    }
    fn layout(&self) -> &Layout {
        unsafe { self.address.as_ref() }
    }
    pub(super) fn rate(&self) -> u64 {
        self.layout().rate
    }
    pub(super) fn next(&self) -> &AtomicU64 {
        &self.layout().next
    }
    pub(super) fn closed(&self) -> &AtomicBool {
        &self.layout().closed
    }
}
/// An unnamed file for the counter. On Linux it is a memory file, which needs
/// no filesystem access, so a restricted source confined by Landlock can
/// still create it. Where `memfd_create` is missing (before Linux 3.17) or a
/// service's syscall filter refuses it, an unlinked temporary file serves
/// instead; a kernel with Landlock always has `memfd_create`.
#[cfg(target_os = "linux")]
pub(super) fn anonymous_file() -> io::Result<File> {
    or_temporary_file(memory_file())
}

#[cfg(target_os = "linux")]
fn memory_file() -> io::Result<File> {
    use std::os::fd::FromRawFd;
    let fd = unsafe { libc::memfd_create(c"syq-bandwidth".as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: memfd_create returned a new descriptor that nothing else owns.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// `memory`, or an unlinked temporary file when it could not be created.
#[cfg(target_os = "linux")]
fn or_temporary_file(memory: io::Result<File>) -> io::Result<File> {
    memory.or_else(|_| tempfile::tempfile())
}

#[cfg(not(target_os = "linux"))]
fn anonymous_file() -> io::Result<File> {
    tempfile::tempfile()
}

impl Drop for Shared {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.address.as_ptr().cast(), size_of::<Layout>());
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// A kernel without `memfd_create`, or a filter that refuses it, still
    /// gets a working counter.
    #[test]
    fn the_counter_falls_back_to_a_temporary_file_without_memfd_create() {
        let refused = Err(io::Error::from_raw_os_error(libc::ENOSYS));
        let (created, file) = Shared::create_in(or_temporary_file(refused).unwrap(), 7).unwrap();
        let opened = Shared::open(&file).unwrap();
        assert_eq!(opened.rate(), 7);
        created
            .next()
            .store(3, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(opened.next().load(std::sync::atomic::Ordering::Relaxed), 3);
        let (ordinary, _) = Shared::create(5).unwrap();
        assert_eq!(ordinary.rate(), 5);
    }
}
