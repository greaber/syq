//! An invoking process's mapping or ignore input. Approval parsing checks
//! only the number. Only the executing process may inspect or read the fd.
use anyhow::{bail, ensure, Context, Result};
use std::fs::File;
use std::io::Read;
use std::os::fd::{FromRawFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

static STDIN_CLOSED: AtomicBool = AtomicBool::new(false);
static STDOUT_CLOSED: AtomicBool = AtomicBool::new(false);

// Rust replaces closed standard descriptors with /dev/null before main.
// For explicit -fd inputs that can turn missing ignore rules into permission
// to prune. Remember which streams were absent, without rejecting an actual
// redirection to /dev/null or changing ordinary commands' stdio handling.
#[used]
#[cfg_attr(target_os = "linux", unsafe(link_section = ".init_array"))]
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__DATA,__mod_init_func,mod_init_funcs")
)]
static CHECK_STDIO: extern "C" fn() = {
    // SAFETY: this initializer has the platform's C constructor ABI. It runs
    // before Rust startup and uses only fcntl and statically initialized atomics.
    extern "C" fn check() {
        STDIN_CLOSED.store(unsafe { libc::fcntl(0, libc::F_GETFD) } < 0, Relaxed);
        STDOUT_CLOSED.store(unsafe { libc::fcntl(1, libc::F_GETFD) } < 0, Relaxed);
    }
    check
};

/// Version selection execs another build before interpreting its arguments.
/// Do not pass off a runtime replacement as a stream opened by the caller.
pub(crate) fn preserve_closed_stdio_on_exec() -> std::io::Result<()> {
    for (fd, closed) in [(0, &STDIN_CLOSED), (1, &STDOUT_CLOSED)] {
        if closed.load(Relaxed) {
            InputFd(fd).inherit(false)?;
        }
    }
    Ok(())
}

fn ensure_inherited(fd: RawFd) -> Result<()> {
    match fd {
        0 => ensure!(!STDIN_CLOSED.load(Relaxed), "stdin is not open"),
        1 => ensure!(!STDOUT_CLOSED.load(Relaxed), "stdout is not open"),
        _ => {}
    }
    Ok(())
}

/// Check caller-owned channels before a handoff can inherit replacement fds.
/// Mapping and ignore inputs also have callers outside the copy commands.
pub(crate) fn check_standard_streams(args: &super::Args) -> Result<()> {
    use crate::descriptor_copy::fd::Source;
    if let Some(plan) = &args.streams.plan {
        if let Some(Source::Descriptor(fd)) = plan.source {
            ensure_inherited(fd).with_context(|| format!("--src-fd {fd}"))?;
        }
        if let Some(fd) = plan.as_fd {
            ensure_inherited(fd).with_context(|| format!("--as-fd {fd}"))?;
        }
    }
    if let Some(super::ResultsTarget::Descriptor(fd)) = args.output.results {
        ensure_inherited(fd).with_context(|| format!("--results-fd {fd}"))?;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct InputFd(pub(crate) RawFd);

impl std::str::FromStr for InputFd {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        const INVALID: &str = "use 0 for stdin or an open descriptor of 3 or higher";
        match value.parse::<RawFd>() {
            Ok(fd @ (0 | 3..)) if value.bytes().all(|b| b.is_ascii_digit()) => Ok(Self(fd)),
            _ => Err(INVALID),
        }
    }
}

impl InputFd {
    /// Check every input before consuming any of them or starting helpers.
    /// F_SETFD is process-local. Do not change the caller's file status flags.
    pub(crate) fn protect(self) -> Result<()> {
        ensure_inherited(self.0)?;
        let flags = unsafe { libc::fcntl(self.0, libc::F_GETFL) };
        if flags < 0 {
            bail!("descriptor is not open");
        }
        let readable = matches!(flags & libc::O_ACCMODE, libc::O_RDONLY | libc::O_RDWR);
        #[cfg(target_os = "linux")]
        let readable = readable && flags & libc::O_PATH == 0;
        #[cfg(target_os = "macos")]
        let readable = readable && flags & libc::O_EVTONLY == 0;
        ensure!(readable, "descriptor is not open for reading");
        ensure!(
            !self.reader()?.metadata()?.is_dir(),
            "descriptor names a directory"
        );
        self.inherit(false)?;
        Ok(())
    }

    pub(crate) fn inherit(self, inherit: bool) -> std::io::Result<()> {
        let flags = if inherit { 0 } else { libc::FD_CLOEXEC };
        if unsafe { libc::fcntl(self.0, libc::F_SETFD, flags) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// The duplicate shares the current offset. Never reopen or rewind it.
    pub(crate) fn reader(self) -> Result<File> {
        let fd = unsafe { libc::fcntl(self.0, libc::F_DUPFD_CLOEXEC, 3) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error()).context("duplicate input descriptor");
        }
        // SAFETY: F_DUPFD_CLOEXEC returned a new descriptor owned by us.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    pub(crate) fn read(self) -> Result<Vec<u8>> {
        // File::read_to_end and io::copy into a Vec can seek to get the
        // current position and reserve space. Expose only sequential reads.
        struct Stream(File);
        impl Read for Stream {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.0.read(buf)
            }
        }
        let mut bytes = Vec::new();
        Stream(self.reader()?).read_to_end(&mut bytes)?;
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Write, os::fd::AsRawFd};

    #[test]
    fn checking_an_input_protects_it_without_reading_or_changing_status_flags() {
        let (reader, mut writer) = std::io::pipe().unwrap();
        writer.write_all(b"input").unwrap();
        assert!(InputFd(writer.as_raw_fd()).protect().is_err());
        drop(writer);
        let fd = InputFd(reader.as_raw_fd());
        let flags = unsafe { libc::fcntl(fd.0, libc::F_GETFL) };
        fd.protect().unwrap();
        assert_eq!(unsafe { libc::fcntl(fd.0, libc::F_GETFL) }, flags);
        assert_ne!(
            unsafe { libc::fcntl(fd.0, libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
        assert_eq!(fd.read().unwrap(), b"input");
        assert!(fd.read().unwrap().is_empty());
    }
}
