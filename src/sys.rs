pub(crate) use syq_rooted::sys::*;

/// Let `pipe` hold so many bytes, if it holds less. Only a hint: it changes no status flags,
/// and the kernel can refuse it to a user who has many large pipes.
pub(crate) fn enlarge_pipe(pipe: &impl std::os::fd::AsFd, bytes: i32) {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let fd = pipe.as_fd().as_raw_fd();
        let size = unsafe { libc::fcntl(fd, libc::F_GETPIPE_SZ) };
        if size > 0 && size < bytes {
            unsafe { libc::fcntl(fd, libc::F_SETPIPE_SZ, bytes) };
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (pipe, bytes);
}

/// The same for the pipe through which ssh or sshd hands on what it receives. It takes up to
/// 256 KiB from the network at once, and keeps what the pipe does not hold. OpenSSH 10.2 lets
/// that buffer grow for one packet at a time, and copies and wipes all of it each time, which
/// took 60 ms for 4 MB at 10 Gbit/s.
pub(crate) fn enlarge_ssh_pipe(pipe: &impl std::os::fd::AsFd) {
    enlarge_pipe(pipe, 256 << 10);
}

/// Whether 4 KiB aligned direct I/O satisfies both advertised alignments.
/// Older kernels and filesystems may omit this capability.
#[cfg(target_os = "linux")]
pub(crate) fn direct_io_supported(file: &std::fs::File) -> Option<bool> {
    use std::os::fd::AsRawFd;
    let mut stat = std::mem::MaybeUninit::<libc::statx>::zeroed();
    // SAFETY: AT_EMPTY_PATH asks about this live file descriptor.
    let rc = unsafe {
        libc::statx(
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_DIOALIGN,
            stat.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return None;
    }
    let stat = unsafe { stat.assume_init() };
    (stat.stx_mask & libc::STATX_DIOALIGN != 0).then(|| {
        let mem = stat.stx_dio_mem_align;
        let off = stat.stx_dio_offset_align;
        mem != 0 && off != 0 && 4096 % mem == 0 && 4096 % off == 0
    })
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::os::fd::AsRawFd;

    #[test]
    fn a_pipe_from_ssh_holds_what_ssh_takes_at_once() {
        let (reader, _writer) = std::io::pipe().unwrap();
        let size = || unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_GETPIPE_SZ) };
        // The kernel refuses it to users with many pipes, or to all of them.
        let (other, _) = std::io::pipe().unwrap();
        let may_grow =
            unsafe { libc::fcntl(other.as_raw_fd(), libc::F_SETPIPE_SZ, 256 << 10) } >= 0;
        drop(other);
        super::enlarge_ssh_pipe(&reader);
        assert!(!may_grow || size() >= 256 << 10, "{}", size());
        // One that is larger stays so.
        super::enlarge_pipe(&reader, 2 * size());
        let larger = size();
        super::enlarge_ssh_pipe(&reader);
        assert_eq!(size(), larger);
        // That is nothing for a file.
        super::enlarge_ssh_pipe(&std::fs::File::open("/dev/null").unwrap());
    }
}
