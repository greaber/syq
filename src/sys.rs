pub(crate) use syq_rooted::sys::*;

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
