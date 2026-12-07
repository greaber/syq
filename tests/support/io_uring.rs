use linux_raw_sys::io_uring::*;
use std::io;
use std::os::fd::RawFd;

// Linux before 5.6 can create a ring but rejects plain READ/WRITE SQEs.
// Confirm capability independently before accepting EINVAL from a live test.
pub(crate) fn lacks_read_write(fd: RawFd) -> bool {
    const OPS: usize = io_uring_op::IORING_OP_WRITE as usize + 1;
    #[repr(C)]
    struct Probe {
        header: io_uring_probe,
        ops: [io_uring_probe_op; OPS],
    }
    // SAFETY: the register ABI takes a zeroed header followed by room for
    // nr_args entries. The syscall writes only within this buffer.
    let mut probe: Probe = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::syscall(
            libc::SYS_io_uring_register,
            fd,
            io_uring_register_op::IORING_REGISTER_PROBE as u32,
            &mut probe,
            OPS as u32,
        )
    };
    if rc < 0 {
        // PROBE itself was also introduced in Linux 5.6.
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::EINVAL)
        );
        return true;
    }
    [io_uring_op::IORING_OP_READ, io_uring_op::IORING_OP_WRITE]
        .iter()
        .any(|op| {
            !probe.ops[..probe.header.ops_len as usize]
                .iter()
                .any(|entry| {
                    entry.op == *op as u8 && u32::from(entry.flags) & IO_URING_OP_SUPPORTED != 0
                })
        })
}
