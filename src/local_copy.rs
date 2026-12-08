//! Linux direct data-copy operations. File creation, authorization, metadata
//! and publication stay with FsOps; source preparation is shared with reads.
use std::fs::File;
use std::os::fd::AsRawFd;

/// Try the exact planned range before scheduling any physical source reads.
/// Both descriptors have already passed the local copy's identity checks.
pub(crate) fn try_clone(source: &File, destination: &File, size: u64) -> bool {
    if size == 0 {
        return true;
    }
    #[cfg(debug_assertions)]
    if std::env::var_os("SYQ_TEST_LOCAL_READ_AHEAD").is_some() {
        return false;
    }
    let range = libc::file_clone_range {
        src_fd: source.as_raw_fd().into(),
        src_offset: 0,
        src_length: size,
        dest_offset: 0,
    };
    // SAFETY: range has the UAPI layout and remains alive for the ioctl;
    // both fds are live. A failed clone is followed by copying from offset zero.
    unsafe { libc::ioctl(destination.as_raw_fd(), libc::FICLONERANGE, &range) == 0 }
}

/// Compare and share equal regions. The ioctl number encodes the size of the
/// header, while the actual buffer must also hold one result per destination.
pub(crate) fn dedupe(source: &File, destination: &File, length: u64) -> std::io::Result<u64> {
    use std::io;
    #[repr(C)]
    struct Header {
        offset: u64,
        length: u64,
        destinations: u16,
        reserved1: u16,
        reserved2: u32,
    }
    #[repr(C)]
    struct OneRange {
        header: Header,
        destination: i64,
        destination_offset: u64,
        bytes_deduped: u64,
        status: i32,
        reserved: u32,
    }
    const FIDEDUPERANGE: libc::Ioctl = libc::_IOWR::<Header>(0x94, 54);
    const MAX_RANGE: u64 = 16 << 20;
    let length = length.min(source.metadata()?.len());
    let mut off = 0;
    let mut shared = 0;
    while off < length {
        let n = (length - off).min(MAX_RANGE);
        let mut range = OneRange {
            header: Header {
                offset: off,
                length: n,
                destinations: 1,
                reserved1: 0,
                reserved2: 0,
            },
            destination: destination.as_raw_fd().into(),
            destination_offset: off,
            bytes_deduped: 0,
            status: 0,
            reserved: 0,
        };
        // SAFETY: OneRange is the UAPI header immediately followed by one
        // file_dedupe_range_info. Both descriptors and the buffer are live.
        if unsafe { libc::ioctl(source.as_raw_fd(), FIDEDUPERANGE, &mut range) } < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        match range.status {
            0 if (1..=n).contains(&range.bytes_deduped) => {
                off += range.bytes_deduped;
                shared += range.bytes_deduped;
            }
            1 => off += n, // FILE_DEDUPE_RANGE_DIFFERS
            status if status < 0 => return Err(io::Error::from_raw_os_error(-status)),
            _ => return Err(io::Error::other("invalid FIDEDUPERANGE result")),
        }
    }
    Ok(shared)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::FileExt;

    #[test]
    fn snapshot_dedupe_reports_shared_and_different_ranges() {
        let tree = crate::test_support::tempdir().unwrap();
        let create = |name| {
            File::options()
                .read(true)
                .write(true)
                .create_new(true)
                .open(tree.path().join(name))
                .unwrap()
        };
        let donor = create("donor");
        let target = create("target");
        let size = (16 << 20) + 4096;
        let bytes = vec![37; size];
        donor.write_all_at(&bytes, 0).unwrap();
        target.write_all_at(&bytes, 0).unwrap();
        match dedupe(&donor, &target, size as u64) {
            Err(error) if matches!(error.raw_os_error(), Some(libc::EOPNOTSUPP | libc::ENOTTY)) => {
                eprintln!("skipped: filesystem does not support FIDEDUPERANGE: {error}");
                return;
            }
            result => assert_eq!(result.unwrap(), size as u64),
        }
        target.write_all_at(b"x", 8).unwrap();
        assert_eq!(dedupe(&donor, &target, size as u64).unwrap(), 4096);
        let mut original = [0];
        donor.read_exact_at(&mut original, 8).unwrap();
        assert_eq!(original, [37]);
    }
}
