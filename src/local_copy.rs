//! Linux direct data-copy operations. File creation, authorization, metadata
//! and publication stay with FsOps; source preparation is shared with reads.
use crate::read_ahead::ADVICE_BYTES;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::OnceLock;
use syq_rooted::fs_caps::{file_system_of, BTRFS_SUPER_MAGIC, XFS_SUPER_MAGIC, ZFS_SUPER_MAGIC};

/// What to do before the kernel clones or copies a file.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Before {
    Nothing,
    /// Ask ZFS for a hole, so that it writes out what is pending.
    Ask,
    /// ZFS answers without that, or can. So it is not left to the kernel.
    Refuse,
}

/// What is known of ZFS on this machine. `None` is what cannot be seen, as in some
/// containers.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Zfs {
    loaded: Option<bool>,
    /// `zfs_bclone_enabled`. It clones by default since 2.2.0, which does not have
    /// this, except for later versions of 2.2.
    clones: Option<bool>,
    /// `zfs_dmu_offset_next_sync`.
    syncs: Option<bool>,
    /// Cloning accounts for pending frees and waits for dirty blocks itself.
    can_skip_wait: bool,
}
impl Zfs {
    /// A sandbox can hide this, so it is looked up before one is applied, too.
    pub(crate) fn here() -> Self {
        static HERE: OnceLock<Zfs> = OnceLock::new();
        *HERE.get_or_init(|| Self::among(Path::new("/sys/module")))
    }
    fn among(modules: &Path) -> Self {
        // A container can hide a file or directory as an empty one.
        let set = |name: &str| {
            let path = modules.join("zfs/parameters").join(name);
            let value = std::fs::read_to_string(path).ok()?;
            value.trim_ascii().parse().ok().map(|value: i64| value != 0)
        };
        // There is always this one.
        let visible = modules.join("kernel").is_dir();
        let clones = set("zfs_bclone_enabled");
        Self {
            loaded: match modules.join("zfs").try_exists() {
                Ok(false) => visible.then_some(false),
                found => found.ok(),
            },
            clones,
            syncs: set("zfs_dmu_offset_next_sync"),
            // Check for the pending-free fix before adding a release here.
            // Development builds (including 2.3.99 and 2.4.99) can sort
            // after a fix they do not contain.
            can_skip_wait: clones == Some(true)
                && matches!(
                    std::fs::read_to_string(modules.join("zfs/version")).as_deref(),
                    Ok("2.3.10-1\n" | "2.4.5-1\n")
                )
                // Without this wait a new file can get copied byte by byte
                // even where the pool has room only for a clone.
                && set("zfs_bclone_wait_dirty") == Some(true),
        }
    }
    /// Both files are on filesystems with these types.
    fn before(self, types: [u32; 2]) -> Before {
        // An overlay can have ZFS below it, and 0 is one that cannot be told.
        let may_be = [ZFS_SUPER_MAGIC, libc::OVERLAYFS_SUPER_MAGIC as u32, 0];
        let is = types.contains(&ZFS_SUPER_MAGIC);
        if !types.iter().all(|kind| may_be.contains(kind))
            || self.clones == Some(false)
            || (self.loaded == Some(false) && !is)
        {
            Before::Nothing
        } else if self.syncs != Some(true) {
            // Don't enable cloning where we copy through a buffer today.
            // The pending-free fix doesn't cover parallel writes to a clone.
            Before::Refuse
        } else if self.can_skip_wait {
            Before::Nothing
        } else {
            Before::Ask
        }
    }
}

/// Let ZFS write out what was cut out of `source` shortly before, by a
/// truncation or as a hole. Before 2.3.10 and 2.4.5, OpenZFS can clone those blocks
/// as they were, so that the copy has old data where `source` has zeros, and it
/// can free them twice (openzfs/zfs#18853). `copy_file_range` clones there too.
/// To say where the next hole is, ZFS first writes out changes of the file. That
/// takes no time if there are none. Otherwise it is one wait for all files that
/// changed before, and later versions wait to clone new data anyway. The server
/// of a network filesystem and what is behind FUSE are not asked. Fails as the
/// kernel does where it cannot copy this file, or none between these filesystems.
pub(crate) fn settle(source: &File, destination: &File) -> std::io::Result<()> {
    let kind = |file| {
        crate::fsops::opened_file_system(file).map_or(0, |(_, traits)| traits.file_system_type)
    };
    // Most copies end here.
    let types = [kind(source), kind(destination)];
    #[cfg(debug_assertions)]
    let test = std::env::var("SYQ_TEST_DESTINATION_ZFS").ok();
    #[cfg(not(debug_assertions))]
    let test: Option<String> = None;
    let next = match test.as_deref() {
        Some("unsynced") => Before::Refuse,
        Some(_) => Before::Ask,
        None if Zfs::default().before(types) == Before::Nothing => Before::Nothing,
        None => Zfs::here().before(types),
    };
    let refusal = match next {
        Before::Nothing => return Ok(()),
        Before::Ask => crate::sparse::seek_extent(source, 0, libc::SEEK_HOLE)
            .err()
            .map(|_| libc::EINVAL),
        Before::Refuse => Some(libc::EOPNOTSUPP),
    };
    #[cfg(debug_assertions)]
    let _ = crate::fsops::record_test_event(
        "SYQ_TEST_SETTLED_SOURCES",
        format_args!("{}", refusal.map_or("settled", |_| "refused")),
    );
    refusal.map_or(Ok(()), |code| Err(std::io::Error::from_raw_os_error(code)))
}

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
    clone_whole(source, destination, size).is_ok()
}

/// Clone the first `size` bytes of `source`, and say why if that fails.
pub(crate) fn clone_whole(source: &File, destination: &File, size: u64) -> std::io::Result<()> {
    settle(source, destination)?;
    let range = libc::file_clone_range {
        src_fd: source.as_raw_fd().into(),
        src_offset: 0,
        src_length: size,
        dest_offset: 0,
    };
    // SAFETY: range has the UAPI layout and remains alive for the ioctl;
    // both fds are live. A failed clone is followed by copying from offset zero.
    if unsafe { libc::ioctl(destination.as_raw_fd(), libc::FICLONERANGE, &range) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Share the regions of `destination` that equal `source`, and return how
/// many bytes it found shared or shared itself. The kernel alone decides what
/// is equal. After a difference, the rest of that 16 MiB is left as it is.
pub(crate) fn dedupe(source: &File, destination: &File, length: u64) -> std::io::Result<u64> {
    const FIRST: u64 = 1 << 20;
    const MAX_RANGE: u64 = 16 << 20;
    let length = length.min(source.metadata()?.len());
    if length == 0 {
        return Ok(0);
    }
    // OCFS2 shares whole clusters, even if the range that the kernel compared
    // ends inside one. The rest of that cluster would be replaced unseen. An
    // overlay cannot hide this: what syq has written is in its upper layer,
    // and Linux does not take OCFS2 as one.
    let filesystem = file_system_of(destination)?.magic();
    if filesystem == libc::OCFS2_SUPER_MAGIC as u32 {
        return Err(std::io::Error::from_raw_os_error(libc::EOPNOTSUPP));
    }
    // See whether the kernel refuses these two files, for example because
    // they are on different filesystems, before anything is read for them.
    // No filesystem shares a single byte, so that is invalid at best. Btrfs
    // would first write out the start of a new file by itself. An empty range
    // does not get that far. An overlay also says invalid if the filesystem
    // below cannot share, so there only the first comparison shows that.
    let overlay = filesystem == libc::OVERLAYFS_SUPER_MAGIC as u32;
    if !overlay {
        let trial = u64::from(filesystem != BTRFS_SUPER_MAGIC);
        match share_range(source, destination, trial, trial) {
            Err(error) if error.kind() != std::io::ErrorKind::InvalidInput => return Err(error),
            _ => {}
        }
    }
    // Others may not say which device a place is on.
    let exact_places = [XFS_SUPER_MAGIC, BTRFS_SUPER_MAGIC].contains(&filesystem);
    let mut off = 0;
    let mut shared = 0;
    let mut next = FIRST;
    let mut looked = 0;
    while off < length {
        let end = length.min((off / MAX_RANGE + 1) * MAX_RANGE);
        // Look once for each of these ranges, and only after the kernel has
        // compared something, which shows that both files are on one
        // filesystem. Otherwise places on disk say nothing about each other.
        if exact_places && off > 0 && looked < end {
            looked = end;
            if share_extents(source, destination, off, end - off) {
                shared += end - off;
                off = end;
                next = FIRST;
                continue;
            }
        }
        // What is read past a difference is wasted, so start small. But each
        // call also waits until its part of a new file is on disk.
        let n = next.min(end - off);
        if off > 0 || !overlay {
            read_ahead(source, off, n);
            read_ahead(destination, off, n);
        }
        if let Some(bytes) = share_range(source, destination, off, n)? {
            off += bytes;
            shared += bytes;
            next = (next * 4).min(MAX_RANGE);
        } else {
            off = end;
            next = FIRST;
        }
    }
    Ok(shared)
}

/// Start reading a range into the page cache. The kernel's comparison reads
/// what is missing there one page at a time. Linux cuts each request down to
/// the device's read-ahead size, so ask in small steps.
fn read_ahead(file: &File, offset: u64, length: u64) {
    let end = offset + length;
    for step in (offset..end).step_by(ADVICE_BYTES as usize) {
        // SAFETY: the descriptor stays open. The advice changes no data, and
        // the comparison reads whatever it did not bring in.
        unsafe {
            libc::posix_fadvise(
                file.as_raw_fd(),
                step as libc::off_t,
                ADVICE_BYTES.min(end - step) as libc::off_t,
                libc::POSIX_FADV_WILLNEED,
            );
        }
    }
}

/// Have the kernel compare a range, and share it if it is equal. Returns the
/// bytes it shared, or None if the range differs. The ioctl number encodes
/// the size of the header, while the actual buffer must also hold one result
/// per destination.
fn share_range(
    source: &File,
    destination: &File,
    offset: u64,
    length: u64,
) -> std::io::Result<Option<u64>> {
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
    loop {
        let mut range = OneRange {
            header: Header {
                offset,
                length,
                destinations: 1,
                reserved1: 0,
                reserved2: 0,
            },
            destination: destination.as_raw_fd().into(),
            destination_offset: offset,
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
        return match range.status {
            0 if (length.min(1)..=length).contains(&range.bytes_deduped) => {
                Ok(Some(range.bytes_deduped))
            }
            1 => Ok(None), // FILE_DEDUPE_RANGE_DIFFERS
            status if status < 0 => Err(io::Error::from_raw_os_error(-status)),
            _ => Err(io::Error::other("invalid FIDEDUPERANGE result")),
        };
    }
}

/// Whether both files already keep a range in the same place on disk, as
/// clones of one file do. Then there is nothing to compare or share. This
/// does not see a change that is still in the page cache. Finding out would
/// mean flushing the whole file, and missing it only leaves the range alone.
fn share_extents(source: &File, destination: &File, offset: u64, length: u64) -> bool {
    let extents = shared_extents(destination, offset, length);
    extents.is_some() && extents == shared_extents(source, offset, length)
}

/// The (offset, place on disk, length) of each piece of data in a range, if
/// the filesystem marks all of it as shared and gives its exact place.
fn shared_extents(file: &File, offset: u64, length: u64) -> Option<Vec<(u64, u64, u64)>> {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Extent {
        logical: u64,
        physical: u64,
        length: u64,
        reserved1: [u64; 2],
        flags: u32,
        reserved2: [u32; 3],
    }
    #[repr(C)]
    struct Header {
        start: u64,
        length: u64,
        flags: u32,
        mapped: u32,
        capacity: u32,
        reserved: u32,
    }
    #[repr(C)]
    struct Map {
        header: Header,
        extents: [Extent; CAPACITY],
    }
    // A range in more pieces than this is compared instead.
    // Btrfs can keep 16 MiB in 128 pieces even when it is not fragmented.
    const CAPACITY: usize = 512;
    const FS_IOC_FIEMAP: libc::Ioctl = libc::_IOWR::<Header>(b'f' as u32, 11);
    const LAST: u32 = 0x1;
    const SHARED: u32 = 0x2000;
    let mut map = Map {
        header: Header {
            start: offset,
            length,
            flags: 0,
            mapped: 0,
            capacity: CAPACITY as u32,
            reserved: 0,
        },
        extents: [Extent {
            logical: 0,
            physical: 0,
            length: 0,
            reserved1: [0; 2],
            flags: 0,
            reserved2: [0; 3],
        }; CAPACITY],
    };
    // SAFETY: Map is the UAPI header immediately followed by as many
    // fiemap_extent as its capacity says. The descriptor and buffer are live.
    if unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_FIEMAP, &mut map) } < 0 {
        return None;
    }
    let mapped = map.header.mapped as usize;
    if mapped >= CAPACITY {
        return None;
    }
    let mut extents: Vec<(u64, u64, u64)> = Vec::with_capacity(mapped);
    for extent in &map.extents[..mapped] {
        // Any other flag means that the place is missing or inexact.
        if extent.flags & !LAST != SHARED {
            return None;
        }
        let start = extent.logical.max(offset);
        let end = (extent.logical.checked_add(extent.length)?).min(offset + length);
        let place = extent.physical.checked_add(start - extent.logical)?;
        let bytes = end.checked_sub(start)?;
        // Two files can divide the same stretch of disk differently.
        match extents.last_mut() {
            Some(last) if last.0 + last.2 == start && last.1 + last.2 == place => last.2 += bytes,
            _ => extents.push((start, place, bytes)),
        }
    }
    Some(extents)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::FileExt;

    #[test]
    fn what_is_hidden_of_zfs_is_not_taken_for_absent() {
        use std::os::unix::fs::PermissionsExt;
        let temp = crate::test_support::tempdir().unwrap();
        let modules = temp.path();
        let parameters = modules.join("zfs/parameters");
        let found = || {
            let zfs = Zfs::among(modules);
            (zfs.loaded, zfs.clones, zfs.syncs)
        };
        // Nothing of any module.
        assert_eq!(found(), (None, None, None));
        std::fs::create_dir(modules.join("kernel")).unwrap();
        assert_eq!(found(), (Some(false), None, None));
        std::fs::create_dir(modules.join("zfs")).unwrap();
        assert_eq!(found(), (Some(true), None, None));
        std::fs::create_dir(&parameters).unwrap();
        std::fs::write(parameters.join("zfs_bclone_enabled"), "1\n").unwrap();
        std::fs::write(parameters.join("zfs_dmu_offset_next_sync"), "").unwrap();
        assert_eq!(found(), (Some(true), Some(true), None));
        std::fs::write(parameters.join("zfs_bclone_enabled"), "0\n").unwrap();
        std::fs::write(parameters.join("zfs_dmu_offset_next_sync"), "1\n").unwrap();
        assert_eq!(found(), (Some(true), Some(false), Some(true)));
        // It is there, but may not be looked at. Nothing is hidden from root.
        if unsafe { libc::geteuid() } != 0 {
            let allow =
                |mode| std::fs::set_permissions(modules, PermissionsExt::from_mode(mode)).unwrap();
            allow(0);
            let hidden = found();
            allow(0o700);
            assert_eq!(hidden, (None, None, None));
        }
    }

    #[test]
    fn only_a_known_zfs_fix_skips_settling_a_source() {
        let temp = crate::test_support::tempdir().unwrap();
        let modules = temp.path();
        let parameters = modules.join("zfs/parameters");
        std::fs::create_dir_all(&parameters).unwrap();
        let version = modules.join("zfs/version");
        let pair = [ZFS_SUPER_MAGIC; 2];
        let sync = parameters.join("zfs_dmu_offset_next_sync");
        let wait = parameters.join("zfs_bclone_wait_dirty");
        let clones = parameters.join("zfs_bclone_enabled");
        for (setting, fallback, fixed) in [
            (None, Before::Refuse, Before::Refuse),
            (Some("0"), Before::Refuse, Before::Refuse),
            (Some("1"), Before::Ask, Before::Nothing),
        ] {
            if let Some(value) = setting {
                std::fs::write(&sync, value).unwrap();
            }
            std::fs::write(&clones, "1\n").unwrap();
            std::fs::write(&wait, "1\n").unwrap();
            assert_eq!(Zfs::among(modules).before(pair), fallback);
            for value in [
                "",
                "2.3.9-1\n",
                "2.3.99-1\n",
                "2.4.0-1\n",
                "2.4.4-1\n",
                "2.4.99-1\n",
                "2.4.5-rc1\n",
                "2.4.5-1-custom\n",
                "2.4.5-1",
                "2.4.5-1\nextra",
                "unknown",
            ] {
                std::fs::write(&version, value).unwrap();
                assert_eq!(Zfs::among(modules).before(pair), fallback, "{value}");
            }
            for value in ["2.3.10-1\n", "2.4.5-1\n"] {
                std::fs::write(&version, value).unwrap();
                assert_eq!(Zfs::among(modules).before(pair), fixed, "{value}");
            }
            std::fs::remove_file(&clones).unwrap();
            assert_eq!(Zfs::among(modules).before(pair), fallback);
            std::fs::write(&clones, "1\n").unwrap();
            std::fs::write(&wait, "0\n").unwrap();
            assert_eq!(Zfs::among(modules).before(pair), fallback);
            std::fs::remove_file(&wait).unwrap();
            assert_eq!(Zfs::among(modules).before(pair), fallback);
            std::fs::remove_file(&version).unwrap();
        }
    }

    #[test]
    fn zfs_is_asked_before_it_clones() {
        let (zfs, xfs) = (ZFS_SUPER_MAGIC, XFS_SUPER_MAGIC);
        let overlay = libc::OVERLAYFS_SUPER_MAGIC as u32;
        let [on, off] = [Some(true), Some(false)];
        for (types, loaded, clones, syncs, expected) in [
            ([zfs, zfs], on, on, on, Before::Ask),
            ([overlay, zfs], on, on, on, Before::Ask),
            ([0, overlay], on, on, on, Before::Ask),
            // 2.2.0
            ([zfs, zfs], on, None, on, Before::Ask),
            // It would not wait, or that cannot be seen.
            ([zfs, zfs], on, on, off, Before::Refuse),
            ([zfs, zfs], on, on, None, Before::Refuse),
            ([zfs, overlay], None, None, None, Before::Refuse),
            ([overlay, overlay], None, None, None, Before::Refuse),
            ([zfs, zfs], off, None, None, Before::Refuse),
            // There is no ZFS.
            ([overlay, overlay], off, None, None, Before::Nothing),
            ([0, 0], off, None, None, Before::Nothing),
            // It does not clone at all, or not between these two.
            ([zfs, zfs], on, off, off, Before::Nothing),
            ([zfs, xfs], on, on, on, Before::Nothing),
            ([BTRFS_SUPER_MAGIC, zfs], None, None, off, Before::Nothing),
            ([xfs, xfs], on, on, off, Before::Nothing),
            (
                [libc::NFS_SUPER_MAGIC as u32; 2],
                None,
                None,
                None,
                Before::Nothing,
            ),
        ] {
            let here = Zfs {
                loaded,
                clones,
                syncs,
                can_skip_wait: false,
            };
            assert_eq!(here.before(types), expected, "{types:x?} {here:?}");
        }
    }

    fn create(tree: &tempfile::TempDir, name: &str) -> File {
        File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(tree.path().join(name))
            .unwrap()
    }

    #[test]
    fn snapshot_dedupe_reports_shared_and_different_ranges() {
        let tree = crate::test_support::tempdir().unwrap();
        let (donor, target) = (create(&tree, "donor"), create(&tree, "target"));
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

    fn on_overlay(file: &File) -> bool {
        file_system_of(file).unwrap().magic() == libc::OVERLAYFS_SUPER_MAGIC as u32
    }

    /// The bytes that `dedupe` shared, or None where the filesystem cannot.
    fn shared(target: &File, result: std::io::Result<u64>) -> Option<u64> {
        match result {
            Err(error)
                if matches!(error.raw_os_error(), Some(libc::EOPNOTSUPP | libc::ENOTTY))
                    || on_overlay(target) && error.raw_os_error() == Some(libc::EINVAL) =>
            {
                eprintln!("skipped: filesystem does not support FIDEDUPERANGE: {error}");
                None
            }
            result => Some(result.unwrap()),
        }
    }

    /// Bytes that do not compress. Btrfs does not give the exact place of
    /// compressed data.
    fn noise(size: usize) -> Vec<u8> {
        let mut state = 1u64;
        std::iter::repeat_with(|| {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            (state >> 56) as u8
        })
        .take(size)
        .collect()
    }

    fn holds(file: &File, expected: &[u8]) -> bool {
        let mut held = vec![0; expected.len()];
        file.read_exact_at(&mut held, 0).unwrap();
        held == expected
    }

    #[test]
    fn dedupe_shares_up_to_a_difference_and_from_the_next_range() {
        const MIB: usize = 1 << 20;
        let tree = crate::test_support::tempdir().unwrap();
        let (donor, target) = (create(&tree, "donor"), create(&tree, "target"));
        let bytes = noise(49 * MIB);
        let mut changed = bytes.clone();
        changed[MIB] ^= 1;
        changed[22 * MIB] ^= 1;
        donor.write_all_at(&bytes, 0).unwrap();
        target.write_all_at(&changed, 0).unwrap();
        let Some(shared) = shared(&target, dedupe(&donor, &target, bytes.len() as u64)) else {
            return;
        };
        // The differences are met after 1 MiB, and after 1 + 4 MiB. The rest
        // of their 16 MiB is not compared.
        assert_eq!(shared as usize, (1 + 5 + 17) * MIB);
        assert!(holds(&donor, &bytes));
        assert!(holds(&target, &changed));
    }

    #[test]
    fn clones_share_their_extents_until_one_is_written() {
        let tree = crate::test_support::tempdir().unwrap();
        let (donor, target) = (create(&tree, "donor"), create(&tree, "target"));
        let size = 2 << 20;
        let bytes = noise(size as usize);
        donor.write_all_at(&bytes, 0).unwrap();
        if !try_clone(&donor, &target, size) {
            eprintln!("skipped: filesystem cannot clone");
            return;
        }
        // ZFS clones files but does not support FIDEDUPERANGE.
        let Some(whole) = shared(&target, dedupe(&donor, &target, size)) else {
            return;
        };
        assert_eq!(whole, size);
        donor.sync_all().unwrap();
        assert!(share_extents(&donor, &target, 0, size));
        target.write_all_at(&[!bytes[8]], 8).unwrap();
        target.sync_all().unwrap();
        assert!(!share_extents(&donor, &target, 0, size));
        assert!(share_extents(&donor, &target, size / 2, size / 2));
        assert_eq!(dedupe(&donor, &target, size).unwrap(), 0);
        target.write_all_at(&bytes[8..9], 8).unwrap();
        assert_eq!(dedupe(&donor, &target, size).unwrap(), size);
        assert!(share_extents(&donor, &target, 0, size));
        // Equal data written separately is not in the same place.
        let copy = create(&tree, "copy");
        copy.write_all_at(&bytes, 0).unwrap();
        copy.sync_all().unwrap();
        assert!(!share_extents(&donor, &copy, 0, size));
        assert_eq!(dedupe(&donor, &copy, size).unwrap(), size);
        assert!(share_extents(&donor, &copy, 0, size));
    }
}
