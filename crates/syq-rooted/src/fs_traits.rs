//! Per-mount cached filesystem traits and network-filesystem detection.

#[cfg(target_os = "linux")]
use std::collections::HashMap;
use std::fs::File;
#[cfg(target_os = "linux")]
use std::io;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
#[cfg(target_os = "linux")]
use std::os::unix::fs::MetadataExt;
#[cfg(target_os = "linux")]
use std::sync::{Mutex, OnceLock};

#[cfg(target_os = "linux")]
use crate::btrfs;
#[cfg(target_os = "linux")]
use crate::fs_caps::{self, file_system_of, Profile};

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FileSystemTraits {
    pub is_nfs: bool,
    /// None on other filesystems; btrfs also checks each file's inherited flags.
    pub btrfs_compression: Option<btrfs::Compression>,
    /// NFS, SMB, Ceph, or a FUSE mount such as sshfs: each operation waits
    /// for a network round trip.
    pub network: bool,
    pub synchronous: bool,
    pub measured_local_source: bool,
    pub local_userspace_copy: bool,
    /// The filesystem's type, from which `profile` is read.
    pub file_system_type: u32,
    /// What syq relies on this filesystem for (see `fs_caps`), read when a
    /// publication first needs it: for NFS and CephFS that reads the mount
    /// table, which a filesystem syq only reads from never needs.
    pub profile: Option<Profile>,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum FileSystemKey {
    Mount(u64),
    Device(u64),
}

#[cfg(target_os = "linux")]
pub fn inspect_file_system(file: &File, key: FileSystemKey) -> FileSystemTraits {
    let Ok(file_system) = file_system_of(file) else {
        return FileSystemTraits::default();
    };
    let file_system_type = file_system.magic();
    let facts = file_system.facts();
    let mut mount_stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // Unknown mount flags are treated as synchronous so a metadata-query
    // failure cannot opt an unmeasured topology into the shortcut.
    // SAFETY: fstatvfs writes only into the local structure.
    let synchronous = match crate::sys::retry_zero(|| unsafe {
        libc::fstatvfs(file.as_raw_fd(), mount_stats.as_mut_ptr())
    }) {
        Ok(()) => unsafe { mount_stats.assume_init() }.f_flag & libc::ST_SYNCHRONOUS != 0,
        Err(_) => true,
    };
    FileSystemTraits {
        is_nfs: file_system_type == fs_caps::NFS_SUPER_MAGIC,
        btrfs_compression: (file_system_type == fs_caps::BTRFS_SUPER_MAGIC)
            .then(|| btrfs::Compression::for_mount(file, key)),
        network: facts.network,
        synchronous,
        local_userspace_copy: facts.local_userspace_copy,
        measured_local_source: facts.measured_local_source,
        file_system_type,
        profile: None,
    }
}

/// The mount `file` was opened through, on kernels that name mounts.
#[cfg(target_os = "linux")]
pub fn mount_id(file: &File) -> Option<u64> {
    let mut stat = std::mem::MaybeUninit::<libc::statx>::uninit();
    let result = unsafe {
        libc::statx(
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_MNT_ID,
            stat.as_mut_ptr(),
        )
    };
    if result != 0 {
        return None;
    }
    let stat = unsafe { stat.assume_init() };
    (stat.stx_mask & libc::STATX_MNT_ID != 0).then_some(stat.stx_mnt_id)
}

#[cfg(target_os = "linux")]
pub fn file_system_key(file: &File, dev: u64) -> FileSystemKey {
    mount_id(file).map_or(FileSystemKey::Device(dev), FileSystemKey::Mount)
}

/// The filesystem of an opened file or directory, with its cached traits.
#[cfg(target_os = "linux")]
pub fn opened_file_system(file: &File) -> io::Result<(FileSystemKey, FileSystemTraits)> {
    let key = match mount_id(file) {
        Some(mount) => FileSystemKey::Mount(mount),
        None => FileSystemKey::Device(file.metadata()?.dev()),
    };
    Ok((key, file_system_traits(file, key)))
}

/// Physical preallocation would prevent these writes from being compressed.
#[cfg(target_os = "linux")]
pub fn uses_btrfs_compression(file: &File) -> bool {
    opened_file_system(file).is_ok_and(|(_, traits)| traits.uses_btrfs_compression(file))
}

#[cfg(target_os = "linux")]
impl FileSystemTraits {
    pub fn uses_btrfs_compression(self, file: &File) -> bool {
        self.btrfs_compression
            .is_some_and(|compression| compression.enabled_for(file))
    }
}

#[cfg(target_os = "linux")]
pub fn file_system_traits(file: &File, key: FileSystemKey) -> FileSystemTraits {
    if let Some(traits) = file_systems().lock().unwrap().get(&key).copied() {
        return traits;
    }
    let traits = inspect_file_system(file, key);
    file_systems().lock().unwrap().insert(key, traits);
    traits
}

#[cfg(target_os = "linux")]
pub fn file_systems() -> &'static Mutex<HashMap<FileSystemKey, FileSystemTraits>> {
    static FILE_SYSTEMS: OnceLock<Mutex<HashMap<FileSystemKey, FileSystemTraits>>> =
        OnceLock::new();
    FILE_SYSTEMS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Linux: the profile of the filesystem `file` is on, read when first
/// needed and then cached with the filesystem's other traits.
#[cfg(target_os = "linux")]
pub fn file_system_profile(file: &File) -> Option<Profile> {
    let (key, traits) = opened_file_system(file).ok()?;
    if let Some(profile) = traits.profile {
        return Some(profile);
    }
    Some(cached_profile(file, key, traits, |_| {}))
}

/// Linux: change the cached profile of the filesystem `file` is on.
#[cfg(target_os = "linux")]
pub fn update_profile(file: &File, update: impl FnOnce(&mut Profile)) {
    if let Ok((key, traits)) = opened_file_system(file) {
        cached_profile(file, key, traits, update);
    }
}

/// The cached profile of the filesystem `key`, read first if it has not
/// been, after `update`.
#[cfg(target_os = "linux")]
fn cached_profile(
    file: &File,
    key: FileSystemKey,
    traits: FileSystemTraits,
    update: impl FnOnce(&mut Profile),
) -> Profile {
    // Read outside the lock: for NFS and CephFS it reads the mount table.
    let read = traits
        .profile
        .unwrap_or_else(|| fs_caps::linux_profile(traits.file_system_type, file, key));
    let mut file_systems = file_systems().lock().unwrap();
    let profile = file_systems
        .entry(key)
        .or_insert(traits)
        .profile
        .get_or_insert(read);
    update(profile);
    *profile
}

/// Whether `file`, on device `dev`, lies on a network filesystem.
pub fn on_network_file_system(file: &File, dev: u64) -> bool {
    #[cfg(debug_assertions)]
    if std::env::var_os("SYQ_TEST_NETWORK_FILESYSTEM").is_some() {
        return true;
    }
    // Tests mount nothing: they name the one directory that counts as a
    // network filesystem mounted where it is.
    #[cfg(all(debug_assertions, target_os = "linux"))]
    if let Some(directory) = std::env::var_os("SYQ_TEST_NETWORK_DIRECTORY") {
        if std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
            .is_ok_and(|path| path.as_os_str() == directory)
        {
            return true;
        }
    }
    #[cfg(target_os = "linux")]
    {
        file_system_traits(file, file_system_key(file, dev)).network
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (file, dev);
        false
    }
}

/// Whether a test names a directory to treat as a network filesystem mounted
/// on the same device (`SYQ_TEST_NETWORK_DIRECTORY`).
pub fn network_directory_named_for_test() -> bool {
    cfg!(all(debug_assertions, target_os = "linux"))
        && std::env::var_os("SYQ_TEST_NETWORK_DIRECTORY").is_some()
}
