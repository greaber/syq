//! Thin wrappers over the libc calls the descriptor-relative filesystem code
//! shares: interrupted-call retry, `openat`, `errno`, `stat` field widths, and
//! directory streams.

use std::ffi::CStr;
use std::fs::File;
use std::io;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::os::fd::AsRawFd;
#[cfg(not(target_os = "linux"))]
use std::os::fd::IntoRawFd;
use std::os::fd::{FromRawFd, RawFd};

/// Wait until `fd` is readable or `timeout` passes. If `poll` itself fails,
/// sleep for the timeout instead, so a caller's retry loop cannot spin.
pub fn wait_readable(fd: RawFd, timeout: std::time::Duration) {
    // The accept loops call this on every idle wake; keep it allocation-free.
    poll_readable(
        &mut [libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        }],
        timeout,
    );
}

/// Whether `fd` becomes readable, or reports hang-up or an error, within
/// `timeout`. A signal that interrupts the wait ends it early with `false`,
/// so a caller with a deadline waits again for what remains of it.
pub fn readable_within(fd: RawFd, timeout: std::time::Duration) -> bool {
    let mut ready = [libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    }];
    let millis =
        libc::c_int::try_from(timeout.as_micros().div_ceil(1000)).unwrap_or(libc::c_int::MAX);
    // SAFETY: ready is a live array of one initialized pollfd entry.
    unsafe { libc::poll(ready.as_mut_ptr(), 1, millis) > 0 }
}

/// Wait until any of `fds` is readable or `timeout` passes, as
/// [`wait_readable`] does for one descriptor.
pub fn wait_any_readable(fds: &[RawFd], timeout: std::time::Duration) {
    let mut ready: Vec<libc::pollfd> = fds
        .iter()
        .map(|&fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    poll_readable(&mut ready, timeout);
}

fn poll_readable(ready: &mut [libc::pollfd], timeout: std::time::Duration) {
    let millis = libc::c_int::try_from(timeout.as_millis()).unwrap_or(libc::c_int::MAX);
    // SAFETY: ready is a live array of initialized pollfd entries.
    if unsafe { libc::poll(ready.as_mut_ptr(), ready.len() as libc::nfds_t, millis) } < 0
        && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted
    {
        std::thread::sleep(timeout);
    }
}

/// The user ID of the process at the other end of a connected Unix stream
/// socket: for a socket this process connected, whoever listens on it.
#[cfg(target_os = "linux")]
pub fn peer_uid(stream: &std::os::unix::net::UnixStream) -> io::Result<u32> {
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the buffer and its length describe one ucred that the kernel
    // fills for a connected Unix stream socket.
    let result = unsafe {
        libc::getsockopt(
            std::os::fd::AsRawFd::as_raw_fd(stream),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut length,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(credentials.uid)
}

#[cfg(not(target_os = "linux"))]
pub fn peer_uid(stream: &std::os::unix::net::UnixStream) -> io::Result<u32> {
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    // SAFETY: getpeereid writes the peer's ids through the two pointers.
    let result =
        unsafe { libc::getpeereid(std::os::fd::AsRawFd::as_raw_fd(stream), &mut uid, &mut gid) };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(uid)
}

#[cfg(target_os = "linux")]
pub const MODE_TYPE_MASK: u32 = libc::S_IFMT;
#[cfg(not(target_os = "linux"))]
pub const MODE_TYPE_MASK: u32 = libc::S_IFMT as u32;
#[cfg(target_os = "linux")]
pub const MODE_DIRECTORY: u32 = libc::S_IFDIR;
#[cfg(not(target_os = "linux"))]
pub const MODE_DIRECTORY: u32 = libc::S_IFDIR as u32;
#[cfg(target_os = "linux")]
pub const MODE_REGULAR: u32 = libc::S_IFREG;
#[cfg(not(target_os = "linux"))]
pub const MODE_REGULAR: u32 = libc::S_IFREG as u32;
#[cfg(target_os = "linux")]
pub const MODE_SYMLINK: u32 = libc::S_IFLNK;
#[cfg(not(target_os = "linux"))]
pub const MODE_SYMLINK: u32 = libc::S_IFLNK as u32;
#[cfg(target_os = "linux")]
pub const MODE_FIFO: u32 = libc::S_IFIFO;
#[cfg(not(target_os = "linux"))]
pub const MODE_FIFO: u32 = libc::S_IFIFO as u32;

#[cfg(target_os = "linux")]
pub const MODE_SOCKET: u32 = libc::S_IFSOCK;
#[cfg(not(target_os = "linux"))]
pub const MODE_SOCKET: u32 = libc::S_IFSOCK as u32;
#[cfg(target_os = "linux")]
pub const MODE_CHAR: u32 = libc::S_IFCHR;
#[cfg(not(target_os = "linux"))]
pub const MODE_CHAR: u32 = libc::S_IFCHR as u32;
#[cfg(target_os = "linux")]
pub const MODE_BLOCK: u32 = libc::S_IFBLK;
#[cfg(not(target_os = "linux"))]
pub const MODE_BLOCK: u32 = libc::S_IFBLK as u32;

/// The component limit assumed when a filesystem does not report one.
pub const COMMON_NAME_MAX: usize = 255;
/// Entries kept by each per-filesystem component-limit cache.
pub const NAME_MAX_CACHE_CAP: usize = 1024;

/// The calling thread's descriptor directory. Every thread resolving
/// `/proc/self/fd` walks the thread-group leader's procfs entries, which
/// concurrent workers then contend for; `thread-self` gives each its own.
#[cfg(target_os = "linux")]
pub const PROC_FD_DIRECTORY: &str = "/proc/thread-self/fd";

/// Name the object `file` holds. The path is valid only while `file` stays
/// open, and only within this process: never hand it to a subprocess.
#[cfg(target_os = "linux")]
pub fn proc_fd_path(file: &impl AsRawFd) -> String {
    format!("{PROC_FD_DIRECTORY}/{}", file.as_raw_fd())
}

/// A handle of the object that `file` holds which does not keep it open: the
/// server of a network filesystem knows nothing of it.
#[cfg(target_os = "linux")]
pub fn path_handle(file: &File) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(proc_fd_path(file))
}

/// Have a network filesystem ask its server for the attributes of the regular
/// file `file` now, for later stats to find. A local one has nothing to ask.
#[cfg(target_os = "linux")]
pub fn refresh_attributes(file: &File) -> io::Result<()> {
    let mut stat = std::mem::MaybeUninit::<libc::statx>::uninit();
    // SAFETY: the path is empty, and the buffer has room for one statx.
    let asked = retry_zero(|| unsafe {
        libc::statx(
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH | libc::AT_STATX_FORCE_SYNC,
            libc::STATX_BASIC_STATS,
            stat.as_mut_ptr(),
        )
    });
    // So does opening it to be read, where there is no such call: before Linux
    // 4.11, and in a sandbox that does not know it.
    asked.or_else(|_| File::open(proc_fd_path(file)).map(drop))
}

/// macOS has no call for it, and asks when a file is opened.
#[cfg(not(target_os = "linux"))]
pub fn refresh_attributes(_file: &File) -> io::Result<()> {
    Ok(())
}

/// Run a call that reports success as zero, retrying while it is interrupted.
pub fn retry_zero(mut operation: impl FnMut() -> libc::c_int) -> io::Result<()> {
    loop {
        if operation() == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Whether a lookup failed because the name is absent or a component on
/// the way is not a directory that may be traversed.
pub fn absent_or_nondirectory(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<io::Error>()
            .and_then(io::Error::raw_os_error)
            .is_some_and(|errno| matches!(errno, libc::ENOENT | libc::ENOTDIR | libc::ELOOP))
    })
}

pub fn open_at(parent: RawFd, name: &CStr, flags: libc::c_int, mode: u32) -> io::Result<File> {
    // `mode_t` is narrower than `int` on some platforms (including macOS),
    // so C's default argument promotions require an `int` in this variadic
    // position. Callers restrict ordinary creation modes before reaching here.
    loop {
        let fd = unsafe { libc::openat(parent, name.as_ptr(), flags, mode as libc::c_int) };
        if fd >= 0 {
            return Ok(unsafe { File::from_raw_fd(fd) });
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Buffer size for full directory reads (`getdents64` on Linux,
/// `getattrlistbulk` on macOS).
#[cfg(any(target_os = "linux", target_os = "macos"))]
const DIRECTORY_READ_BUFFER: usize = 64 << 10;

/// Metadata fields populated directly by macOS `getattrlistbulk(2)`, matching
/// the `stat(2)` representation used by `RootMetadata`.
#[cfg(target_os = "macos")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BulkMetadata {
    pub(crate) dev: u64,
    pub(crate) ino: u64,
    pub(crate) mode: u32,
    pub(crate) nlink: u64,
    pub(crate) len: u64,
    pub(crate) mtime: i64,
    pub(crate) mtime_nsec: u32,
    pub(crate) atime: i64,
    pub(crate) atime_nsec: u32,
    pub(crate) ctime: i64,
    pub(crate) ctime_nsec: u32,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) rdev: u64,
}

/// One directory entry returned by enumeration, without `.` or `..`.
/// `file_type` holds `MODE_*` type bits when supplied by the kernel (`d_type`
/// or `ATTR_CMN_OBJTYPE`), and `None` when unknown (`DT_UNKNOWN` or omitted).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DirectoryEntry {
    pub(crate) name: Vec<u8>,
    pub(crate) file_type: Option<u32>,
    #[cfg(target_os = "macos")]
    pub(crate) metadata: Option<BulkMetadata>,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn dirent_file_type(d_type: u8) -> Option<u32> {
    match d_type {
        libc::DT_REG => Some(MODE_REGULAR),
        libc::DT_DIR => Some(MODE_DIRECTORY),
        libc::DT_LNK => Some(MODE_SYMLINK),
        libc::DT_FIFO => Some(MODE_FIFO),
        libc::DT_SOCK => Some(MODE_SOCKET),
        libc::DT_CHR => Some(MODE_CHAR),
        libc::DT_BLK => Some(MODE_BLOCK),
        _ => None,
    }
}

/// The entry names of a directory, without `.` and `..`. The stream takes
/// over `directory`'s open file description and its read offset, so pass a
/// descriptor opened for this listing rather than a shared one.
pub fn directory_names(directory: File) -> io::Result<Vec<Vec<u8>>> {
    let mut names = Vec::new();
    visit_directory_names(directory, |name| names.push(name.to_vec()))?;
    Ok(names)
}

/// Visit each entry without first allocating a copy of every name.
pub(crate) fn visit_directory_names(
    directory: File,
    mut visit: impl FnMut(&[u8]),
) -> io::Result<()> {
    visit_directory_entries(directory, |name, _| visit(name))
}

/// Visit each entry but `.` and `..` with its name and the file type that the
/// listing gives it (`MODE_*` bits), if any. At a mount point that is the type
/// of what lies under it, but only a directory can cover a directory.
/// Takes over `directory`'s open file description and read offset.
pub fn visit_directory_entries(
    directory: File,
    mut visit: impl FnMut(&[u8], Option<u32>),
) -> io::Result<()> {
    let each = |name: &[u8], file_type| {
        visit(name, file_type);
        true
    };
    #[cfg(target_os = "linux")]
    return read_directory_in_steps(&directory, DIRECTORY_READ_BUFFER, each);
    #[cfg(not(target_os = "linux"))]
    read_directory_entries_until(directory, each)
}

/// Entry names and optional `d_type` file types of a directory, without `.`
/// and `..`. Takes over `directory`'s open file description and read offset.
pub(crate) fn directory_entries(directory: File) -> io::Result<Vec<DirectoryEntry>> {
    Ok(directory_entries_up_to(directory, usize::MAX)?.unwrap_or_default())
}

/// `directory_entries`, or `None` when there are more than `most`.
pub(crate) fn directory_entries_up_to(
    directory: File,
    most: usize,
) -> io::Result<Option<Vec<DirectoryEntry>>> {
    let mut entries = Vec::new();
    let each = |name: &[u8], file_type| {
        entries.push(DirectoryEntry {
            name: name.to_vec(),
            file_type,
            #[cfg(target_os = "macos")]
            metadata: None,
        });
        entries.len() <= most
    };
    #[cfg(target_os = "linux")]
    read_directory_in_steps(&directory, DIRECTORY_READ_BUFFER, each)?;
    #[cfg(not(target_os = "linux"))]
    read_directory_entries_until(directory, each)?;
    Ok((entries.len() <= most).then_some(entries))
}

#[cfg(any(test, feature = "test-hooks"))]
static REFUSE_PARTS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Behave as on a filesystem that `add_directory_entries` cannot read, in
/// every thread of this process.
#[cfg(any(test, feature = "test-hooks"))]
pub fn refuse_partial_listings(refuse: bool) {
    REFUSE_PARTS.store(refuse, std::sync::atomic::Ordering::Relaxed);
}

/// Add entries of a directory to `entries` until there are about `most`.
/// Returns whether there may be more, which another call for the same
/// `directory` adds, or `None` if it can only be read as a whole.
#[cfg(target_os = "linux")]
pub(crate) fn add_directory_entries(
    directory: &File,
    most: usize,
    entries: &mut Vec<DirectoryEntry>,
) -> io::Result<Option<bool>> {
    #[cfg(any(test, feature = "test-hooks"))]
    if REFUSE_PARTS.load(std::sync::atomic::Ordering::Relaxed) {
        return Ok(None);
    }
    with_directory_buffer(DIRECTORY_READ_BUFFER, |buffer| {
        while entries.len() < most {
            let more = read_directory_step(directory, buffer, &mut |name, file_type| {
                entries.push(DirectoryEntry {
                    name: name.to_vec(),
                    file_type,
                });
                true
            })?;
            if !more {
                return Ok(Some(false));
            }
        }
        Ok(Some(true))
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn add_directory_entries(
    _directory: &File,
    _most: usize,
    _entries: &mut Vec<DirectoryEntry>,
) -> io::Result<Option<bool>> {
    Ok(None)
}

/// Read directory entries and non-directory metadata in bulk via macOS
/// `getattrlistbulk(2)`. Returns `Ok(None)` when the filesystem does not
/// support bulk attribute reads or returns an incomplete/malformed record; the
/// caller must open a fresh readable directory descriptor before falling back
/// to `readdir(3)` because mixing both on one descriptor is undefined.
///
/// Directories are returned with `file_type: Some(MODE_DIRECTORY)` and
/// `metadata: None` so callers `fstatat` them: `ATTR_DIR_LINKCOUNT` excludes
/// `.`/`..` and differs from POSIX `st_nlink`, and `fstatat` also resolves
/// mount-point roots and APFS firmlink targets.
#[cfg(target_os = "macos")]
pub(crate) fn read_directory_bulk(directory: &File) -> io::Result<Option<Vec<DirectoryEntry>>> {
    let mut entries = Vec::new();
    let read = add_directory_entries(directory, usize::MAX, &mut entries)?;
    Ok(read.map(|_| entries))
}

/// Add what `read_directory_bulk` gives to `entries` until there are about
/// `most`. Returns whether there may be more, which another call for the same
/// `directory` adds.
#[cfg(target_os = "macos")]
pub(crate) fn add_directory_entries(
    directory: &File,
    most: usize,
    entries: &mut Vec<DirectoryEntry>,
) -> io::Result<Option<bool>> {
    #[cfg(any(test, feature = "test-hooks"))]
    if REFUSE_PARTS.load(std::sync::atomic::Ordering::Relaxed) {
        return Ok(None);
    }
    let mut attr_list = libc::attrlist {
        bitmapcount: libc::ATTR_BIT_MAP_COUNT,
        reserved: 0,
        commonattr: BULK_COMMON_ATTRS,
        volattr: 0,
        dirattr: 0,
        fileattr: BULK_FILE_ATTRS,
        forkattr: 0,
    };
    // `getattrlistbulk(2)` requires 8-byte alignment for each entry header.
    let mut storage = vec![0u64; DIRECTORY_READ_BUFFER / std::mem::size_of::<u64>()];
    let byte_len = storage.len() * std::mem::size_of::<u64>();
    debug_assert_eq!(storage.as_ptr() as usize % 8, 0);
    while entries.len() < most {
        let count = loop {
            // SAFETY: `attr_list` is fully initialized with `ATTR_BIT_MAP_COUNT`
            // and `storage` is an 8-byte-aligned writable buffer of `byte_len` bytes.
            let count = unsafe {
                libc::getattrlistbulk(
                    directory.as_raw_fd(),
                    (&mut attr_list as *mut libc::attrlist).cast(),
                    storage.as_mut_ptr().cast(),
                    byte_len,
                    0,
                )
            };
            if count >= 0 {
                break count as usize;
            }
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if matches!(
                error.raw_os_error(),
                Some(
                    libc::ENOTSUP
                        | libc::EOPNOTSUPP
                        | libc::EINVAL
                        | libc::ENOSYS
                        | libc::ERANGE
                        | libc::ENOTTY
                        | libc::EPERM
                )
            ) {
                return Ok(None);
            }
            return Err(error);
        };
        if count == 0 {
            return Ok(Some(false));
        }
        // SAFETY: `storage` is initialized `u64` memory of `byte_len` bytes and
        // no mutable reference aliases it while `bytes` is borrowed.
        let bytes = unsafe { std::slice::from_raw_parts(storage.as_ptr().cast::<u8>(), byte_len) };
        if parse_getattrlistbulk_buffer(bytes, count, entries).is_none() {
            return Ok(None);
        }
    }
    Ok(Some(true))
}

// Not exposed by `libc` on macOS: from <sys/attr.h>, <sys/stat.h>, and <sys/vnode.h>.
#[cfg(target_os = "macos")]
const ATTR_CMN_ERROR: libc::attrgroup_t = 0x2000_0000;
#[cfg(target_os = "macos")]
const SF_FIRMLINK: u32 = 0x0080_0000;
#[cfg(target_os = "macos")]
const VREG: u32 = 1;
#[cfg(target_os = "macos")]
const VDIR: u32 = 2;
#[cfg(target_os = "macos")]
const VBLK: u32 = 3;
#[cfg(target_os = "macos")]
const VCHR: u32 = 4;
#[cfg(target_os = "macos")]
const VLNK: u32 = 5;
#[cfg(target_os = "macos")]
const VSOCK: u32 = 6;
#[cfg(target_os = "macos")]
const VFIFO: u32 = 7;

#[cfg(target_os = "macos")]
const BULK_COMMON_ATTRS: libc::attrgroup_t = libc::ATTR_CMN_RETURNED_ATTRS
    | ATTR_CMN_ERROR
    | libc::ATTR_CMN_NAME
    | libc::ATTR_CMN_DEVID
    | libc::ATTR_CMN_OBJTYPE
    | libc::ATTR_CMN_MODTIME
    | libc::ATTR_CMN_CHGTIME
    | libc::ATTR_CMN_ACCTIME
    | libc::ATTR_CMN_OWNERID
    | libc::ATTR_CMN_GRPID
    | libc::ATTR_CMN_ACCESSMASK
    | libc::ATTR_CMN_FLAGS
    | libc::ATTR_CMN_FILEID;

#[cfg(target_os = "macos")]
const BULK_FILE_ATTRS: libc::attrgroup_t =
    libc::ATTR_FILE_LINKCOUNT | libc::ATTR_FILE_DEVTYPE | libc::ATTR_FILE_DATALENGTH;

#[cfg(target_os = "macos")]
struct AttrCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

#[cfg(target_os = "macos")]
impl<'a> AttrCursor<'a> {
    fn new(bytes: &'a [u8], offset: usize) -> Option<Self> {
        (offset.is_multiple_of(4) && offset <= bytes.len()).then_some(Self { bytes, offset })
    }

    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        if !self.offset.is_multiple_of(4) {
            return None;
        }
        let end = self.offset.checked_add(N)?;
        let slice = self.bytes.get(self.offset..end)?;
        self.offset = end;
        slice.try_into().ok()
    }

    fn read_u32(&mut self) -> Option<u32> {
        self.take::<4>().map(u32::from_ne_bytes)
    }

    fn read_i32(&mut self) -> Option<i32> {
        self.take::<4>().map(i32::from_ne_bytes)
    }

    fn read_u64(&mut self) -> Option<u64> {
        self.take::<8>().map(u64::from_ne_bytes)
    }

    fn read_i64(&mut self) -> Option<i64> {
        self.take::<8>().map(i64::from_ne_bytes)
    }

    /// Returns `None` if the buffer is truncated, `Some(None)` if nanoseconds
    /// are outside `0..1_000_000_000` (so only that entry falls back to `fstatat`).
    fn read_timespec(&mut self) -> Option<Option<(i64, u32)>> {
        const { assert!(std::mem::size_of::<libc::timespec>() == 16) };
        let seconds = self.read_i64()?;
        let nanoseconds = self.read_i64()?;
        let valid = u32::try_from(nanoseconds)
            .ok()
            .filter(|&ns| ns < 1_000_000_000)
            .map(|ns| (seconds, ns));
        Some(valid)
    }
}

#[cfg(target_os = "macos")]
fn vtype_to_mode(obj_type: u32) -> Option<u32> {
    match obj_type {
        VREG => Some(MODE_REGULAR),
        VDIR => Some(MODE_DIRECTORY),
        VBLK => Some(MODE_BLOCK),
        VCHR => Some(MODE_CHAR),
        VLNK => Some(MODE_SYMLINK),
        VSOCK => Some(MODE_SOCKET),
        VFIFO => Some(MODE_FIFO),
        _ => None,
    }
}

/// Parse `entry_count` packed records from `buffer` into `entries`. Returns
/// `None` if any record fails alignment, bounds, attribute-set, or name checks.
#[cfg(target_os = "macos")]
fn parse_getattrlistbulk_buffer(
    buffer: &[u8],
    entry_count: usize,
    entries: &mut Vec<DirectoryEntry>,
) -> Option<()> {
    // Minimum record size: 4-byte length + 20-byte `attribute_set_t`.
    const MIN_ENTRY_LEN: usize = 4 + 20;
    let mut entry_start = 0usize;
    for _ in 0..entry_count {
        if !entry_start.is_multiple_of(8) {
            return None;
        }
        let header: [u8; 4] = buffer
            .get(entry_start..entry_start.checked_add(4)?)?
            .try_into()
            .ok()?;
        let entry_len = u32::from_ne_bytes(header) as usize;
        if entry_len < MIN_ENTRY_LEN {
            return None;
        }
        let entry_end = entry_start.checked_add(entry_len)?;
        let record = buffer.get(entry_start..entry_end)?;
        entry_start = entry_end;

        let mut cursor = AttrCursor::new(record, 4)?;
        let ret_common = cursor.read_u32()?;
        let ret_vol = cursor.read_u32()?;
        let ret_dir = cursor.read_u32()?;
        let ret_file = cursor.read_u32()?;
        let ret_fork = cursor.read_u32()?;
        // Reject unrequested bits so fixed-attribute offsets cannot drift.
        if ret_common & libc::ATTR_CMN_RETURNED_ATTRS == 0
            || ret_common & !BULK_COMMON_ATTRS != 0
            || ret_vol != 0
            || ret_dir != 0
            || ret_file & !BULK_FILE_ATTRS != 0
            || ret_fork != 0
        {
            return None;
        }

        // Per `getattrlistbulk(2)`, `ATTR_CMN_ERROR` immediately follows
        // `ATTR_CMN_RETURNED_ATTRS` rather than sitting at bit order.
        let entry_error = if ret_common & ATTR_CMN_ERROR != 0 {
            cursor.read_u32()?
        } else {
            0
        };

        if ret_common & libc::ATTR_CMN_NAME == 0 {
            return None;
        }
        let name_ref_offset = cursor.offset;
        let name_offset = cursor.read_i32()?;
        let name_len = cursor.read_u32()?;
        if name_offset < 8 {
            return None;
        }
        let name_start = name_ref_offset.checked_add(name_offset as usize)?;
        let name_end = name_start.checked_add(name_len as usize)?;
        let raw_name = record.get(name_start..name_end)?;
        let nul = raw_name.iter().position(|&byte| byte == 0)?;
        let name = &raw_name[..nul];
        if name.is_empty() || name.contains(&b'/') {
            return None;
        }
        if name == b"." || name == b".." {
            continue;
        }
        if entry_error != 0 {
            entries.push(DirectoryEntry {
                name: name.to_vec(),
                file_type: None,
                metadata: None,
            });
            continue;
        }

        // Remaining common attributes follow strictly ascending bit order.
        let dev = if ret_common & libc::ATTR_CMN_DEVID != 0 {
            // Sign-extend `dev_t` (`i32` on macOS) to match `stat_dev`.
            Some(i64::from(cursor.read_i32()?) as u64)
        } else {
            None
        };
        let obj_type = if ret_common & libc::ATTR_CMN_OBJTYPE != 0 {
            Some(cursor.read_u32()?)
        } else {
            None
        };
        let mtime = if ret_common & libc::ATTR_CMN_MODTIME != 0 {
            cursor.read_timespec()?
        } else {
            None
        };
        let ctime = if ret_common & libc::ATTR_CMN_CHGTIME != 0 {
            cursor.read_timespec()?
        } else {
            None
        };
        let atime = if ret_common & libc::ATTR_CMN_ACCTIME != 0 {
            cursor.read_timespec()?
        } else {
            None
        };
        let uid = if ret_common & libc::ATTR_CMN_OWNERID != 0 {
            Some(cursor.read_u32()?)
        } else {
            None
        };
        let gid = if ret_common & libc::ATTR_CMN_GRPID != 0 {
            Some(cursor.read_u32()?)
        } else {
            None
        };
        let access_mask = if ret_common & libc::ATTR_CMN_ACCESSMASK != 0 {
            Some(cursor.read_u32()?)
        } else {
            None
        };
        let flags = if ret_common & libc::ATTR_CMN_FLAGS != 0 {
            Some(cursor.read_u32()?)
        } else {
            None
        };
        let ino = if ret_common & libc::ATTR_CMN_FILEID != 0 {
            Some(cursor.read_u64()?)
        } else {
            None
        };
        // File attributes follow common attributes for non-directory objects.
        let file_nlink = if ret_file & libc::ATTR_FILE_LINKCOUNT != 0 {
            Some(cursor.read_u32()?)
        } else {
            None
        };
        let file_devtype = if ret_file & libc::ATTR_FILE_DEVTYPE != 0 {
            // Sign-extend `dev_t` (`i32` on macOS) to match `stat_rdev`.
            Some(i64::from(cursor.read_i32()?) as u64)
        } else {
            None
        };
        let file_len = if ret_file & libc::ATTR_FILE_DATALENGTH != 0 {
            Some(cursor.read_i64()?)
        } else {
            None
        };
        if cursor.offset > name_start {
            return None;
        }

        let file_type = obj_type.and_then(vtype_to_mode);
        let metadata = match file_type {
            Some(mode_type) if mode_type != MODE_DIRECTORY => (|| {
                let flags = flags?;
                if flags & SF_FIRMLINK != 0 {
                    return None;
                }
                let nlink = file_nlink.filter(|&n| n <= u32::from(u16::MAX))?;
                let len = u64::try_from(file_len?).ok()?;
                let rdev = if matches!(mode_type, MODE_CHAR | MODE_BLOCK) {
                    file_devtype?
                } else {
                    file_devtype.unwrap_or(0)
                };
                let (mtime, mtime_nsec) = mtime?;
                let (ctime, ctime_nsec) = ctime?;
                let (atime, atime_nsec) = atime?;
                Some(BulkMetadata {
                    dev: dev?,
                    ino: ino?,
                    mode: mode_type | (access_mask? & 0o7777),
                    nlink: u64::from(nlink),
                    len,
                    mtime,
                    mtime_nsec,
                    atime,
                    atime_nsec,
                    ctime,
                    ctime_nsec,
                    uid: uid?,
                    gid: gid?,
                    rdev,
                })
            })(),
            _ => None,
        };
        entries.push(DirectoryEntry {
            name: name.to_vec(),
            file_type,
            metadata,
        });
    }
    Some(())
}

/// Whether a directory has no entries but `.` and `..`, reading no further
/// than the first one. Takes over `directory` like [`directory_names`].
pub fn directory_is_empty(directory: File) -> io::Result<bool> {
    let mut empty = true;
    let stop = |_: &[u8], _: Option<u32>| {
        empty = false;
        false
    };
    #[cfg(target_os = "linux")]
    read_directory_in_steps(&directory, 8 << 10, stop)?;
    #[cfg(not(target_os = "linux"))]
    read_directory_entries_until(directory, stop)?;
    Ok(empty)
}

/// Read about `limit` entries of a directory without keeping them, and
/// return whether the listing reached EOF. On NFS the read refreshes
/// the client's entries and attributes. The Linux NFS client fetches the
/// attributes only for a read starting at the beginning of the directory,
/// so size the first read for the limit. Longer names fit fewer entries.
#[cfg(target_os = "linux")]
pub fn walk_directory_entries(directory: File, limit: usize) -> io::Result<bool> {
    let mut buffer = vec![0u8; limit.saturating_mul(32).clamp(8 << 10, 16 << 20)];
    let mut seen = 0;
    let may_have_more = read_directory_step(&directory, &mut buffer, &mut |_, _| {
        seen += 1;
        seen < limit
    })?;
    if seen >= limit {
        return Ok(false);
    }
    // Long names can fill the byte buffer before we reach the entry limit.
    // Check the current offset for another entry without walking the tail.
    if may_have_more {
        directory_is_empty(directory)
    } else {
        Ok(true)
    }
}

/// A thread keeps one buffer for successive directory reads. The kernel
/// fills only the prefix it reports, which is all read_directory_step uses.
/// A visitor may list another directory, so take the buffer out of the
/// slot until the visit is over.
#[cfg(target_os = "linux")]
fn with_directory_buffer<T>(
    step: usize,
    read: impl FnOnce(&mut [u8]) -> io::Result<T>,
) -> io::Result<T> {
    use std::cell::Cell;

    thread_local! {
        static BUFFER: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
    }
    // Leave the cache optional even during thread-local teardown.
    let mut buffer = BUFFER.try_with(Cell::take).unwrap_or_default();
    if buffer.len() < step {
        buffer = vec![0; step];
    }
    let result = read(&mut buffer[..step])?;
    let _ = BUFFER.try_with(|slot| slot.set(buffer));
    Ok(result)
}

/// Call `each` with every entry but `.` and `..` and its optional `d_type`
/// mode bits, stopping when it returns false, reading `step` bytes of entries
/// at a time. The C library reads a directory in buffers as large as the
/// filesystem's block size, a megabyte on NFS, where every entry read costs
/// the client time; a smaller step leaves the rest of a large directory unread
/// when the caller stops early.
#[cfg(target_os = "linux")]
fn read_directory_in_steps(
    directory: &File,
    step: usize,
    mut each: impl FnMut(&[u8], Option<u32>) -> bool,
) -> io::Result<()> {
    with_directory_buffer(step, |buffer| {
        while read_directory_step(directory, buffer, &mut each)? {}
        Ok(())
    })
}

/// Read one buffer of entries and call `each` with every entry but `.` and
/// `..` plus its mapped `d_type` (`None` for `DT_UNKNOWN`). Returns whether
/// more may follow: false at the end of the directory or once `each` returns
/// false.
#[cfg(target_os = "linux")]
fn read_directory_step(
    directory: &File,
    buffer: &mut [u8],
    each: &mut impl FnMut(&[u8], Option<u32>) -> bool,
) -> io::Result<bool> {
    let read = loop {
        let read = unsafe {
            libc::syscall(
                libc::SYS_getdents64,
                directory.as_raw_fd(),
                buffer.as_mut_ptr(),
                buffer.len(),
            )
        };
        if read >= 0 {
            break read as usize;
        }
        let error = io::Error::last_os_error();
        // Like readdir(3), finish the listing if this open directory was removed.
        if error.raw_os_error() == Some(libc::ENOENT) {
            return Ok(false);
        }
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    };
    if read == 0 {
        return Ok(false);
    }
    // Each record holds an 8-byte inode, an 8-byte offset, its 16-bit
    // length, a type byte, and the NUL-terminated name.
    let mut offset = 0;
    while offset + 19 < read {
        let length = usize::from(u16::from_ne_bytes([
            buffer[offset + 16],
            buffer[offset + 17],
        ]));
        if length < 20 || offset + length > read {
            break;
        }
        let file_type = dirent_file_type(buffer[offset + 18]);
        let field = &buffer[offset + 19..offset + length];
        let name = &field[..field
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(field.len())];
        offset += length;
        if name != b"." && name != b".." && !each(name, file_type) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Call `each` with every entry but `.` and `..`, stopping when it returns
/// false.
#[cfg(not(target_os = "linux"))]
fn read_directory_entries_until(
    directory: File,
    mut each: impl FnMut(&[u8], Option<u32>) -> bool,
) -> io::Result<()> {
    struct DirectoryStream(*mut libc::DIR);
    impl Drop for DirectoryStream {
        fn drop(&mut self) {
            let _ = unsafe { libc::closedir(self.0) };
        }
    }

    let descriptor = directory.into_raw_fd();
    let stream = unsafe { libc::fdopendir(descriptor) };
    if stream.is_null() {
        let error = io::Error::last_os_error();
        let _ = unsafe { libc::close(descriptor) };
        return Err(error);
    }
    let stream = DirectoryStream(stream);
    loop {
        set_errno(0);
        let entry = unsafe { libc::readdir(stream.0) };
        if entry.is_null() {
            let errno = get_errno();
            if errno != 0 {
                return Err(io::Error::from_raw_os_error(errno));
            }
            break;
        }
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        #[cfg(target_os = "macos")]
        let file_type = dirent_file_type(unsafe { (*entry).d_type });
        #[cfg(not(target_os = "macos"))]
        let file_type = None;
        if name != b"." && name != b".." && !each(name, file_type) {
            break;
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn set_errno(value: libc::c_int) {
    unsafe { *libc::__errno_location() = value };
}

#[cfg(target_os = "linux")]
pub fn get_errno() -> libc::c_int {
    unsafe { *libc::__errno_location() }
}

#[cfg(target_os = "macos")]
pub fn set_errno(value: libc::c_int) {
    unsafe { *libc::__error() = value };
}

#[cfg(target_os = "macos")]
pub fn get_errno() -> libc::c_int {
    unsafe { *libc::__error() }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn set_errno(_value: libc::c_int) {}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn get_errno() -> libc::c_int {
    0
}

#[cfg(target_os = "linux")]
pub fn stat_dev(stat: &libc::stat) -> u64 {
    stat.st_dev
}

#[cfg(not(target_os = "linux"))]
pub fn stat_dev(stat: &libc::stat) -> u64 {
    stat.st_dev as u64
}

#[cfg(target_os = "linux")]
pub fn stat_mode(stat: &libc::stat) -> u32 {
    stat.st_mode
}

#[cfg(not(target_os = "linux"))]
pub fn stat_mode(stat: &libc::stat) -> u32 {
    stat.st_mode as u32
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn proc_fd_path_names_the_held_object_from_any_thread() {
        let dir = crate::test_support::tempdir().unwrap();
        let path = dir.path().join("held");
        std::fs::write(&path, b"held").unwrap();
        let file = File::open(&path).unwrap();
        // The name follows the descriptor, not the pathname it was opened by.
        std::fs::rename(&path, dir.path().join("moved")).unwrap();
        assert_eq!(std::fs::read(proc_fd_path(&file)).unwrap(), b"held");
        let read = std::thread::scope(|scope| {
            scope
                .spawn(|| std::fs::read(proc_fd_path(&file)))
                .join()
                .unwrap()
        });
        assert_eq!(read.unwrap(), b"held");
    }

    #[test]
    fn interleaved_listings_keep_their_own_names_and_offsets() {
        let large = crate::test_support::tempdir().unwrap();
        let mut expected = Vec::new();
        // These names and their records need more than one getdents64 call.
        for n in 0..400 {
            let name = format!("{n:0180}");
            File::create(large.path().join(&name)).unwrap();
            expected.push(name.into_bytes());
        }
        let directory = File::open(large.path()).unwrap();
        let root = crate::rooted::Root::open(large.path()).unwrap();
        let listing = root.start_listing(&directory, 1).unwrap();
        assert!(!listing.is_finished());
        assert!(listing.count() < expected.len());

        let small = crate::test_support::tempdir().unwrap();
        File::create(small.path().join("short")).unwrap();
        let one = directory_names(File::open(small.path()).unwrap()).unwrap();
        let entries = root.finish_listing(listing).unwrap();
        assert_eq!(one, [b"short"]);
        let mut names: Vec<_> = entries.into_iter().map(|entry| entry.name).collect();
        names.sort_unstable();
        assert_eq!(names, expected);
    }

    #[test]
    fn a_directory_visitor_can_read_another_directory_even_after_an_error() {
        let outer = crate::test_support::tempdir().unwrap();
        let inner = crate::test_support::tempdir().unwrap();
        let file = outer.path().join("first");
        File::create(&file).unwrap();
        File::create(inner.path().join("second")).unwrap();

        let mut seen = Vec::new();
        visit_directory_entries(File::open(outer.path()).unwrap(), |name, _| {
            let error = directory_names(File::open(&file).unwrap()).unwrap_err();
            assert_eq!(error.raw_os_error(), Some(libc::ENOTDIR));
            let names = directory_names(File::open(inner.path()).unwrap()).unwrap();
            assert_eq!(names, [b"second"]);
            seen.push(name.to_vec());
        })
        .unwrap();
        assert_eq!(seen, [b"first"]);
    }

    #[test]
    fn directory_reads_in_steps_see_every_name_and_stop_when_asked() {
        let dir = crate::test_support::tempdir().unwrap();
        for index in 0..1000 {
            File::create(dir.path().join(format!("f{index:04}"))).unwrap();
        }
        let open = || File::open(dir.path()).unwrap();
        assert!(walk_directory_entries(open(), usize::MAX).unwrap());
        assert!(!walk_directory_entries(open(), 10).unwrap());
        assert!(!directory_is_empty(open()).unwrap());
        let empty = crate::test_support::tempdir().unwrap();
        assert!(directory_is_empty(File::open(empty.path()).unwrap()).unwrap());
        let mut names = Vec::new();
        read_directory_in_steps(&open(), 8 << 10, |name, _| {
            names.push(name.to_vec());
            true
        })
        .unwrap();
        names.sort();
        let expected: Vec<Vec<u8>> = (0..1000)
            .map(|index| format!("f{index:04}").into_bytes())
            .collect();
        assert_eq!(names, expected);

        // Long names hit the byte budget before the entry limit.
        let long = crate::test_support::tempdir().unwrap();
        for index in 0..300 {
            File::create(long.path().join(format!("{index:0200}"))).unwrap();
        }
        assert!(!walk_directory_entries(File::open(long.path()).unwrap(), 300).unwrap());
    }

    #[test]
    fn removing_an_open_directory_ends_the_listing() {
        let tree = crate::test_support::tempdir().unwrap();
        let path = tree.path().join("directory");
        std::fs::create_dir(&path).unwrap();
        let file = path.join("last");
        File::create(&file).unwrap();
        let opened = File::open(&path).unwrap();
        let mut names = Vec::new();
        read_directory_in_steps(&opened, DIRECTORY_READ_BUFFER, |name, _| {
            names.push(name.to_vec());
            std::fs::remove_file(&file).unwrap();
            std::fs::remove_dir(&path).unwrap();
            true
        })
        .unwrap();
        assert_eq!(names, [b"last"]);

        let regular = tree.path().join("file");
        std::fs::write(&regular, b"").unwrap();
        assert_eq!(
            directory_entries(File::open(regular).unwrap())
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOTDIR)
        );
    }

    #[test]
    fn directory_entries_preserve_d_type_and_map_unknown_to_none() {
        assert_eq!(dirent_file_type(libc::DT_UNKNOWN), None);
        assert_eq!(dirent_file_type(libc::DT_REG), Some(MODE_REGULAR));
        assert_eq!(dirent_file_type(libc::DT_DIR), Some(MODE_DIRECTORY));
        assert_eq!(dirent_file_type(libc::DT_LNK), Some(MODE_SYMLINK));
        assert_eq!(dirent_file_type(libc::DT_FIFO), Some(MODE_FIFO));
        assert_eq!(dirent_file_type(libc::DT_SOCK), Some(MODE_SOCKET));
        assert_eq!(dirent_file_type(libc::DT_CHR), Some(MODE_CHAR));
        assert_eq!(dirent_file_type(libc::DT_BLK), Some(MODE_BLOCK));
        assert_eq!(dirent_file_type(255), None);

        let dir = crate::test_support::tempdir().unwrap();
        File::create(dir.path().join("reg")).unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::os::unix::fs::symlink("reg", dir.path().join("sym")).unwrap();
        let fifo = std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(
            dir.path().join("pipe").as_os_str(),
        ))
        .unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);

        let mut entries = directory_entries(File::open(dir.path()).unwrap()).unwrap();
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        let by_name: std::collections::HashMap<Vec<u8>, Option<u32>> = entries
            .into_iter()
            .map(|entry| (entry.name, entry.file_type))
            .collect();
        for (name, expected) in [
            (b"pipe".as_slice(), MODE_FIFO),
            (b"reg".as_slice(), MODE_REGULAR),
            (b"sub".as_slice(), MODE_DIRECTORY),
            (b"sym".as_slice(), MODE_SYMLINK),
        ] {
            let actual = *by_name.get(name).expect("entry missing");
            // Filesystems without d_type support report DT_UNKNOWN (None).
            assert!(
                actual.is_none() || actual == Some(expected),
                "{name:?}: {actual:?}"
            );
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
mod macos_tests {
    use super::*;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    #[allow(clippy::too_many_arguments)]
    fn pack_record(
        common: u32,
        vol: u32,
        dir: u32,
        file: u32,
        fork: u32,
        error: Option<u32>,
        name: Option<&[u8]>,
        fixed_tail: &[u8],
    ) -> Vec<u8> {
        let mut record = Vec::new();
        record.extend_from_slice(&0u32.to_ne_bytes()); // length placeholder
        for word in [common, vol, dir, file, fork] {
            record.extend_from_slice(&word.to_ne_bytes());
        }
        if let Some(code) = error {
            record.extend_from_slice(&code.to_ne_bytes());
        }
        let name_ref_at = record.len();
        if name.is_some() {
            record.extend_from_slice(&0i32.to_ne_bytes());
            record.extend_from_slice(&0u32.to_ne_bytes());
        }
        record.extend_from_slice(fixed_tail);
        if let Some(raw_name) = name {
            while !record.len().is_multiple_of(4) {
                record.push(0);
            }
            let data_offset = (record.len() - name_ref_at) as i32;
            let data_len = raw_name.len() as u32;
            record[name_ref_at..name_ref_at + 4].copy_from_slice(&data_offset.to_ne_bytes());
            record[name_ref_at + 4..name_ref_at + 8].copy_from_slice(&data_len.to_ne_bytes());
            record.extend_from_slice(raw_name);
        }
        while !record.len().is_multiple_of(8) {
            record.push(0);
        }
        let len = record.len() as u32;
        record[0..4].copy_from_slice(&len.to_ne_bytes());
        record
    }

    #[test]
    fn getattrlistbulk_parser_rejects_malformed_and_handles_edge_records() {
        let base_common = libc::ATTR_CMN_RETURNED_ATTRS | libc::ATTR_CMN_NAME;

        // Truncated header / too-short record length.
        let mut out = Vec::new();
        assert!(parse_getattrlistbulk_buffer(&[0u8; 3], 1, &mut out).is_none());
        let mut short = vec![0u8; 24];
        short[0..4].copy_from_slice(&20u32.to_ne_bytes());
        assert!(parse_getattrlistbulk_buffer(&short, 1, &mut out).is_none());

        // Second record starting at a non-8-byte-aligned offset is rejected.
        let mut unaligned = pack_record(base_common, 0, 0, 0, 0, None, Some(b"a\0"), &[]);
        unaligned.truncate(36);
        unaligned[0..4].copy_from_slice(&36u32.to_ne_bytes());
        unaligned.extend_from_slice(&pack_record(
            base_common,
            0,
            0,
            0,
            0,
            None,
            Some(b"b\0"),
            &[],
        ));
        assert!(parse_getattrlistbulk_buffer(&unaligned, 2, &mut out).is_none());

        // Unexpected returned attribute bits (common/vol/dir/file/fork) are rejected.
        for (c, v, d, f, fk) in [
            (base_common | libc::ATTR_CMN_FSID, 0, 0, 0, 0),
            (base_common, 1, 0, 0, 0),
            (base_common, 0, libc::ATTR_DIR_LINKCOUNT, 0, 0),
            (base_common, 0, 0, libc::ATTR_FILE_ALLOCSIZE, 0),
            (base_common, 0, 0, 0, 1),
            (libc::ATTR_CMN_NAME, 0, 0, 0, 0), // missing ATTR_CMN_RETURNED_ATTRS
            (libc::ATTR_CMN_RETURNED_ATTRS, 0, 0, 0, 0), // missing ATTR_CMN_NAME
        ] {
            let buf = pack_record(c, v, d, f, fk, None, Some(b"x\0"), &[]);
            assert!(parse_getattrlistbulk_buffer(&buf, 1, &mut out).is_none());
        }

        // Overlapping attr_dataoffset (< 8) and missing NUL terminator are rejected.
        let mut bad_off = pack_record(base_common, 0, 0, 0, 0, None, Some(b"x\0"), &[]);
        bad_off[24..28].copy_from_slice(&4i32.to_ne_bytes());
        assert!(parse_getattrlistbulk_buffer(&bad_off, 1, &mut out).is_none());
        let no_nul = pack_record(base_common, 0, 0, 0, 0, None, Some(b"abc"), &[]);
        assert!(parse_getattrlistbulk_buffer(&no_nul, 1, &mut out).is_none());

        // Empty or slash-containing names are rejected.
        for bad in [b"\0".as_slice(), b"a/b\0".as_slice()] {
            let buf = pack_record(base_common, 0, 0, 0, 0, None, Some(bad), &[]);
            assert!(parse_getattrlistbulk_buffer(&buf, 1, &mut out).is_none());
        }

        // `.` and `..` are skipped; per-entry ATTR_CMN_ERROR emits metadata: None.
        let mut buf = Vec::new();
        buf.extend_from_slice(&pack_record(
            base_common,
            0,
            0,
            0,
            0,
            None,
            Some(b".\0"),
            &[],
        ));
        buf.extend_from_slice(&pack_record(
            base_common,
            0,
            0,
            0,
            0,
            None,
            Some(b"..\0"),
            &[],
        ));
        buf.extend_from_slice(&pack_record(
            base_common | ATTR_CMN_ERROR,
            0,
            0,
            0,
            0,
            Some(libc::EACCES as u32),
            Some(b"secret\0"),
            &[],
        ));
        out.clear();
        parse_getattrlistbulk_buffer(&buf, 3, &mut out).unwrap();
        assert_eq!(
            out,
            vec![DirectoryEntry {
                name: b"secret".to_vec(),
                file_type: None,
                metadata: None,
            }]
        );

        // Full regular-file record with negative dev_t sign-extends to match stat_dev.
        let build_full = |obj_type: u32, dev: i32, flags: u32, nlink: u32, nsec: i64| {
            let mut tail = Vec::new();
            tail.extend_from_slice(&dev.to_ne_bytes());
            tail.extend_from_slice(&obj_type.to_ne_bytes());
            for _ in 0..3 {
                tail.extend_from_slice(&1_700_000_000i64.to_ne_bytes());
                tail.extend_from_slice(&nsec.to_ne_bytes());
            }
            tail.extend_from_slice(&501u32.to_ne_bytes()); // uid
            tail.extend_from_slice(&20u32.to_ne_bytes()); // gid
            tail.extend_from_slice(&0o100640u32.to_ne_bytes()); // accessmask
            tail.extend_from_slice(&flags.to_ne_bytes());
            tail.extend_from_slice(&42u64.to_ne_bytes()); // ino
            tail.extend_from_slice(&nlink.to_ne_bytes());
            tail.extend_from_slice(&0i32.to_ne_bytes()); // devtype
            tail.extend_from_slice(&123i64.to_ne_bytes()); // datalength
            pack_record(
                BULK_COMMON_ATTRS & !ATTR_CMN_ERROR,
                0,
                0,
                BULK_FILE_ATTRS,
                0,
                None,
                Some(b"item\0"),
                &tail,
            )
        };

        out.clear();
        let neg_dev = build_full(VREG, -1_027_224_122, 0, 2, 123_456);
        parse_getattrlistbulk_buffer(&neg_dev, 1, &mut out).unwrap();
        let md = out[0].metadata.unwrap();
        assert_eq!(md.dev, (-1_027_224_122i32) as u64);
        assert_eq!(md.mode, MODE_REGULAR | 0o640);
        assert_eq!(md.nlink, 2);
        assert_eq!(md.len, 123);

        // Firmlink, VDIR, out-of-range nlink (> u16::MAX), and bad nsec fall back to metadata: None.
        for record in [
            build_full(VREG, 1, SF_FIRMLINK, 1, 0),
            build_full(VDIR, 1, 0, 1, 0),
            build_full(VREG, 1, 0, u32::from(u16::MAX) + 1, 0),
            build_full(VREG, 1, 0, 1, 1_000_000_000),
            build_full(VREG, 1, 0, 1, -1),
        ] {
            out.clear();
            parse_getattrlistbulk_buffer(&record, 1, &mut out).unwrap();
            assert_eq!(out.len(), 1);
            assert_eq!(out[0].metadata, None);
        }
    }

    #[test]
    fn getattrlistbulk_matches_fstatat_on_live_directory() {
        let dir = crate::test_support::tempdir().unwrap();
        let opened = File::open(dir.path()).unwrap();
        if !crate::rooted::filesystem_is(&opened, b"apfs").unwrap() {
            assert!(
                std::env::var_os("GITHUB_ACTIONS").is_none(),
                "CI requires APFS"
            );
            return;
        }
        let empty = File::create(dir.path().join("empty")).unwrap();
        empty
            .set_modified(std::time::UNIX_EPOCH - std::time::Duration::from_millis(250))
            .unwrap();
        std::fs::write(dir.path().join("regular"), b"payload bytes").unwrap();
        std::fs::set_permissions(
            dir.path().join("regular"),
            std::fs::Permissions::from_mode(0o750),
        )
        .unwrap();
        std::fs::hard_link(dir.path().join("regular"), dir.path().join("hardlink")).unwrap();
        std::os::unix::fs::symlink("regular", dir.path().join("symlink")).unwrap();
        std::fs::create_dir(dir.path().join("subdir")).unwrap();
        std::fs::write(dir.path().join("subdir/child"), b"x").unwrap();
        std::fs::write(dir.path().join("caf\u{00e9}.txt"), b"utf8").unwrap();
        let fifo = CString::new(dir.path().join("fifo").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o640) }, 0);
        for index in 0..600 {
            std::fs::write(dir.path().join(format!("bulk-{index:04}")), b"ok").unwrap();
        }

        let entries = read_directory_bulk(&opened)
            .unwrap()
            .expect("APFS bulk listing");
        assert_eq!(entries.len(), 607);
        for entry in entries {
            let cname = CString::new(entry.name.as_slice()).unwrap();
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            retry_zero(|| unsafe {
                libc::fstatat(
                    opened.as_raw_fd(),
                    cname.as_ptr(),
                    &mut st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            })
            .unwrap();
            let expected_type = stat_mode(&st) & MODE_TYPE_MASK;
            assert_eq!(entry.file_type, Some(expected_type), "{:?}", entry.name);
            if expected_type == MODE_DIRECTORY {
                assert_eq!(entry.metadata, None);
                continue;
            }
            if entry.name.as_slice() == b"empty" && entry.metadata.is_none() {
                // Some Darwin kernels represent pre-epoch fractional timestamps with negative
                // nanoseconds, in which case the parser intentionally falls back to fstatat.
                continue;
            }
            let md = entry
                .metadata
                .unwrap_or_else(|| panic!("missing bulk metadata for {:?}", entry.name));
            assert_eq!(md.dev, stat_dev(&st), "{:?}", entry.name);
            assert_eq!(md.ino, st.st_ino, "{:?}", entry.name);
            assert_eq!(md.mode, stat_mode(&st), "{:?}", entry.name);
            assert_eq!(md.nlink, u64::from(st.st_nlink), "{:?}", entry.name);
            assert_eq!(md.len, st.st_size as u64, "{:?}", entry.name);
            assert_eq!(md.mtime, st.st_mtime, "{:?}", entry.name);
            assert_eq!(md.mtime_nsec, st.st_mtime_nsec as u32, "{:?}", entry.name);
            assert_eq!(md.ctime, st.st_ctime, "{:?}", entry.name);
            assert_eq!(md.ctime_nsec, st.st_ctime_nsec as u32, "{:?}", entry.name);
            assert_eq!(md.atime, st.st_atime, "{:?}", entry.name);
            assert_eq!(md.atime_nsec, st.st_atime_nsec as u32, "{:?}", entry.name);
            assert_eq!(md.uid, st.st_uid, "{:?}", entry.name);
            assert_eq!(md.gid, st.st_gid, "{:?}", entry.name);
            assert_eq!(md.rdev, st.st_rdev as u64, "{:?}", entry.name);
        }
    }
}
