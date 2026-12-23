//! Opt-in inode metadata. Absence means unrequested; an empty selected set
//! means reconciliation, including removal of destination-only values.
use anyhow::Context;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::fs::File;

#[cfg(target_os = "macos")]
mod macos_acl;
#[cfg(target_os = "macos")]
mod macos_xattrs;

pub const MAX_INODE_METADATA: usize = 4 * 1024 * 1024;

/// Read one named attribute through a non-following, pinned metadata handle.
pub fn read_xattr(file: &std::fs::File, name: &[u8]) -> anyhow::Result<Option<Vec<u8>>> {
    #[cfg(target_os = "linux")]
    {
        platform::get(file, name)
    }
    #[cfg(target_os = "macos")]
    {
        macos_xattrs::get(file, name)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (file, name);
        anyhow::bail!("extended attributes require Linux or macOS")
    }
}

/// Whether one named attribute exists, without reading its value.
pub fn has_xattr(file: &std::fs::File, name: &[u8]) -> anyhow::Result<bool> {
    // Linux limits a value to 64 KiB, which the reader accepts.
    #[cfg(target_os = "linux")]
    {
        Ok(platform::get(file, name)?.is_some())
    }
    #[cfg(target_os = "macos")]
    {
        macos_xattrs::exists(file, name)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (file, name);
        anyhow::bail!("extended attributes require Linux or macOS")
    }
}

/// Whether `acl_lets_others_change` counts access given to a group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AclGroups {
    /// Any account but this one counts.
    Untrusted,
    /// A group counts no more than group write in the mode does; only other
    /// accounts and the group of every account count.
    Trusted,
}

/// How an ACL lets other accounts change a file or directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub enum AclAccess {
    /// Through an entry set on it.
    Own,
    /// Only through entries it inherited from a directory above it, which
    /// a new file in its place would inherit too.
    Inherited,
}

/// Whether, and how, an ACL lets an account other than this one change the
/// file or directory at `path`, not following a final link, which its mode
/// bits do not show on macOS. Linux ACLs show in the mode's group bits, so
/// there this is always `None`.
pub fn acl_lets_others_change(
    path: &std::path::Path,
    groups: AclGroups,
) -> Result<Option<AclAccess>> {
    #[cfg(target_os = "macos")]
    return macos_acl::others_may_change(path, groups == AclGroups::Trusted);
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (path, groups);
        Ok(None)
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Selection {
    pub acls: bool,
    pub xattrs: bool,
    pub atimes: bool,
    pub crtimes: bool,
    pub open_noatime: bool,
}

impl Selection {
    pub fn any(self) -> bool {
        self.acls || self.xattrs || self.atimes || self.crtimes
    }
    pub fn validate_destination(self) -> Result<()> {
        self.validate()?;
        anyhow::ensure!(!self.crtimes || cfg!(target_os = "macos"), "birth-time preservation requires a macOS destination; this platform cannot set arbitrary birth times");
        Ok(())
    }
    pub fn validate(self) -> Result<()> {
        if (self.acls || self.xattrs) && !cfg!(any(target_os = "linux", target_os = "macos")) {
            bail!("ACL and extended-attribute preservation requires Linux or macOS endpoints");
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Timestamp {
    pub seconds: i64,
    pub nanoseconds: u32,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct InodeMetadata {
    pub acls: Option<PosixAcls>,
    pub macos_acl: Option<MacAcl>,
    pub xattrs: Option<ExtendedAttributes>,
    pub atime: Option<Timestamp>,
    pub crtime: Option<Timestamp>,
}

impl InodeMetadata {
    /// Whether giving a file with `current` this metadata would set, change
    /// or remove a `security.*` or `trusted.*` attribute.
    pub fn privileged_attributes_differ(&self, current: Option<&Self>) -> bool {
        let Some(wanted) = self
            .xattrs
            .as_ref()
            .filter(|attributes| attributes.privileged)
        else {
            return false;
        };
        let privileged = |attributes: &ExtendedAttributes| {
            attributes
                .values
                .iter()
                .filter(|(name, _)| privileged_attribute(name))
                .cloned()
                .collect::<Vec<_>>()
        };
        privileged(wanted)
            != current
                .and_then(|current| current.xattrs.as_ref())
                .map(privileged)
                .unwrap_or_default()
    }

    /// Whether a file with `current` has an ACL other than the one this
    /// metadata gives it (`acl_differs_from_final`), as far as the metadata
    /// shows: a scan reads ACLs only for a copy that copies them, and this
    /// leaves out the final mode, which the source's ACL already carries
    /// when permissions are copied.
    pub fn acl_differs(&self, current: Option<&Self>) -> bool {
        fn posix(acls: Option<&PosixAcls>) -> Option<&[u8]> {
            acls.and_then(|acls| acls.access.as_deref())
                .filter(|access| posix_acl_is_extended(access))
        }
        fn macos(acl: Option<&MacAcl>) -> Option<&MacAcl> {
            acl.filter(|acl| !acl.entries.is_empty())
        }
        let empty = Self::default();
        let current = current.unwrap_or(&empty);
        (self.acls.is_some() && posix(self.acls.as_ref()) != posix(current.acls.as_ref()))
            || (self.macos_acl.is_some()
                && macos(self.macos_acl.as_ref()) != macos(current.macos_acl.as_ref()))
    }

    /// Whether giving a file with `current` (none read: nothing) this
    /// metadata would change anything but its access time, which syq
    /// restores in place on any file (`fsops::vouch`).
    pub fn differs_besides_atime(&self, current: Option<&Self>) -> bool {
        let empty = Self::default();
        let current = current.unwrap_or(&empty);
        (&self.acls, &self.macos_acl, &self.xattrs, self.crtime)
            != (
                &current.acls,
                &current.macos_acl,
                &current.xattrs,
                current.crtime,
            )
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MacAcl {
    pub flags: u32,
    pub entries: Vec<MacAce>,
}

impl MacAcl {
    pub fn has_deletion_denial(&self) -> bool {
        // Darwin ACL_EXTENDED_DENY, ACL_DELETE and ACL_ENTRY_ONLY_INHERIT.
        // This is a structural support boundary, not a principal/ACL evaluator.
        self.entries.iter().any(|entry| {
            entry.tag == 2 && entry.permissions & (1 << 4) != 0 && entry.flags & (1 << 8) == 0
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MacAce {
    pub principal: [u8; 16],
    pub tag: u32,
    pub permissions: u64,
    pub flags: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PosixAcls {
    pub access: Option<Vec<u8>>,
    pub default: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExtendedAttributes {
    /// The source's privilege determines the selected namespace set. A root
    /// receiver must not widen a nonroot sender's user.* selection.
    pub privileged: bool,
    pub values: Vec<(Vec<u8>, Vec<u8>)>,
}

impl InodeMetadata {
    /// Replace each part `later` carries, as applying this and then `later`
    /// would: each part present is applied whole, and an absent one is left
    /// as it was.
    pub fn overlay(&mut self, later: InodeMetadata) {
        let InodeMetadata {
            acls,
            macos_acl,
            xattrs,
            atime,
            crtime,
        } = later;
        if acls.is_some() {
            self.acls = acls;
        }
        if macos_acl.is_some() {
            self.macos_acl = macos_acl;
        }
        if xattrs.is_some() {
            self.xattrs = xattrs;
        }
        if atime.is_some() {
            self.atime = atime;
        }
        if crtime.is_some() {
            self.crtime = crtime;
        }
    }

    /// Resolve chmod-like mapping overrides before comparison and publication.
    /// Invalid wire ACLs are left intact for the application validator to reject.
    pub fn resolve_mode(&mut self, mode: u32) {
        #[cfg(target_os = "linux")]
        if let Some(access) = self.acls.as_mut().and_then(|a| a.access.as_mut()) {
            if let Ok(resolved) = platform::access_for_mode(access, mode) {
                *access = resolved;
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = mode;
    }
    /// The most that applying this can add to the text of an error: for ACLs
    /// or extended attributes, the wording and one attribute's name of at
    /// most 255 bytes (longer names are refused before any is used) shown as
    /// a list of numbers, five characters for each byte. Times alone add no
    /// more than the fixed wording every error is allowed.
    pub fn failure_hint(&self) -> usize {
        if self.acls.is_none() && self.macos_acl.is_none() && self.xattrs.is_none() {
            return 0;
        }
        256 + 5 * 256
    }
    pub fn size_hint(&self) -> usize {
        64 + self
            .macos_acl
            .as_ref()
            .map_or(0, |a| 16 + a.entries.len() * 40)
            + self.acls.as_ref().map_or(0, |a| {
                a.access.as_ref().map_or(0, Vec::len) + a.default.as_ref().map_or(0, Vec::len)
            })
            + self.xattrs.as_ref().map_or(0, |x| {
                x.values.iter().map(|(n, v)| n.len() + v.len() + 32).sum()
            })
    }
}

#[cfg(all(any(test, feature = "test-hooks"), target_os = "linux"))]
thread_local! {
    /// Leaves the mode as it was when this thread sets an access ACL, as a
    /// FUSE daemon that keeps ACLs apart from the mode does.
    pub static ACL_KEEPS_MODE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    /// The access ACL reads this thread has made.
    pub static ACCESS_ACL_READS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
    /// What `capture_entry` takes for the time on this thread, in seconds.
    pub static SECOND: std::cell::Cell<Option<i64>> =
        const { std::cell::Cell::new(None) };
    /// The entries for which this thread's `capture_entry` gave something.
    pub static CAPTURED_ENTRIES: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use std::ffi::{CStr, CString};
    use std::os::fd::AsRawFd;
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
    use std::{io, os::unix::fs::MetadataExt};
    const ACCESS: &[u8] = b"system.posix_acl_access";
    const DEFAULT: &[u8] = b"system.posix_acl_default";
    const ATTRIBUTE_LIMIT: usize = 65536;

    /// What to read attributes of: an open file, or an entry of an open
    /// directory, itself if it is a symlink.
    #[derive(Clone, Copy)]
    enum Subject<'a> {
        Open(&'a File),
        Entry(&'a File, &'a CStr),
    }

    impl Subject<'_> {
        /// A path to it that is valid while its file or directory is open.
        fn path(self) -> CString {
            let (file, entry) = match self {
                Subject::Open(file) => return handle(file),
                Subject::Entry(directory, name) => (directory, name),
            };
            let mut path = crate::sys::proc_fd_path(file).into_bytes();
            path.push(b'/');
            path.extend_from_slice(entry.to_bytes());
            CString::new(path).expect("neither has a NUL")
        }

        fn list(self, buffer: *mut libc::c_char, len: usize) -> io::Result<usize> {
            if let Subject::Entry(directory, name) = self {
                let listed = xattrat(|| unsafe {
                    libc::syscall(
                        LISTXATTRAT,
                        directory.as_raw_fd(),
                        name.as_ptr(),
                        libc::AT_SYMLINK_NOFOLLOW,
                        buffer,
                        len,
                    )
                });
                if let Some(listed) = listed {
                    return listed;
                }
            }
            let path = self.path();
            counted(match self {
                Subject::Open(_) => unsafe { libc::listxattr(path.as_ptr(), buffer, len) },
                Subject::Entry(..) => unsafe { libc::llistxattr(path.as_ptr(), buffer, len) },
            })
        }

        fn get(self, attribute: &CStr, buffer: *mut libc::c_void, len: usize) -> io::Result<usize> {
            /// `struct xattr_args`
            #[repr(C, align(8))]
            struct Arguments {
                value: u64,
                size: u32,
                flags: u32,
            }
            if let Subject::Entry(directory, name) = self {
                let arguments = Arguments {
                    value: buffer as u64,
                    size: len as u32,
                    flags: 0,
                };
                let read = xattrat(|| unsafe {
                    libc::syscall(
                        GETXATTRAT,
                        directory.as_raw_fd(),
                        name.as_ptr(),
                        libc::AT_SYMLINK_NOFOLLOW,
                        attribute.as_ptr(),
                        &arguments,
                        std::mem::size_of::<Arguments>(),
                    )
                });
                if let Some(read) = read {
                    return read;
                }
            }
            let (path, attribute) = (self.path(), attribute.as_ptr());
            counted(match self {
                Subject::Open(_) => unsafe {
                    libc::getxattr(path.as_ptr(), attribute, buffer, len)
                },
                Subject::Entry(..) => unsafe {
                    libc::lgetxattr(path.as_ptr(), attribute, buffer, len)
                },
            })
        }
    }

    /// What a call that returns a count or -1 has just returned.
    fn counted(result: isize) -> io::Result<usize> {
        usize::try_from(result).map_err(|_| io::Error::last_os_error())
    }

    // Linux 6.13 can name an entry of an open directory, which spares a walk
    // through procfs. The numbers are the same on x86-64 and AArch64.
    const GETXATTRAT: libc::c_long = 464;
    const LISTXATTRAT: libc::c_long = 465;

    /// The result of such a call, or None to go by a path instead: where the
    /// kernel has no such call, and where the answer may only mean that a
    /// container does not know it.
    fn xattrat(call: impl FnOnce() -> libc::c_long) -> Option<io::Result<usize>> {
        static MISSING: AtomicBool = AtomicBool::new(false);
        if MISSING.load(Relaxed) {
            return None;
        }
        #[cfg(test)]
        if tests::NO_XATTRAT.get() {
            return None;
        }
        let result = counted(call() as isize);
        match result.as_ref().err().and_then(io::Error::raw_os_error) {
            Some(libc::ENOSYS) => {
                MISSING.store(true, Relaxed);
                None
            }
            Some(libc::EPERM | libc::EOPNOTSUPP) => None,
            _ => Some(result),
        }
    }

    // Resolving the procfs descriptor link selects the held inode, including
    // O_PATH|O_NOFOLLOW symlink inodes; it never follows their stored target.
    fn handle(file: &File) -> CString {
        CString::new(crate::sys::proc_fd_path(file)).unwrap()
    }
    fn selected(name: &[u8], privileged: bool) -> bool {
        if privileged {
            !name.starts_with(b"system.")
        } else {
            name.starts_with(b"user.")
        }
    }
    fn missing(e: &io::Error) -> bool {
        matches!(e.raw_os_error(), Some(libc::ENODATA | libc::ENOTSUP))
    }
    // Most listings and ACL values are tiny. Avoid allocating and zeroing the
    // Linux maximum for every lookup; retry large values at the fixed limit.
    fn read_bytes(
        mut read: impl FnMut(*mut libc::c_void, usize) -> io::Result<usize>,
    ) -> io::Result<Vec<u8>> {
        let mut small = [0u8; 256];
        match read(small.as_mut_ptr().cast(), small.len()) {
            Ok(count) => return Ok(small[..count].to_vec()),
            Err(error) if error.raw_os_error() == Some(libc::ERANGE) => {}
            Err(error) => return Err(error),
        }
        let mut bytes = Vec::<u8>::with_capacity(ATTRIBUTE_LIMIT);
        let count = read(bytes.as_mut_ptr().cast(), ATTRIBUTE_LIMIT)?;
        // SAFETY: listxattr/getxattr initialize exactly the returned byte count
        // on success, bounded by the supplied buffer length.
        unsafe { bytes.set_len(count) };
        // Captured values live in the scan plan; retain only their actual size.
        bytes.shrink_to_fit();
        Ok(bytes)
    }
    fn names(file: &File) -> Result<Vec<Vec<u8>>> {
        names_of(Subject::Open(file))
    }
    fn names_of(subject: Subject) -> Result<Vec<Vec<u8>>> {
        let bytes = match read_bytes(|buffer, len| subject.list(buffer.cast(), len)) {
            Ok(bytes) => bytes,
            Err(error) if error.raw_os_error() == Some(libc::ENOTSUP) => return Ok(Vec::new()),
            Err(error) => return Err(error).context("list extended attributes"),
        };
        let mut names = bytes
            .split(|b| *b == 0)
            .filter(|n| !n.is_empty())
            .map(<[u8]>::to_vec)
            .collect::<Vec<_>>();
        names.sort_unstable();
        Ok(names)
    }
    pub(super) fn get(file: &File, name: &[u8]) -> Result<Option<Vec<u8>>> {
        get_of(Subject::Open(file), name)
    }
    fn get_of(subject: Subject, name: &[u8]) -> Result<Option<Vec<u8>>> {
        #[cfg(any(test, feature = "test-hooks"))]
        if name == ACCESS {
            ACCESS_ACL_READS.set(ACCESS_ACL_READS.get() + 1);
        }
        let name = CString::new(name)?;
        match read_bytes(|buffer, len| subject.get(&name, buffer, len)) {
            Ok(value) => Ok(Some(value)),
            Err(error) if missing(&error) => Ok(None),
            Err(error) => Err(error).with_context(|| format!("read attribute {:?}", name)),
        }
    }
    fn set(file: &File, name: &[u8], value: Option<&[u8]>) -> Result<()> {
        // Avoid changing ctime or invoking security hooks for identical values.
        if get(file, name)?.as_deref() == value {
            return Ok(());
        }
        write(file, name, value)
    }
    /// Set or remove an attribute already read or listed to differ from
    /// `value`.
    fn write(file: &File, name: &[u8], value: Option<&[u8]>) -> Result<()> {
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_FAIL_XATTR")
            .is_some_and(|selected| selected.as_encoded_bytes() == name)
        {
            anyhow::bail!("injected attribute reconciliation failure: {:?}", name);
        }
        #[cfg(any(test, feature = "test-hooks"))]
        let kept_mode = (ACL_KEEPS_MODE.get() && name == ACCESS && value.is_some())
            .then(|| file.metadata().map(|metadata| metadata.mode() & 0o7777))
            .transpose()?;
        let path = handle(file);
        let name = CString::new(name)?;
        let result = if let Some(value) = value {
            unsafe {
                libc::setxattr(
                    path.as_ptr(),
                    name.as_ptr(),
                    value.as_ptr().cast(),
                    value.len(),
                    0,
                )
            }
        } else {
            unsafe { libc::removexattr(path.as_ptr(), name.as_ptr()) }
        };
        if result != 0 {
            let error = io::Error::last_os_error();
            if value.is_none() && error.raw_os_error() == Some(libc::ENODATA) {
                return Ok(());
            }
            return Err(error).with_context(|| format!("reconcile attribute {:?}", name));
        }
        #[cfg(any(test, feature = "test-hooks"))]
        if let Some(mode) = kept_mode {
            crate::set_mode_handle(file, mode)?;
        }
        crate::access_changed(file);
        Ok(())
    }
    /// The second it is, by the clock that change times are taken from.
    fn current_second() -> io::Result<i64> {
        #[cfg(any(test, feature = "test-hooks"))]
        if let Some(second) = SECOND.get() {
            return Ok(second);
        }
        let mut time = std::mem::MaybeUninit::<libc::timespec>::zeroed();
        crate::sys::retry_zero(|| unsafe {
            libc::clock_gettime(libc::CLOCK_REALTIME_COARSE, time.as_mut_ptr())
        })?;
        // SAFETY: zeroed, and filled by the call.
        Ok(unsafe { time.assume_init() }.tv_sec)
    }

    /// Whether the entries of `directory` have been the same since `second`, and
    /// for a minute before: a file system can take a while to show a change after
    /// it noted the time, for example when it waits for its log.
    fn settled_since(directory: &File, second: i64) -> io::Result<bool> {
        Ok(directory.metadata()?.ctime() < second - 60)
    }

    pub(super) fn settled(directory: &File) -> io::Result<bool> {
        settled_since(directory, current_second()?)
    }

    pub(super) fn capture(
        file: &File,
        before: &std::fs::Metadata,
        selection: Selection,
    ) -> Result<InodeMetadata> {
        let metadata = read(Subject::Open(file), before.mode(), selection)?;
        let after = file.metadata()?;
        anyhow::ensure!(
            (before.ctime(), before.ctime_nsec()) == (after.ctime(), after.ctime_nsec()),
            "inode metadata changed while reading it"
        );
        Ok(metadata)
    }

    /// `super::capture_entry`. Each call resolves the name anew. That it led to
    /// the same file each time is shown by the directory, looked at last: its
    /// entries have not changed since before the first. The file's own change
    /// time could not show it: a file that is moved away and back within a tick
    /// of the clock can keep the same one, and an exchange does not set it on XFS.
    pub(super) fn capture_entry(
        directory: &File,
        name: &CStr,
        seen: &super::Seen,
        selection: Selection,
    ) -> Result<Option<InodeMetadata>> {
        let start = current_second()?;
        let metadata = read(Subject::Entry(directory, name), seen.mode, selection)?;
        let after = crate::rooted::metadata_at(directory.as_raw_fd(), name)?;
        let same = settled_since(directory, start)? && super::Seen::from(&after) == *seen;
        Ok(same.then_some(metadata))
    }

    /// The selected attributes of a file with this type and mode.
    fn read(subject: Subject, mode: u32, selection: Selection) -> Result<InodeMetadata> {
        let kind = mode & crate::sys::MODE_TYPE_MASK;
        let attribute_names = names_of(subject)?;
        if selection.acls
            && attribute_names
                .iter()
                .any(|n| n == b"system.nfs4_acl" || n == b"system.richacl")
        {
            bail!("POSIX ACL preservation cannot represent this filesystem's NFSv4 ACLs");
        }
        let acls = if selection.acls && kind != crate::sys::MODE_SYMLINK {
            Some(PosixAcls {
                access: if attribute_names.iter().any(|name| name == ACCESS) {
                    get_of(subject, ACCESS)?
                } else {
                    None
                },
                default: if kind == crate::sys::MODE_DIRECTORY
                    && attribute_names.iter().any(|name| name == DEFAULT)
                {
                    get_of(subject, DEFAULT)?
                } else {
                    None
                },
            })
        } else {
            None
        };
        let mut metadata = InodeMetadata {
            acls,
            ..Default::default()
        };
        if selection.xattrs {
            let privileged = unsafe { libc::geteuid() == 0 };
            let mut values = Vec::new();
            let mut size = metadata.size_hint();
            for name in attribute_names {
                if !selected(&name, privileged) {
                    continue;
                }
                let value = get_of(subject, &name)?
                    .context("source attribute disappeared while reading metadata")?;
                size += name.len() + value.len() + 32;
                anyhow::ensure!(
                    size <= MAX_INODE_METADATA,
                    "inode metadata exceeds the 4 MiB transfer limit"
                );
                values.push((name, value));
            }
            metadata.xattrs = Some(ExtendedAttributes { privileged, values });
        }
        Ok(metadata)
    }
    /// Whether `raw` has a version 2 POSIX ACL header followed by whole
    /// 8-byte entries.
    fn valid_posix_acl(raw: &[u8]) -> bool {
        raw.len() >= 4 && (raw.len() - 4).is_multiple_of(8) && raw[..4] == 2u32.to_le_bytes()
    }
    pub(super) fn default_permissions(directory: &File) -> Result<Option<u32>> {
        let Some(acl) = get(directory, DEFAULT)? else {
            return Ok(None);
        };
        anyhow::ensure!(valid_posix_acl(&acl), "invalid Linux default ACL encoding");
        let mut owner = None;
        let mut group = None;
        let mut mask = None;
        let mut other = None;
        for entry in acl[4..].chunks_exact(8) {
            let permissions = u32::from(u16::from_le_bytes([entry[2], entry[3]]));
            anyhow::ensure!(permissions <= 7, "invalid default ACL permissions");
            match u16::from_le_bytes([entry[0], entry[1]]) {
                0x01 => owner = Some(permissions),
                0x04 => group = Some(permissions),
                0x10 => mask = Some(permissions),
                0x20 => other = Some(permissions),
                _ => {}
            }
        }
        Ok(Some(
            (owner.context("default ACL lacks owner")? << 6)
                | (mask.or(group).context("default ACL lacks group")? << 3)
                | other.context("default ACL lacks other")?,
        ))
    }

    /// `file`'s access ACL, when it grants more than its mode bits: it
    /// names a user or group, or has a mask. One that only repeats the mode
    /// counts as none.
    pub(super) fn extended_access_acl(file: &File) -> Result<Option<Vec<u8>>> {
        let Some(acl) = get(file, ACCESS)? else {
            return Ok(None);
        };
        anyhow::ensure!(valid_posix_acl(&acl), "invalid Linux POSIX ACL encoding");
        Ok(posix_acl_is_extended(&acl).then_some(acl))
    }

    pub(super) fn access_for_mode(raw: &[u8], mode: u32) -> Result<Vec<u8>> {
        anyhow::ensure!(valid_posix_acl(raw), "invalid Linux POSIX ACL encoding");
        let mask = raw[4..]
            .chunks_exact(8)
            .any(|e| u16::from_le_bytes([e[0], e[1]]) == 0x10);
        let mut acl = raw.to_vec();
        for entry in acl[4..].chunks_exact_mut(8) {
            let permissions = match u16::from_le_bytes([entry[0], entry[1]]) {
                0x01 => Some((mode >> 6) & 7),
                0x04 if !mask => Some((mode >> 3) & 7),
                0x10 => Some((mode >> 3) & 7),
                0x20 => Some(mode & 7),
                _ => None,
            };
            if let Some(permissions) = permissions {
                entry[2..4].copy_from_slice(&(permissions as u16).to_le_bytes());
            }
        }
        Ok(acl)
    }
    /// Set the POSIX ACLs, reading the access ACL once. The caller then sets
    /// the mode, which the access ACL's owner, mask (or group) and other
    /// entries share on most filesystems. With `mode_selected`, an access ACL
    /// is removed only after the mode is narrowed to what both it and `mode`
    /// grant: removing it makes its mask the group bits until the chmod.
    /// Returns the mode that narrowing set, when it changed it.
    pub(super) fn apply_acls(
        file: &File,
        acls: &PosixAcls,
        mode: u32,
        mode_selected: bool,
    ) -> Result<Option<u32>> {
        let current = file.metadata()?;
        anyhow::ensure!(
            !current.file_type().is_symlink(),
            "POSIX ACLs cannot be applied to a symlink"
        );
        if !current.is_dir() {
            anyhow::ensure!(acls.default.is_none(), "default ACL requires a directory");
        }
        let access = acls
            .access
            .as_deref()
            .map(|a| access_for_mode(a, mode))
            .transpose()?;
        let existing = get(file, ACCESS)?;
        let mut narrowed = None;
        if existing != access {
            if access.is_none() && mode_selected {
                let bits = current.mode() & 0o7000 | current.mode() & mode & 0o777;
                if bits != current.mode() & 0o7777 {
                    crate::set_mode_handle(file, bits)?;
                    crate::access_changed(file);
                    narrowed = Some(bits);
                }
            }
            write(file, ACCESS, access.as_deref())?;
        }
        if current.is_dir() {
            set(file, DEFAULT, acls.default.as_deref())?;
        }
        Ok(narrowed)
    }

    /// Whether `apply_acls` and `apply_xattrs` with `metadata` and `mode`
    /// would change `file`, judged as they judge it.
    pub(super) fn would_change(file: &File, metadata: &InodeMetadata, mode: u32) -> Result<bool> {
        if let Some(acls) = &metadata.acls {
            let current = file.metadata()?;
            let access = acls
                .access
                .as_deref()
                .map(|access| access_for_mode(access, mode))
                .transpose()?;
            if get(file, ACCESS)? != access
                || (current.is_dir() && get(file, DEFAULT)?.as_deref() != acls.default.as_deref())
                || (!current.is_dir() && acls.default.is_some())
            {
                return Ok(true);
            }
        }
        if let Some(attributes) = &metadata.xattrs {
            if !xattr_changes(file, attributes, |_| true, true)?.is_empty() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Every extended attribute `file` has, with its value.
    pub(super) fn attributes(file: &File) -> Result<super::AttributeList> {
        let mut values = Vec::new();
        for name in names(file)? {
            if let Some(value) = get(file, &name)? {
                values.push((name, value));
            }
        }
        Ok(values)
    }

    /// `super::donor_only_attributes` on Linux. `selection` is the copy's
    /// extended attributes, which `would_change` compares.
    pub(super) fn donor_only_attributes(
        donor: &File,
        selection: Option<&ExtendedAttributes>,
        fresh: &mut dyn FnMut() -> Option<super::AttributeList>,
    ) -> Result<bool> {
        let compared = |name: &[u8]| {
            name != ACCESS
                && name != DEFAULT
                && name != b"security.capability"
                && !selection.is_some_and(|attributes| selected(name, attributes.privileged))
        };
        let donor_names: Vec<_> = names(donor)?
            .into_iter()
            .filter(|name| compared(name))
            .collect();
        // A new file never has user or trusted attributes.
        if donor_names
            .iter()
            .any(|name| name.starts_with(b"user.") || name.starts_with(b"trusted."))
        {
            return Ok(true);
        }
        // It may get a security label or a system attribute, as one created
        // beside the target shows: the donor must have the same ones, with
        // the same values, and no others.
        let Some(created) = fresh() else {
            return Ok(true);
        };
        let created: Vec<_> = created.iter().filter(|(name, _)| compared(name)).collect();
        if created.len() != donor_names.len() {
            return Ok(true);
        }
        for (name, value) in created {
            if !donor_names.contains(name) || get(donor, name)?.as_ref() != Some(value) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// An attribute `apply_xattrs` sets to a value (`Some`) or removes
    /// (`None`).
    type Change<'a> = (Vec<u8>, Option<&'a [u8]>);

    /// The attributes among those `considered` that `apply_xattrs` would
    /// change on `file`: first the selected ones it has but `attributes`
    /// lacks, in name order, then those whose value differs, in the order
    /// of `attributes`. With `first`, stop at the first change found.
    fn xattr_changes<'a>(
        file: &File,
        attributes: &'a ExtendedAttributes,
        considered: impl Fn(&[u8]) -> bool,
        first: bool,
    ) -> Result<Vec<Change<'a>>> {
        let mut changes = Vec::new();
        for name in names(file)? {
            if selected(&name, attributes.privileged)
                && considered(&name)
                && attributes
                    .values
                    .binary_search_by(|(n, _)| n.cmp(&name))
                    .is_err()
            {
                changes.push((name, None));
                if first {
                    return Ok(changes);
                }
            }
        }
        for (name, value) in &attributes.values {
            if considered(name) && get(file, name)?.as_deref() != Some(value) {
                changes.push((name.clone(), Some(value.as_slice())));
                if first {
                    return Ok(changes);
                }
            }
        }
        Ok(changes)
    }

    /// Whether `metadata` would give `file` a file capability it does not
    /// have.
    pub(super) fn changes_privileged_attributes(
        file: &File,
        metadata: &InodeMetadata,
    ) -> Result<bool> {
        let Some(attributes) = metadata.xattrs.as_ref().filter(|a| a.privileged) else {
            return Ok(false);
        };
        // Every privileged attribute is `selected` when `privileged` is set.
        Ok(!xattr_changes(file, attributes, super::privileged_attribute, true)?.is_empty())
    }

    pub(super) fn apply_xattrs(file: &File, metadata: &InodeMetadata) -> Result<()> {
        if let Some(attributes) = &metadata.xattrs {
            let mut previous: Option<&[u8]> = None;
            for (name, value) in &attributes.values {
                anyhow::ensure!(
                    selected(name, attributes.privileged)
                        && !name.contains(&0)
                        && name.len() <= 255
                        && value.len() <= ATTRIBUTE_LIMIT,
                    "invalid or excluded extended attribute"
                );
                anyhow::ensure!(
                    previous.is_none_or(|p| p < name.as_slice()),
                    "extended attributes must be unique and ordered"
                );
                previous = Some(name);
            }
            let changes = xattr_changes(file, attributes, |_| true, false)?;
            if !changes.is_empty() {
                // Linux user.* writes require write permission, even for the
                // owner. Temporarily add only the owner's write bit and always
                // restore it, including after an attribute error. This leaves
                // unselected named ACL entries and the ACL mask intact.
                let current = file.metadata()?;
                let temporary_write =
                    unsafe { libc::geteuid() != 0 && libc::geteuid() == current.uid() }
                        && !current.file_type().is_symlink()
                        && current.mode() & 0o200 == 0;
                if temporary_write {
                    crate::set_mode_handle(file, current.mode() & 0o7777 | 0o200)?;
                }
                let result = changes
                    .into_iter()
                    .try_for_each(|(name, value)| write(file, &name, value));
                if temporary_write {
                    crate::set_mode_handle(file, current.mode() & 0o7777)
                        .context("restore permissions after extended attributes")?;
                }
                result?;
            }
            // Privileged writers never need that temporary chmod, so
            // security.capability follows the final mode and ACL restoration.
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::unix::fs::OpenOptionsExt;

        thread_local! {
            /// This thread's kernel has no `listxattrat` or `getxattrat`.
            pub(super) static NO_XATTRAT: std::cell::Cell<bool> =
                const { std::cell::Cell::new(false) };
        }

        /// By its name in an open directory, a file shows the same as when it
        /// is opened, with the newer calls and without them. What is no longer
        /// the file that was seen before shows nothing, nor does anything in a
        /// directory that may just have changed.
        #[test]
        fn an_entry_shows_what_an_open_file_does() {
            let tree = crate::test_support::tempdir().unwrap();
            let path = |name: &str| tree.path().join(name);
            for name in ["plain", "one", "many", "listed", "other"] {
                std::fs::write(path(name), name).unwrap();
            }
            std::fs::create_dir(path("directory")).unwrap();
            std::os::unix::fs::symlink("one", path("link")).unwrap();
            let open = |name: &str| {
                let flags = libc::O_PATH | libc::O_NOFOLLOW;
                std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(flags)
                    .open(path(name))
                    .unwrap()
            };
            // A value and a list of names that do not fit the first buffer.
            write(&open("one"), b"user.one", Some("x".repeat(512).as_bytes())).unwrap();
            for number in 0..12 {
                let name = format!("user.a-rather-long-name-{number}");
                write(&open("many"), name.as_bytes(), Some(b"1")).unwrap();
            }
            // user::rw-, user:1:r--, group::r--, mask::r--, other::---
            let entries: [(u16, u16, u32); 5] = [
                (1, 6, u32::MAX),
                (2, 4, 1),
                (4, 4, u32::MAX),
                (16, 4, u32::MAX),
                (32, 0, u32::MAX),
            ];
            let mut acl = 2u32.to_le_bytes().to_vec();
            for (tag, permissions, id) in entries {
                acl.extend(tag.to_le_bytes());
                acl.extend(permissions.to_le_bytes());
                acl.extend(id.to_le_bytes());
            }
            for (name, attribute) in [("listed", ACCESS), ("directory", DEFAULT)] {
                let set = write(&open(name), attribute, Some(&acl));
                // Not every filesystem has ACLs.
                let unsupported = |error: &anyhow::Error| {
                    let error = error.downcast_ref::<io::Error>();
                    error.and_then(io::Error::raw_os_error) == Some(libc::EOPNOTSUPP)
                };
                assert!(set.as_ref().err().is_none_or(unsupported), "{set:?}");
            }
            // As a parent is held.
            let directory = open(".");
            let selection = |acls, xattrs| Selection {
                acls,
                xattrs,
                ..Default::default()
            };
            let names = [c"plain", c"one", c"many", c"listed", c"directory", c"link"];
            let all = selection(true, true);
            let look = |name: &CStr| {
                Seen::from(&crate::rooted::metadata_at(directory.as_raw_fd(), name).unwrap())
            };
            let changed = directory.metadata().unwrap().ctime();
            for (seconds, shows) in [(-10, false), (0, false), (60, false), (61, true)] {
                SECOND.set(Some(changed + seconds));
                let metadata = capture_entry(&directory, c"plain", &look(c"plain"), all).unwrap();
                assert_eq!(metadata.is_some(), shows, "{seconds}");
            }
            for without in [false, true] {
                NO_XATTRAT.set(without);
                for name in names {
                    let seen = look(name);
                    for selection in [(true, false), (false, true), (true, true)]
                        .map(|(acls, xattrs)| selection(acls, xattrs))
                    {
                        let file = open(name.to_str().unwrap());
                        let opened = file.metadata().unwrap();
                        let opened = capture(&file, &opened, selection).unwrap();
                        let named = capture_entry(&directory, name, &seen, selection).unwrap();
                        assert_eq!(named, Some(opened), "{name:?} {selection:?} {without}");
                    }
                    let before_a_change = Seen {
                        ctime_nsec: seen.ctime_nsec ^ 1,
                        ..seen
                    };
                    for seen in [before_a_change, look(c"other")] {
                        let metadata = capture_entry(&directory, name, &seen, all).unwrap();
                        assert_eq!(metadata, None, "{name:?} {without}");
                    }
                }
                assert!(capture_entry(&directory, c"gone", &look(c"other"), all).is_err());
            }
            NO_XATTRAT.set(false);
            SECOND.set(None);
        }

        #[test]
        fn xattr_changes_lists_removals_then_differences_among_those_considered() {
            let dir = crate::test_support::tempdir().unwrap();
            let file = File::create(dir.path().join("file")).unwrap();
            for (name, value) in [
                (&b"user.c"[..], &b"1"[..]),
                (b"user.a", b"1"),
                (b"user.b", b"1"),
            ] {
                write(&file, name, Some(value)).unwrap();
            }
            let attributes = ExtendedAttributes {
                privileged: false,
                values: vec![
                    (b"user.b".to_vec(), b"1".to_vec()),
                    (b"user.d".to_vec(), b"2".to_vec()),
                    (b"user.e".to_vec(), b"".to_vec()),
                ],
            };
            let all = xattr_changes(&file, &attributes, |_| true, false).unwrap();
            assert_eq!(
                all,
                [
                    (b"user.a".to_vec(), None),
                    (b"user.c".to_vec(), None),
                    (b"user.d".to_vec(), Some(&b"2"[..])),
                    (b"user.e".to_vec(), Some(&b""[..])),
                ]
            );
            let first = xattr_changes(&file, &attributes, |_| true, true).unwrap();
            assert_eq!(first, [(b"user.a".to_vec(), None)]);
            let considered = xattr_changes(&file, &attributes, |n| n == b"user.e", false).unwrap();
            assert_eq!(considered, [(b"user.e".to_vec(), Some(&b""[..]))]);
            let none = xattr_changes(&file, &attributes, |n| n == b"user.b", false).unwrap();
            assert!(none.is_empty());
        }

        /// Only `security.*` and `trusted.*` differences count, and only for
        /// privileged metadata. Reading an absent one needs no privilege.
        #[test]
        fn only_privileged_differences_change_privileged_attributes() {
            let dir = crate::test_support::tempdir().unwrap();
            let file = File::create(dir.path().join("file")).unwrap();
            write(&file, b"user.extra", Some(b"1")).unwrap();
            write(&file, b"user.changed", Some(b"1")).unwrap();
            // Keep labels the host gives new files, such as `security.selinux`.
            let labels = names(&file)
                .unwrap()
                .into_iter()
                .filter(|name| super::super::privileged_attribute(name))
                .map(|name| {
                    let value = get(&file, &name).unwrap().unwrap();
                    (name, value)
                })
                .collect::<Vec<_>>();
            let metadata = |privileged, values: &[(&[u8], &[u8])]| {
                let mut values = values
                    .iter()
                    .map(|(n, v)| (n.to_vec(), v.to_vec()))
                    .chain(labels.iter().cloned())
                    .collect::<Vec<_>>();
                values.sort();
                InodeMetadata {
                    xattrs: Some(ExtendedAttributes { privileged, values }),
                    ..Default::default()
                }
            };
            let user_only = metadata(true, &[(b"user.changed", b"2"), (b"user.missing", b"1")]);
            assert!(would_change(&file, &user_only, 0o644).unwrap());
            assert!(!changes_privileged_attributes(&file, &user_only).unwrap());
            let security: &[(&[u8], &[u8])] =
                &[(b"security.syq-test", b"1"), (b"user.changed", b"1")];
            assert!(changes_privileged_attributes(&file, &metadata(true, security)).unwrap());
            assert!(!changes_privileged_attributes(&file, &metadata(false, security)).unwrap());
        }
    }
}

/// What a look at a file showed by which it is known again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seen {
    pub dev: u64,
    pub ino: u64,
    pub ctime: i64,
    pub ctime_nsec: u32,
    pub mode: u32,
}

impl From<&crate::RootMetadata> for Seen {
    fn from(metadata: &crate::RootMetadata) -> Self {
        Self {
            dev: metadata.dev,
            ino: metadata.ino,
            ctime: metadata.ctime,
            ctime_nsec: metadata.ctime_nsec,
            mode: metadata.mode,
        }
    }
}

/// Whether the entries of `directory` have not changed for a while, so that
/// `capture_entry` can work.
#[cfg(target_os = "linux")]
pub fn settled(directory: &File) -> bool {
    platform::settled(directory).unwrap_or(false)
}

/// `capture` for the entry `name` of `directory`, without opening it, which
/// would take several times as long as to find that it has no attributes, as
/// most files. None if it has to be opened: it may not be the file that was
/// `seen`, or something went wrong. The directory's change time must show any
/// change of its entries (`TypeFacts::directories_show_changes`).
#[cfg(target_os = "linux")]
pub fn capture_entry(
    directory: &File,
    name: &std::ffi::CStr,
    seen: &Seen,
    selection: Selection,
    atime: Timestamp,
) -> Option<Box<InodeMetadata>> {
    if selection.crtimes || !(selection.acls || selection.xattrs) {
        return None;
    }
    let mut metadata = platform::capture_entry(directory, name, seen, selection).ok()??;
    metadata.atime = selection.atimes.then_some(atime);
    if metadata.size_hint() > MAX_INODE_METADATA {
        return None;
    }
    #[cfg(any(test, feature = "test-hooks"))]
    CAPTURED_ENTRIES.set(CAPTURED_ENTRIES.get() + 1);
    Some(Box::new(metadata))
}

/// The metadata `selection` selects of `file`, which was just `opened` and
/// looked at.
pub fn capture(
    file: &File,
    opened: &std::fs::Metadata,
    selection: Selection,
    atime: Timestamp,
) -> Result<Option<Box<InodeMetadata>>> {
    if !selection.any() {
        return Ok(None);
    }
    selection.validate()?;
    let mut metadata = InodeMetadata::default();
    if selection.acls || selection.xattrs {
        #[cfg(target_os = "linux")]
        {
            metadata = platform::capture(file, opened, selection)?;
        }
        #[cfg(target_os = "macos")]
        {
            use std::os::unix::fs::MetadataExt;
            let before = opened;
            if selection.acls {
                metadata.macos_acl = Some(macos_acl::read(file)?);
            }
            if selection.xattrs {
                metadata.xattrs = Some(macos_xattrs::capture(file)?);
            }
            let after = file.metadata()?;
            anyhow::ensure!(
                (before.ctime(), before.ctime_nsec()) == (after.ctime(), after.ctime_nsec()),
                "inode metadata changed while reading it"
            );
        }
    }
    metadata.atime = selection.atimes.then_some(atime);
    if selection.crtimes {
        metadata.crtime = Some(Timestamp::from_system_time(
            opened
                .created()
                .context("source filesystem does not report birth time")?,
        )?);
    }
    anyhow::ensure!(
        metadata.size_hint() <= MAX_INODE_METADATA,
        "inode metadata exceeds the 4 MiB transfer limit"
    );
    Ok(Some(Box::new(metadata)))
}
/// Permissions available to new entries: a POSIX default ACL takes precedence
/// over umask, just as it does for ordinary kernel file creation.
pub fn default_permissions(directory: &File) -> Result<u32> {
    #[cfg(target_os = "linux")]
    if let Some(mode) = platform::default_permissions(directory)? {
        return Ok(mode);
    }
    let _ = directory;
    Ok(0o777 & !crate::limits::process_umask())
}

/// Set the Linux POSIX ACLs. Call this before setting the mode: a stage is
/// created private, which masks the entries it inherits from its directory's
/// default ACL, and a chmod to the final mode first would widen that mask,
/// letting those entries in until the ACL is replaced. `mode_selected` says
/// the caller sets `mode` next. Returns the mode this set on the way, when
/// it did, for the caller's chmod to start from. Apply the rest with
/// `apply_after_acls`.
pub fn apply_acls(
    file: &File,
    metadata: Option<&InodeMetadata>,
    mode: u32,
    mode_selected: bool,
) -> Result<Option<u32>> {
    #[cfg(target_os = "linux")]
    if let Some(metadata) = metadata {
        if let Some(acls) = &metadata.acls {
            validate_apply(metadata)?;
            return platform::apply_acls(file, acls, mode, mode_selected);
        }
    }
    let _ = (file, metadata, mode, mode_selected);
    Ok(None)
}

/// Apply the metadata other than the ACLs `apply_acls` has set.
pub fn apply_after_acls(file: &File, metadata: Option<&InodeMetadata>, mode: u32) -> Result<()> {
    apply_inner(file, metadata, mode, false)
}

/// The same for a staged file about to be published.
pub fn apply_after_acls_before_publication(
    file: &File,
    metadata: Option<&InodeMetadata>,
    mode: u32,
) -> Result<()> {
    apply_inner(file, metadata, mode, true)
}

/// Whether applying `metadata` with the final `mode` through `file` would
/// change its ACLs, extended attributes or birth time: anything but its
/// access time, which syq restores in place on any file (`fsops::vouch`).
/// Where a part cannot be compared it counts as a change.
pub fn would_change_besides_atime(
    file: &File,
    metadata: Option<&InodeMetadata>,
    mode: u32,
) -> Result<bool> {
    let Some(metadata) = metadata else {
        return Ok(false);
    };
    #[cfg(target_os = "linux")]
    if platform::would_change(file, metadata, mode)? {
        return Ok(true);
    }
    #[cfg(target_os = "macos")]
    {
        let _ = mode;
        if metadata.acls.is_some() {
            return Ok(true);
        }
        if let Some(attributes) = &metadata.xattrs {
            if macos_xattrs::would_change(file, attributes)? {
                return Ok(true);
            }
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = mode;
        if metadata.acls.is_some() || metadata.xattrs.is_some() {
            return Ok(true);
        }
    }
    #[cfg(target_os = "macos")]
    if let Some(acl) = &metadata.macos_acl {
        if &macos_acl::read(file)? != acl {
            return Ok(true);
        }
    }
    #[cfg(not(target_os = "macos"))]
    if metadata.macos_acl.is_some() {
        return Ok(true);
    }
    let current = file.metadata()?;
    if let Some(crtime) = metadata.crtime {
        let created = current
            .created()
            .ok()
            .and_then(|created| Timestamp::from_system_time(created).ok());
        if created != Some(crtime) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Extended attribute names with their values.
pub type AttributeList = Vec<(Vec<u8>, Vec<u8>)>;

/// Whether `donor` carries extended attributes or file flags that a file
/// the copy creates would not get, and that applying `metadata` leaves
/// alone: data, or access policy, that a hard link to it would import.
/// On Linux, a system attribute or security label a new file would get and
/// the donor lacks counts too. ACLs and file capabilities are judged
/// elsewhere (`acl_differs_from_final`, `has_file_capability`). `fresh`
/// returns the attributes a new file beside the target gets, or None where
/// that cannot be learned; Linux calls it once for each donor. Attributes
/// the receiving account cannot list, as `trusted.*` ones without
/// privilege, are not seen.
pub fn donor_only_attributes(
    donor: &File,
    metadata: Option<&InodeMetadata>,
    fresh: &mut dyn FnMut() -> Option<AttributeList>,
) -> Result<bool> {
    let selection = metadata.and_then(|metadata| metadata.xattrs.as_ref());
    #[cfg(target_os = "linux")]
    return platform::donor_only_attributes(donor, selection, fresh);
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt;
        let _ = fresh;
        // New files have no flags; compression only changes how the same
        // bytes are stored.
        if donor.metadata()?.st_flags() & !libc::UF_COMPRESSED != 0 {
            return Ok(true);
        }
        Ok(selection.is_none() && macos_xattrs::has_any(donor)?)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (donor, selection, fresh);
        Ok(false)
    }
}

/// Every extended attribute a file has, with its value: those a new file
/// gets, for `donor_only_attributes`. Only Linux reads them.
pub fn attributes(file: &File) -> Result<AttributeList> {
    #[cfg(target_os = "linux")]
    return platform::attributes(file);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = file;
        Ok(Vec::new())
    }
}

/// Whether a Linux access ACL, as its extended attribute holds it, grants
/// more than the mode bits: it names a user or group, or has a mask. Its
/// owner, group and other entries are the mode bits themselves.
pub fn posix_acl_is_extended(raw: &[u8]) -> bool {
    raw.get(4..).is_some_and(|entries| {
        entries
            .chunks_exact(8)
            .any(|entry| !matches!(u16::from_le_bytes([entry[0], entry[1]]), 0x01 | 0x04 | 0x20))
    })
}

/// Whether `file` has a file capability (`security.capability`), which
/// writing it takes away. Only Linux has them.
pub fn has_file_capability(file: &File) -> Result<bool> {
    #[cfg(target_os = "linux")]
    return Ok(platform::get(file, b"security.capability")?.is_some());
    #[cfg(not(target_os = "linux"))]
    {
        let _ = file;
        Ok(false)
    }
}

/// What a new file in a directory gets of the directory's ACL: on Linux,
/// its default ACL, if it has one; on macOS, whether any of its entries
/// pass on to new files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Inherited {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Default(Option<Vec<u8>>),
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    Entries(bool),
    #[cfg_attr(any(target_os = "linux", target_os = "macos"), allow(dead_code))]
    Nothing,
}

/// What a new file in `directory` gets of its ACL (`Inherited`).
pub fn inherited_acl(directory: &File) -> Result<Inherited> {
    #[cfg(target_os = "linux")]
    return Ok(Inherited::Default(platform::get(
        directory,
        b"system.posix_acl_default",
    )?));
    #[cfg(target_os = "macos")]
    return Ok(Inherited::Entries(
        macos_acl::read(directory)?
            .entries
            .iter()
            .any(|entry| entry.flags & MAC_FILE_INHERIT != 0),
    ));
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = directory;
        Ok(Inherited::Nothing)
    }
}

/// Whether `file`'s ACL differs from the one it ends with, so that one of
/// them may let in someone the other keeps out: the ACL the copy gives it
/// (`metadata` selecting ACLs), or else the one a new file there inherits
/// from its directory (`inherited`, asked only then), with the final `mode`
/// applied either way. An ACL that only repeats the mode bits counts as
/// none. On macOS, without ACL copying, any ACL on the file, and any entry
/// its directory passes on to new files, counts as a difference: the
/// inherited ACL is not worked out.
pub fn acl_differs_from_final(
    file: &File,
    metadata: Option<&InodeMetadata>,
    inherited: impl FnOnce() -> Result<Inherited>,
    mode: u32,
) -> Result<bool> {
    #[cfg(target_os = "linux")]
    {
        let current = platform::extended_access_acl(file)?;
        let wanted = match metadata.and_then(|metadata| metadata.acls.as_ref()) {
            Some(acls) => acls.access.clone(),
            None => match inherited()? {
                Inherited::Default(acl) => acl,
                _ => None,
            },
        };
        let wanted = wanted
            .map(|acl| platform::access_for_mode(&acl, mode))
            .transpose()?
            .filter(|acl| posix_acl_is_extended(acl));
        Ok(current != wanted)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = mode;
        let current = macos_acl::read(file)?;
        match metadata.and_then(|metadata| metadata.macos_acl.as_ref()) {
            Some(wanted) => Ok(if current.entries.is_empty() {
                !wanted.entries.is_empty()
            } else {
                &current != wanted
            }),
            None => Ok(!current.entries.is_empty() || inherited()? == Inherited::Entries(true)),
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (file, metadata, inherited, mode);
        Ok(false)
    }
}

/// Darwin's `ACL_ENTRY_FILE_INHERIT`: new files in a directory take the
/// entry.
#[cfg(target_os = "macos")]
const MAC_FILE_INHERIT: u32 = 1 << 5;

/// Whether a Linux extended attribute's namespace grants privileges or
/// access: `security.*`, which holds file capabilities and SELinux labels,
/// and `trusted.*`.
fn privileged_attribute(name: &[u8]) -> bool {
    name.starts_with(b"security.") || name.starts_with(b"trusted.")
}

/// Whether applying `metadata` through `file` would set, change or remove
/// a `security.*` or `trusted.*` attribute (`privileged_attribute`). Only
/// Linux has them.
pub fn changes_privileged_attributes(
    file: &File,
    metadata: Option<&InodeMetadata>,
) -> Result<bool> {
    #[cfg(target_os = "linux")]
    if let Some(metadata) = metadata {
        return platform::changes_privileged_attributes(file, metadata);
    }
    let _ = (file, metadata);
    Ok(false)
}

/// A staging inode cannot inherit access grants from its destination parent.
#[cfg(target_os = "macos")]
pub fn make_staging_private(file: &File, mode: u32) -> Result<()> {
    macos_acl::apply_with_mode(file, &MacAcl::default(), mode)
}

#[cfg(target_os = "macos")]
pub fn staging_acl_is_empty(file: &File) -> Result<bool> {
    Ok(macos_acl::read(file)?.entries.is_empty())
}

/// The ACL `file` has now.
#[cfg(target_os = "macos")]
pub fn read_macos_acl(file: &File) -> Result<MacAcl> {
    macos_acl::read(file)
}

pub fn finish_publication(file: &File, metadata: Option<&InodeMetadata>, mode: u32) -> Result<()> {
    #[cfg(target_os = "macos")]
    if let Some(acl) = metadata.and_then(|m| m.macos_acl.as_ref()) {
        macos_acl::apply_with_mode(file, acl, mode)?;
    }
    let _ = (file, metadata, mode);
    Ok(())
}

fn validate_apply(metadata: &InodeMetadata) -> Result<()> {
    anyhow::ensure!(
        metadata.size_hint() <= MAX_INODE_METADATA,
        "inode metadata exceeds the 4 MiB transfer limit"
    );
    anyhow::ensure!(
        metadata.crtime.is_none() || cfg!(target_os = "macos"),
        "birth-time preservation requires a macOS destination"
    );
    #[cfg(target_os = "linux")]
    anyhow::ensure!(
        metadata.macos_acl.is_none(),
        "macOS ACLs cannot be converted to Linux POSIX ACLs"
    );
    Ok(())
}

/// Everything but the Linux POSIX ACLs, which `apply_acls` sets first.
fn apply_inner(
    file: &File,
    metadata: Option<&InodeMetadata>,
    mode: u32,
    before_publication: bool,
) -> Result<()> {
    let _ = before_publication;
    let Some(metadata) = metadata else {
        return Ok(());
    };
    validate_apply(metadata)?;
    #[cfg(target_os = "linux")]
    {
        let _ = mode;
        platform::apply_xattrs(file, metadata)?;
    }
    #[cfg(target_os = "macos")]
    {
        let _ = mode;
        anyhow::ensure!(
            metadata.acls.is_none(),
            "Linux POSIX ACLs cannot be converted to macOS ACLs"
        );
        // Apply attributes before restrictive ACLs that may deny later writes.
        if let Some(attributes) = &metadata.xattrs {
            macos_xattrs::apply(file, attributes)?;
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = mode;
        anyhow::ensure!(
            metadata.acls.is_none() && metadata.macos_acl.is_none() && metadata.xattrs.is_none(),
            "inode metadata cannot be applied on this platform"
        );
    }
    if let Some(atime) = metadata.atime {
        use std::os::{fd::AsRawFd, unix::fs::MetadataExt};
        anyhow::ensure!(
            atime.nanoseconds < 1_000_000_000,
            "invalid access-time nanoseconds"
        );
        let current = file.metadata()?;
        if (current.atime(), current.atime_nsec() as u32) != (atime.seconds, atime.nanoseconds) {
            let times = [
                libc::timespec {
                    tv_sec: atime.seconds as _,
                    tv_nsec: atime.nanoseconds as _,
                },
                libc::timespec {
                    tv_sec: 0,
                    tv_nsec: libc::UTIME_OMIT as _,
                },
            ];
            #[cfg(target_os = "linux")]
            let result = unsafe {
                libc::utimensat(
                    file.as_raw_fd(),
                    c"".as_ptr(),
                    times.as_ptr(),
                    libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            #[cfg(not(target_os = "linux"))]
            let result = unsafe { libc::futimens(file.as_raw_fd(), times.as_ptr()) };
            if result != 0 {
                return Err(std::io::Error::last_os_error())
                    .context("restore access time on held inode");
            }
        }
    }
    if let Some(crtime) = metadata.crtime {
        anyhow::ensure!(
            crtime.nanoseconds < 1_000_000_000,
            "invalid birth-time nanoseconds"
        );
        #[cfg(target_os = "macos")]
        {
            use std::os::fd::AsRawFd;
            let current = Timestamp::from_system_time(file.metadata()?.created()?)?;
            if current != crtime {
                let mut attributes = libc::attrlist {
                    bitmapcount: libc::ATTR_BIT_MAP_COUNT as _,
                    reserved: 0,
                    commonattr: libc::ATTR_CMN_CRTIME,
                    volattr: 0,
                    dirattr: 0,
                    fileattr: 0,
                    forkattr: 0,
                };
                let mut time = libc::timespec {
                    tv_sec: crtime.seconds as _,
                    tv_nsec: crtime.nanoseconds as _,
                };
                if unsafe {
                    libc::fsetattrlist(
                        file.as_raw_fd(),
                        (&mut attributes as *mut libc::attrlist).cast(),
                        (&mut time as *mut libc::timespec).cast(),
                        std::mem::size_of_val(&time),
                        0,
                    )
                } != 0
                {
                    return Err(std::io::Error::last_os_error())
                        .context("restore birth time on held inode");
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    if let Some(acl) = &metadata.macos_acl {
        if before_publication {
            macos_acl::apply_with_mode(file, &MacAcl::default(), 0)?;
        } else if file.metadata()?.file_type().is_symlink() {
            // Permission preservation does not change symlink modes.
            macos_acl::apply(file, acl)?;
        } else {
            macos_acl::apply_with_mode(file, acl, mode)?;
        }
    }
    Ok(())
}

impl Timestamp {
    fn from_system_time(time: std::time::SystemTime) -> Result<Self> {
        match time.duration_since(std::time::UNIX_EPOCH) {
            Ok(duration) => Ok(Self {
                seconds: i64::try_from(duration.as_secs())?,
                nanoseconds: duration.subsec_nanos(),
            }),
            Err(error) => {
                let duration = error.duration();
                let seconds = i64::try_from(duration.as_secs())?
                    .checked_neg()
                    .context("birth time out of range")?;
                if duration.subsec_nanos() == 0 {
                    Ok(Self {
                        seconds,
                        nanoseconds: 0,
                    })
                } else {
                    Ok(Self {
                        seconds: seconds.checked_sub(1).context("birth time out of range")?,
                        nanoseconds: 1_000_000_000 - duration.subsec_nanos(),
                    })
                }
            }
        }
    }
}

/// Best-effort read policy, applied before the first data access. Changing the
/// status flags keeps the already-confined descriptor and never reopens a path.
pub fn prepare_read(file: &File, requested: bool) {
    if !requested {
        return;
    }
    #[cfg(target_os = "linux")]
    let error = {
        use std::os::fd::AsRawFd;
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        if flags >= 0
            && unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_NOATIME) } == 0
        {
            return;
        }
        std::io::Error::last_os_error().to_string()
    };
    #[cfg(not(target_os = "linux"))]
    let error = {
        let _ = file;
        "not supported on this platform".to_string()
    };
    static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        crate::output::diagnostic!("syq: warning: --open-noatime unavailable ({error}); reads may update source access times");
    }
}

#[cfg(test)]
mod timestamp_tests {
    use super::*;

    #[test]
    fn birth_time_capture_uses_the_filesystems_creation_time() {
        let temporary = crate::test_support::tempdir().unwrap();
        let file = File::create(temporary.path().join("file")).unwrap();
        let observed = file.metadata().unwrap().created();
        let result = capture(
            &file,
            &file.metadata().unwrap(),
            Selection {
                crtimes: true,
                ..Default::default()
            },
            Timestamp::default(),
        );
        match observed {
            Ok(created) => assert_eq!(
                result.unwrap().unwrap().crtime,
                Some(Timestamp::from_system_time(created).unwrap())
            ),
            Err(_) => {
                assert!(format!("{:#}", result.unwrap_err()).contains("does not report birth time"))
            }
        }
    }

    #[test]
    fn pre_epoch_birth_times_keep_the_fraction_positive() {
        let time = std::time::UNIX_EPOCH - std::time::Duration::new(2, 123_456_789);
        assert_eq!(
            Timestamp::from_system_time(time).unwrap(),
            Timestamp {
                seconds: -3,
                nanoseconds: 876_543_211
            }
        );
        assert_eq!(
            Timestamp::from_system_time(std::time::UNIX_EPOCH).unwrap(),
            Timestamp::default()
        );
    }
}

/// ACL models are not interchangeable. Check the negotiated endpoints before
/// registering or creating the destination, including for empty source trees.
pub fn validate_acl_platforms(source: &str, destination: &str) -> Result<()> {
    let model = |platform: &str| {
        if platform.starts_with("linux-") {
            Some("POSIX")
        } else if platform.starts_with("macos-") {
            Some("macOS")
        } else {
            None
        }
    };
    anyhow::ensure!(model(source).is_some() && model(source) == model(destination),
        "ACL preservation requires matching Linux POSIX or macOS ACL models ({source} -> {destination}); ACL conversion is unsupported");
    Ok(())
}

#[cfg(test)]
mod platform_tests {
    use super::*;
    #[test]
    fn acl_models_match_across_architectures_but_not_operating_systems() {
        assert!(validate_acl_platforms("linux-x86_64", "linux-aarch64").is_ok());
        assert!(validate_acl_platforms("macos-x86_64", "macos-aarch64").is_ok());
        assert!(validate_acl_platforms("linux-x86_64", "macos-aarch64").is_err());
        assert!(validate_acl_platforms("macos-aarch64", "linux-x86_64").is_err());
        assert!(validate_acl_platforms("unknown", "unknown").is_err());
    }
}

/// Validate representable names/values before scheduling writes. Receiver-side
/// checks remain necessary for refreshed source metadata and untrusted requests.
pub fn validate_xattr_destination(attributes: &ExtendedAttributes, platform: &str) -> Result<()> {
    for (name, value) in &attributes.values {
        if platform.starts_with("macos-") {
            let name = name
                .strip_prefix(b"user.")
                .context("macOS can receive only Linux user.* extended attributes")?;
            anyhow::ensure!(
                !name.is_empty()
                    && name.len() <= 127
                    && !name.contains(&0)
                    && name != b"com.apple.system.Security"
                    && name != b"com.apple.decmpfs",
                "invalid or storage-internal macOS extended attribute"
            );
        } else {
            anyhow::ensure!(
                name.len() <= 255 && value.len() <= 65536,
                "extended attribute exceeds Linux's name or value limit"
            );
        }
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod donor_attribute_tests {
    use super::*;

    /// A security label or system attribute a new file beside the target
    /// would get counts as much as one only the donor has.
    #[test]
    fn a_donor_lacking_an_attribute_new_files_get_is_not_linked() {
        let tree = crate::test_support::tempdir().unwrap();
        let donor = File::create(tree.path().join("donor")).unwrap();
        let fresh = |list: Option<AttributeList>| {
            donor_only_attributes(&donor, None, &mut || list.clone()).unwrap()
        };
        assert!(!fresh(Some(Vec::new())));
        assert!(fresh(Some(vec![(
            b"security.label".to_vec(),
            b"x".to_vec()
        )])));
        // What a new file gets cannot be learned.
        assert!(fresh(None));
        // ACLs are compared elsewhere.
        assert!(!fresh(Some(vec![(
            b"system.posix_acl_access".to_vec(),
            b"x".to_vec()
        )])));
    }
}
