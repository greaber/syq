//! Recreate a pack's entries beneath a directory, and list a pack.
//!
//! Extraction holds a descriptor for the destination and for each directory
//! entry it is inside, and creates every name relative to its parent's
//! descriptor. The format guarantees that each entry's parent is an earlier
//! directory entry, so no entry is ever reached through a symbolic link: a
//! link in the pack is never a parent, and a directory entry whose name
//! already exists as a link, or anything but a directory, is refused.
//!
//! Each file is written under a temporary name and renamed into place only
//! after its digest has been checked, so a damaged entry never replaces a
//! file. Entries before a damaged one stay extracted, and the command fails.
//!
//! Two entries in one directory whose names differ, such as `Foo` and
//! `foo`, can name the same file on a filesystem that ignores case or
//! Unicode form. Extraction remembers what it placed in each open directory
//! and refuses an entry whose name leads to an earlier entry's file, rather
//! than let it replace or merge with that entry.

use super::format::{Entry, Kind, Next, PackReader, Totals, IO_BUFFER};
use super::{fstat, identity, stat_at, Existing, Identity, TempNames};
use crate::completion_details::display_bytes;
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// A directory that later entries may go into.
struct Open {
    file: File,
    /// Set for a directory this extraction created; it gets the entry's
    /// permissions and time once it is complete. An existing directory
    /// keeps its own.
    created: Option<Entry>,
    placed: Placed,
}

impl Open {
    fn new(file: File, created: Option<Entry>) -> Self {
        Self {
            file,
            created,
            placed: Placed::default(),
        }
    }
}

/// The entries placed in one directory, by the file each name leads to,
/// with their names.
#[derive(Default)]
pub(super) struct Placed(HashMap<Identity, Box<[u8]>>);

impl Placed {
    /// Refuse the entry at `path` when its name in this directory leads to
    /// `found`, the file of an earlier entry placed under another name.
    pub(super) fn check(&self, found: Identity, path: &[u8]) -> Result<()> {
        if let Some(earlier) = self.0.get(&found) {
            let name = super::format::file_name(path);
            let mut earlier_path = path[..path.len() - name.len()].to_vec();
            earlier_path.extend_from_slice(earlier);
            bail!(
                "this filesystem treats its name as the same name as {}, also in the pack; it does not tell apart names that differ only in case or Unicode form",
                display_bytes(&earlier_path)
            );
        }
        Ok(())
    }

    pub(super) fn insert(&mut self, placed: Identity, name: &[u8]) {
        self.0.insert(placed, name.into());
    }
}

pub(super) fn extract(input: Box<dyn Read>, into: &Path) -> Result<Totals> {
    let mut reader = PackReader::new(input)?;
    let root = open_into(into)?;
    let mut extraction = Extraction {
        open: vec![Open::new(root, None)],
        names: TempNames::new()?,
        umask: crate::fsops::process_umask(),
        buffer: vec![0; IO_BUFFER],
    };
    let mut run = || loop {
        match reader.next()? {
            Next::End { closed, totals } => {
                extraction.close(closed)?;
                return Ok(totals);
            }
            Next::Entry { entry, closed } => {
                extraction.close(closed)?;
                extraction.entry(&mut reader, entry)?;
            }
        }
    };
    run().map_err(|error: anyhow::Error| {
        error.context(format!("extracting into {}", into.display()))
    })
}

/// Open the directory `into`, creating it and any missing parents. The
/// part of the path that exists is found as `open_caller_directory` finds
/// it; each missing directory is then created in its parent and opened
/// without following a symbolic link.
fn open_into(into: &Path) -> Result<File> {
    use std::path::Component;
    let components: Vec<_> = into.components().collect();
    let mut existing = components.len();
    let mut directory = loop {
        let prefix: std::path::PathBuf = components[..existing].iter().collect();
        let prefix = if prefix.as_os_str().is_empty() {
            Path::new(".").to_path_buf()
        } else {
            prefix
        };
        match crate::rooted::canonicalize_following_protected(&prefix) {
            Ok(real) => {
                break super::open_real_directory(&real)
                    .map_err(|error| super::not_a_directory(error, &prefix))?
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && existing > 0 => {
                existing -= 1;
            }
            Err(error) => {
                return Err(super::not_a_directory(error, &prefix))
                    .with_context(|| format!("cannot create {}", into.display()))
            }
        }
    };
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    for (index, component) in components.iter().enumerate().skip(existing) {
        let shown = || {
            components[..=index]
                .iter()
                .collect::<std::path::PathBuf>()
                .display()
                .to_string()
        };
        let name = match component {
            Component::Normal(name) => {
                let name = CString::new(name.as_bytes()).expect("paths have no NUL");
                // SAFETY: `name` is a NUL-terminated single component.
                if unsafe { libc::mkdirat(directory.as_raw_fd(), name.as_ptr(), 0o777) } != 0 {
                    let error = std::io::Error::last_os_error();
                    if error.kind() != std::io::ErrorKind::AlreadyExists {
                        return Err(error).with_context(|| format!("cannot create {}", shown()));
                    }
                }
                name
            }
            Component::ParentDir => c"..".to_owned(),
            _ => continue,
        };
        directory = match crate::sys::open_at(directory.as_raw_fd(), &name, flags, 0) {
            Ok(directory) => directory,
            Err(error) if matches!(error.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) => {
                bail!("{} exists and is not a directory", shown())
            }
            Err(error) => return Err(error).with_context(|| format!("cannot open {}", shown())),
        };
    }
    Ok(directory)
}

struct Extraction {
    /// The destination, then each directory entry the next entry may be
    /// in, innermost last.
    open: Vec<Open>,
    names: TempNames,
    umask: u32,
    buffer: Vec<u8>,
}

impl Extraction {
    fn parent(&self) -> RawFd {
        self.open
            .last()
            .expect("the destination stays open")
            .file
            .as_raw_fd()
    }

    fn entry(&mut self, reader: &mut PackReader, entry: Entry) -> Result<()> {
        let name =
            CString::new(super::format::file_name(&entry.path)).expect("pack paths have no NUL");
        let shown = || display_bytes(&entry.path);
        match entry.kind {
            Kind::Directory => {
                reader.finish_entry(&mut self.buffer)?;
                let open = self
                    .directory(&name, &entry)
                    .with_context(|| format!("cannot create directory {}", shown()))?;
                self.open.push(open);
            }
            Kind::Symlink => {
                reader.finish_entry(&mut self.buffer)?;
                self.symlink(&name, &entry)
                    .with_context(|| format!("cannot create symbolic link {}", shown()))?;
            }
            Kind::File => self.file(reader, &name, &entry)?,
        }
        Ok(())
    }

    /// Refuse a name that leads to an entry already placed in the current
    /// directory under another name.
    fn check_new(&self, found: Identity, entry: &Entry) -> Result<()> {
        let open = self.open.last().expect("the destination stays open");
        open.placed.check(found, &entry.path)
    }

    fn place(&mut self, placed: Identity, name: &CStr) {
        let open = self.open.last_mut().expect("the destination stays open");
        open.placed.insert(placed, name.to_bytes());
    }

    fn directory(&mut self, name: &CStr, entry: &Entry) -> Result<Open> {
        let parent = self.parent();
        // Owner access until the directory is complete; `close` applies
        // the entry's permissions.
        let mode = (entry.mode & 0o777) | 0o700;
        // SAFETY: `name` is a NUL-terminated single component.
        let created = unsafe { libc::mkdirat(parent, name.as_ptr(), mode as libc::mode_t) } == 0;
        if !created {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EEXIST) {
                return Err(error.into());
            }
        }
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let file = match crate::sys::open_at(parent, name, flags, 0) {
            Ok(file) => file,
            Err(error) if matches!(error.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) => {
                bail!("the name exists and is not a directory; extraction never writes through a symbolic link or replaces another entry with a directory")
            }
            Err(error) => return Err(error.into()),
        };
        let found = identity(&fstat(file.as_raw_fd())?);
        self.check_new(found, entry)?;
        self.place(found, name);
        Ok(Open::new(file, created.then(|| entry.clone())))
    }

    fn symlink(&mut self, name: &CStr, entry: &Entry) -> Result<()> {
        let parent = self.parent();
        let target = CString::new(entry.target.as_slice()).expect("pack targets have no NUL");
        let ((), temporary) = self.names.create(parent, name.to_bytes(), |temporary| {
            // SAFETY: both strings are NUL-terminated.
            if unsafe { libc::symlinkat(target.as_ptr(), parent, temporary.as_ptr()) } == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        })?;
        let staged = Staged::new(parent, &temporary, stat_at(parent, &temporary)?);
        set_times(parent, Some(&temporary), entry, libc::AT_SYMLINK_NOFOLLOW)?;
        self.publish(staged, name, entry)
    }

    fn file(&mut self, reader: &mut PackReader, name: &CStr, entry: &Entry) -> Result<()> {
        let parent = self.parent();
        let shown = || display_bytes(&entry.path);
        let flags =
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let (mut file, temporary) = self
            .names
            .create(parent, name.to_bytes(), |temporary| {
                crate::sys::open_at(parent, temporary, flags, entry.mode & 0o777)
            })
            .with_context(|| format!("cannot create {}", shown()))?;
        let staged = Staged::new(parent, &temporary, fstat(file.as_raw_fd())?);
        loop {
            let count = reader.read_content(&mut self.buffer)?;
            if count == 0 {
                break;
            }
            file.write_all(&self.buffer[..count])
                .with_context(|| format!("cannot write {}", shown()))?;
        }
        reader.finish_entry(&mut self.buffer)?;
        // Collect a delayed write error, as on NFS, before the file can
        // replace anything.
        crate::fsops::check_destination_writes(&file, Path::new(OsStr::from_bytes(&entry.path)))?;
        set_times(file.as_raw_fd(), None, entry, 0)
            .with_context(|| format!("cannot set the time of {}", shown()))?;
        drop(file);
        self.publish(staged, name, entry)
            .with_context(|| format!("cannot create {}", shown()))
    }

    /// Rename a staged file or link to `name`, which may replace only a
    /// file or a symbolic link that is not another entry of this pack.
    fn publish(&mut self, staged: Staged, name: &CStr, entry: &Entry) -> Result<()> {
        match super::existing_at(self.parent(), name)? {
            Existing::Missing => {}
            Existing::Replaceable(stat) => self.check_new(identity(&stat), entry)?,
            Existing::Directory(stat) => {
                self.check_new(identity(&stat), entry)?;
                bail!("a directory already has that name");
            }
            Existing::Special(stat, kind) => {
                self.check_new(identity(&stat), entry)?;
                bail!("{kind} already has that name; extraction replaces only files and symbolic links");
            }
        }
        let placed = staged.commit(name)?;
        self.place(placed, name);
        Ok(())
    }

    /// Finish the innermost `count` open directories.
    fn close(&mut self, count: usize) -> Result<()> {
        for _ in 0..count {
            assert!(
                self.open.len() > 1,
                "the structure check counts open directories"
            );
            let open = self.open.pop().expect("a directory is open");
            let Some(entry) = open.created else {
                continue;
            };
            let shown = || display_bytes(&entry.path);
            if entry.mode & 0o700 != 0o700 {
                let mode = entry.mode & 0o777 & !self.umask;
                // SAFETY: fchmod on a descriptor this extraction holds.
                if unsafe { libc::fchmod(open.file.as_raw_fd(), mode as libc::mode_t) } != 0 {
                    return Err(std::io::Error::last_os_error())
                        .with_context(|| format!("cannot set the permissions of {}", shown()));
                }
            }
            set_times(open.file.as_raw_fd(), None, &entry, 0)
                .with_context(|| format!("cannot set the time of {}", shown()))?;
        }
        Ok(())
    }
}

/// A temporary name that is removed unless it is renamed into place.
struct Staged<'a> {
    parent: RawFd,
    name: &'a CStr,
    /// The file this extraction staged at the name.
    identity: Identity,
}

impl<'a> Staged<'a> {
    fn new(parent: RawFd, name: &'a CStr, stat: libc::stat) -> Self {
        Self {
            parent,
            name,
            identity: identity(&stat),
        }
    }

    fn still_staged(&self) -> bool {
        stat_at(self.parent, self.name).is_ok_and(|stat| identity(&stat) == self.identity)
    }

    /// Rename the staged file to `name`, and return its identity.
    fn commit(self, name: &CStr) -> Result<Identity> {
        if !self.still_staged() {
            bail!("its temporary file was replaced while it was written");
        }
        // SAFETY: both names are single NUL-terminated components in `parent`.
        let renamed =
            unsafe { libc::renameat(self.parent, self.name.as_ptr(), self.parent, name.as_ptr()) };
        if renamed != 0 {
            let error = std::io::Error::last_os_error();
            if matches!(
                error.raw_os_error(),
                Some(libc::EISDIR | libc::ENOTEMPTY | libc::EEXIST)
            ) {
                bail!("a directory already has that name");
            }
            return Err(error.into());
        }
        let identity = self.identity;
        std::mem::forget(self);
        Ok(identity)
    }
}

impl Drop for Staged<'_> {
    fn drop(&mut self) {
        if self.still_staged() {
            // SAFETY: removes the temporary name this extraction created.
            unsafe { libc::unlinkat(self.parent, self.name.as_ptr(), 0) };
        }
    }
}

/// Set the entry's modification time, leaving the access time, on `fd`, or
/// on `name` in the directory `fd` when a name is given.
fn set_times(
    fd: RawFd,
    name: Option<&CStr>,
    entry: &Entry,
    flags: libc::c_int,
) -> std::io::Result<()> {
    let times = [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        libc::timespec {
            tv_sec: entry.mtime_sec as libc::time_t,
            tv_nsec: entry.mtime_nsec as _,
        },
    ];
    // SAFETY: `times` holds two timespecs and `name` is NUL-terminated.
    let result = unsafe {
        match name {
            Some(name) => libc::utimensat(fd, name.as_ptr(), times.as_ptr(), flags),
            None => libc::futimens(fd, times.as_ptr()),
        }
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Print each entry's path once it has been checked: directories end with a
/// slash. Fails at the first damaged or invalid entry.
pub(super) fn list(input: Box<dyn Read>, null: bool, output: &mut impl Write) -> Result<()> {
    let mut reader = PackReader::new(input)?;
    let mut buffer = vec![0; IO_BUFFER];
    loop {
        match reader.next()? {
            Next::End { .. } => return Ok(()),
            Next::Entry { entry, .. } => {
                reader.finish_entry(&mut buffer)?;
                output.write_all(&entry.path)?;
                if entry.kind == Kind::Directory {
                    output.write_all(b"/")?;
                }
                output.write_all(if null { b"\0" } else { b"\n" })?;
            }
        }
    }
}
