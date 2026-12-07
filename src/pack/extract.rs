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

use super::format::{Entry, Kind, Next, PackReader, Totals, IO_BUFFER};
use super::TempNames;
use crate::completion_details::display_bytes;
use anyhow::{bail, Context, Result};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::path::Path;

/// A directory that later entries may go into.
struct Open {
    file: File,
    /// Set for a directory this extraction created; it gets the entry's
    /// permissions and time once it is complete. An existing directory
    /// keeps its own.
    created: Option<Entry>,
}

pub(super) fn extract(input: Box<dyn Read>, into: &Path) -> Result<Totals> {
    std::fs::create_dir_all(into).with_context(|| format!("cannot create {}", into.display()))?;
    let root = File::open(into).with_context(|| format!("cannot open {}", into.display()))?;
    if !root.metadata()?.is_dir() {
        bail!("{} is not a directory", into.display());
    }
    let mut reader = PackReader::new(input)?;
    let mut extraction = Extraction {
        root,
        open: Vec::new(),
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

struct Extraction {
    root: File,
    open: Vec<Open>,
    names: TempNames,
    umask: u32,
    buffer: Vec<u8>,
}

impl Extraction {
    fn parent(&self) -> RawFd {
        self.open
            .last()
            .map_or(self.root.as_raw_fd(), |open| open.file.as_raw_fd())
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
        Ok(Open {
            file,
            created: created.then(|| entry.clone()),
        })
    }

    fn symlink(&mut self, name: &CStr, entry: &Entry) -> Result<()> {
        let parent = self.parent();
        let target = CString::new(entry.target.as_slice()).expect("pack targets have no NUL");
        let temporary = loop {
            let temporary = CString::new(self.names.next(name.to_bytes())).expect("no NUL");
            // SAFETY: both strings are NUL-terminated.
            if unsafe { libc::symlinkat(target.as_ptr(), parent, temporary.as_ptr()) } == 0 {
                break temporary;
            }
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EEXIST) {
                return Err(error.into());
            }
        };
        let staged = Staged {
            parent,
            name: &temporary,
        };
        set_times(parent, Some(&temporary), entry, libc::AT_SYMLINK_NOFOLLOW)?;
        staged.commit(name)
    }

    fn file(&mut self, reader: &mut PackReader, name: &CStr, entry: &Entry) -> Result<()> {
        let parent = self.parent();
        let shown = || display_bytes(&entry.path);
        let flags =
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let (mut file, temporary) = loop {
            let temporary = CString::new(self.names.next(name.to_bytes())).expect("no NUL");
            match crate::sys::open_at(parent, &temporary, flags, entry.mode & 0o777) {
                Ok(file) => break (file, temporary),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => {
                    return Err(error).with_context(|| format!("cannot create {}", shown()))
                }
            }
        };
        let staged = Staged {
            parent,
            name: &temporary,
        };
        loop {
            let count = reader.read_content(&mut self.buffer)?;
            if count == 0 {
                break;
            }
            file.write_all(&self.buffer[..count])
                .with_context(|| format!("cannot write {}", shown()))?;
        }
        reader.finish_entry(&mut self.buffer)?;
        set_times(file.as_raw_fd(), None, entry, 0)
            .with_context(|| format!("cannot set the time of {}", shown()))?;
        drop(file);
        staged
            .commit(name)
            .with_context(|| format!("cannot replace {}", shown()))
    }

    /// Finish the innermost `count` open directories.
    fn close(&mut self, count: usize) -> Result<()> {
        for _ in 0..count {
            let open = self
                .open
                .pop()
                .expect("the structure check counts open directories");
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
}

impl Staged<'_> {
    fn commit(self, name: &CStr) -> Result<()> {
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
        std::mem::forget(self);
        Ok(())
    }
}

impl Drop for Staged<'_> {
    fn drop(&mut self) {
        // SAFETY: removes the temporary name this extraction created.
        unsafe { libc::unlinkat(self.parent, self.name.as_ptr(), 0) };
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
