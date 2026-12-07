//! `syq rsync --remove-source-files`: once the copy has finished, remove each
//! local source file whose copy it published, or found already up to date at
//! the destination, as rsync does. A file the copy skipped or failed stays,
//! as does every directory, symlink and special file. A dry run removes
//! nothing.
//!
//! Each file is removed only if it is still the file the copy read: the same
//! device, inode, size and modification time. Otherwise it stays and the
//! copy reports an error, as rsync does for a file that changed.

use super::Opts;
use crate::proto::{Entry, Kind, PathBytes};
use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// A source file the copy settled, as it was when the copy read it.
#[derive(Debug)]
pub(crate) struct Settled {
    path: PathBytes,
    dev: u64,
    ino: u64,
    size: u64,
    mtime: (i64, u32),
}

impl Opts {
    /// Record that the copy published `source`, read from `path`, or found
    /// it already at the destination, whose entry before the copy was
    /// `destination`.
    pub(crate) fn settled_source_file(
        &self,
        path: &[u8],
        source: &Entry,
        destination: Option<&Entry>,
    ) {
        let Some(settled) = &self.source_removals else {
            return;
        };
        // A copy of a file onto itself (another name for the same inode on
        // the same machine) must not remove what it copied to.
        let same_file = self.same_host
            && destination.is_some_and(|d| (d.dev, d.ino) == (source.dev, source.ino));
        if self.dry_run || source.kind != Kind::File || same_file {
            return;
        }
        settled
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(Settled {
                path: path.to_vec(),
                dev: source.dev,
                ino: source.ino,
                size: source.size,
                mtime: (source.mtime, source.mtime_nsec),
            });
    }

    /// Remove the settled source files, reporting each one that could not
    /// be removed as an error.
    pub(crate) fn remove_settled_sources(&self, progress: &crate::progress::Progress) {
        let Some(settled) = &self.source_removals else {
            return;
        };
        let mut settled = std::mem::take(
            &mut *settled
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        );
        settled.sort_by(|a, b| a.path.cmp(&b.path));
        settled.dedup_by(|later, earlier| later.path == earlier.path);
        for file in settled {
            let shown = String::from_utf8_lossy(&file.path).into_owned();
            match remove(&file) {
                Ok(()) => {
                    if self.verbose > 1 {
                        progress.println(&format!("removed source {shown}"));
                    }
                }
                Err(Refusal::Changed) => progress.error(&format!(
                    "syq: not removing source {shown}: it changed after it was copied"
                )),
                Err(Refusal::Io(error)) => {
                    progress.error(&format!("syq: remove source {shown}: {error}"))
                }
            }
        }
    }
}

enum Refusal {
    Changed,
    Io(io::Error),
}

impl From<io::Error> for Refusal {
    fn from(error: io::Error) -> Self {
        Refusal::Io(error)
    }
}

fn remove(file: &Settled) -> Result<(), Refusal> {
    let (parent, name) = match file.path.iter().rposition(|byte| *byte == b'/') {
        Some(0) => (b"/".as_slice(), &file.path[1..]),
        Some(index) => (&file.path[..index], &file.path[index + 1..]),
        None => (b".".as_slice(), file.path.as_slice()),
    };
    let parent = CString::new(parent).map_err(io::Error::from)?;
    let name = CString::new(name).map_err(io::Error::from)?;
    if name.as_bytes().is_empty() || matches!(name.as_bytes(), b"." | b"..") {
        return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
    }
    let fd = unsafe {
        libc::open(
            parent.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let directory = unsafe { OwnedFd::from_raw_fd(fd) };
    // Check and remove the entry through the same directory descriptor, so
    // only a rename within that directory can come between them.
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    crate::sys::retry_zero(|| unsafe {
        libc::fstatat(
            directory.as_raw_fd(),
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    })?;
    let stat = unsafe { stat.assume_init() };
    let unchanged = stat.st_mode & libc::S_IFMT == libc::S_IFREG
        && crate::sys::stat_dev(&stat) == file.dev
        && stat.st_ino == file.ino
        && stat.st_size as u64 == file.size
        && (stat.st_mtime, stat.st_mtime_nsec as u32) == file.mtime;
    if !unchanged {
        return Err(Refusal::Changed);
    }
    crate::sys::retry_zero(|| unsafe { libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), 0) })?;
    Ok(())
}
