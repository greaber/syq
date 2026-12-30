//! Something that copies remember about a server for a while.
//!
//! It is an empty file for each server in the cache directory. A copy works
//! without it.

use crate::state_file::{open_private_dir, DirRule, Durability, Publish};
use std::ffi::{CString, OsStr};
use std::fs::File;
use std::os::fd::AsRawFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub(super) const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// What is remembered about one server, if it is.
#[derive(Clone, Debug, Default)]
pub(super) struct Mark {
    /// Exists while it is remembered. None without a cache directory.
    pub(super) path: Option<PathBuf>,
    pub(super) counts: bool,
}

impl Mark {
    /// The one of this `kind` for what `server` says, in the user's `cache`. It counts
    /// for this long.
    pub(super) fn look_up(cache: &Path, kind: &str, server: &str, time: Duration) -> Self {
        use sha2::{Digest, Sha256};
        let name: String = Sha256::digest(server.as_bytes())[..16]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let path = cache.join("syq").join(kind).join(name);
        let exists = open_directory(&path, false).is_some() && path.symlink_metadata().is_ok();
        Self {
            counts: exists && is_recent(&path, time),
            path: Some(path),
        }
    }

    fn path_and_name(&self) -> Option<(&Path, &OsStr)> {
        let path = self.path.as_deref()?;
        Some((path, path.file_name()?))
    }

    /// Whether it is there now, as another copy may have changed that since `look_up`.
    pub(super) fn is_there(&self) -> bool {
        self.path
            .as_ref()
            .is_some_and(|path| path.symlink_metadata().is_ok())
    }

    /// Remember it from now on. Returns whether that worked.
    pub(super) fn set(&self) -> bool {
        let Some((path, name)) = self.path_and_name() else {
            return false;
        };
        let directory = open_directory(path, true);
        directory.is_some_and(|directory| write_mark(&directory, name).is_ok())
    }

    /// Forget it.
    pub(super) fn remove(&self) {
        let Some((path, name)) = self.path_and_name() else {
            return;
        };
        if let (Some(directory), Ok(name)) =
            (open_directory(path, false), CString::new(name.as_bytes()))
        {
            // SAFETY: a valid descriptor and a terminated name for the call.
            unsafe { libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), 0) };
        }
    }
}

/// The directory of `mark`, if only this user can change what is in it.
fn open_directory(mark: &Path, create: bool) -> Option<File> {
    let directory = mark.parent()?;
    let rule = if create {
        // Like the other caches here.
        let caches = directory.parent()?;
        std::fs::create_dir_all(caches.parent()?).ok()?;
        open_private_dir(caches, "cache directory", true, DirRule::Tighten).ok()??;
        DirRule::Tighten
    } else {
        DirRule::NoGroupOther
    };
    open_private_dir(directory, "cache directory", create, rule).ok()?
}

fn write_mark(directory: &File, name: &OsStr) -> std::io::Result<bool> {
    let (publish, durability) = (Publish::Replace, Durability::RenameOnly);
    crate::state_file::write_atomic_at(directory, name, b"", 0o600, publish, durability)
}

fn is_recent(mark: &Path, time: Duration) -> bool {
    std::fs::symlink_metadata(mark)
        .and_then(|mark| mark.modified())
        // A mark from the future was made before the clock was set back.
        .is_ok_and(|made| made.elapsed().is_ok_and(|age| age < time))
}
