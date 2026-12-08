//! `syq rsync --remove-source-files`: once the copy has finished, remove each
//! local source file whose copy it published, or found already up to date at
//! the destination, as rsync does. A file the copy skipped or failed stays,
//! as does every directory, symlink and special file. A dry run removes
//! nothing.
//!
//! Each source's directory is the descriptor its registration holds, and
//! each file is found beneath that directory without following a symlink. A
//! file is removed only if it is still the file the copy read: the same
//! device, inode, size and modification time. Otherwise it stays and the copy
//! reports an error, as rsync does for a file that changed. So does a file
//! whose destination is the source file itself, reached by another name or
//! through another view of the same storage (`same_file`).

use super::Opts;
use crate::descriptor_broker::RegisteredRootId;
use crate::proto::{Kind, PathBytes, RegisteredPath, RegisteredSourceRoot};
use crate::rooted::{RelativePath, Root};
use crate::sched::ScannedFile;
use anyhow::{bail, Context, Result};
use std::ffi::CString;
use std::io;
use std::os::fd::AsRawFd;
use std::sync::{Mutex, OnceLock};

/// The source files a copy settled, and the source directories to remove
/// them from.
#[derive(Default)]
pub(crate) struct SourceRemovals {
    roots: OnceLock<Vec<PinnedRoot>>,
    settled: Mutex<Vec<Settled>>,
}

/// A source's directory: the selected directory, or a selected file's
/// parent.
struct PinnedRoot {
    id: RegisteredRootId,
    root: Root,
}

/// A source file the copy settled, as it was when the copy read it.
#[derive(Debug)]
struct Settled {
    /// The source path, for messages.
    path: PathBytes,
    source: RegisteredPath,
    dev: u64,
    ino: u64,
    size: u64,
    mtime: (i64, u32),
    /// The destination was this same file.
    same_file: bool,
}

impl SourceRemovals {
    /// Pin each source's directory: the descriptor registration of
    /// `registered` holds in the local source endpoint's `session`, so
    /// files are removed from the directories the copy read.
    pub(crate) fn pin(
        &self,
        session: &crate::descriptor_broker::DescriptorSessionSlot,
        registered: &[RegisteredSourceRoot],
    ) -> Result<()> {
        let mut roots = Vec::with_capacity(registered.len());
        for registered in registered {
            let directory = session
                .acquire(&registered.ticket)
                .context("pin a source directory for removal")?;
            roots.push(PinnedRoot {
                id: registered.selection.root(),
                root: Root::from_directory(directory)
                    .context("pin a source directory for removal")?,
            });
        }
        if self.roots.set(roots).is_err() {
            bail!("source directories were already pinned for removal");
        }
        Ok(())
    }
}

impl Opts {
    /// `settled_source_file` for a queued file job, whose source paths are
    /// built only when the copy removes source files.
    pub(crate) fn settled_source_job(
        &self,
        job: &crate::sched::FileJobData,
        destination: Option<&impl ScannedFile>,
    ) {
        if self.source_removals.is_some() {
            self.settled_source_file(&job.src(), &job.source(), &job.entry, destination);
        }
    }

    /// Record that the copy published `source`, read from `source_path`
    /// (`path` names it), or found it already at the destination, whose
    /// entry before the copy was `destination`.
    pub(crate) fn settled_source_file(
        &self,
        path: &[u8],
        source_path: &RegisteredPath,
        source: &impl ScannedFile,
        destination: Option<&impl ScannedFile>,
    ) {
        let Some(removals) = &self.source_removals else {
            return;
        };
        if self.dry_run || source.kind() != Kind::File {
            return;
        }
        let (dev, ino, ..) = source.identity();
        let same_file =
            destination.is_some_and(|destination| same_file(self.same_host, source, destination));
        removals
            .settled
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(Settled {
                path: path.to_vec(),
                source: source_path.clone(),
                dev,
                ino,
                size: source.size(),
                mtime: source.mtime(),
                same_file,
            });
    }

    /// Remove the settled source files, reporting each one that could not
    /// be removed as an error.
    pub(crate) fn remove_settled_sources(&self, progress: &crate::progress::Progress) {
        let Some(removals) = &self.source_removals else {
            return;
        };
        let mut settled = std::mem::take(
            &mut *removals
                .settled
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        );
        settled.sort_by(|a, b| a.path.cmp(&b.path));
        settled.dedup_by(|later, earlier| later.path == earlier.path);
        let roots = removals.roots.get().map(Vec::as_slice).unwrap_or_default();
        for file in settled {
            let shown = crate::completion_details::display_bytes(&file.path);
            let result = if file.same_file {
                Err(Refusal::SameFile)
            } else {
                match roots.iter().find(|root| root.id == file.source.root()) {
                    Some(pinned) => remove(&pinned.root, &file),
                    None => Err(Refusal::Io(io::Error::other(
                        "its source directory was not pinned",
                    ))),
                }
            };
            match result {
                Ok(()) => {
                    if self.verbose > 1 {
                        progress.println(&format!("removed source {shown}"));
                    }
                }
                Err(Refusal::Changed) => progress.error(&format!(
                    "syq: not removing source {shown}: it changed after it was copied"
                )),
                Err(Refusal::SameFile) => progress.error(&format!(
                    "syq: not removing source {shown}: the destination is the same file"
                )),
                Err(Refusal::Io(error)) => {
                    progress.error(&format!("syq: remove source {shown}: {error}"))
                }
            }
        }
    }
}

/// Whether `destination`, as the destination's scan found it, is the
/// source file itself. On one machine the device and inode say so. Through
/// another view of the same storage, such as `localhost:`, an NFS or Lustre
/// mount, or a second mount of one share on this machine, the device
/// differs, but the inode, size and change time (or, where a scan reports
/// no change time, modification time) match only for the same file.
fn same_file(same_host: bool, source: &impl ScannedFile, destination: &impl ScannedFile) -> bool {
    if destination.kind() != Kind::File {
        return false;
    }
    let (dev, ino, ctime, ctime_nsec) = source.identity();
    let (destination_dev, destination_ino, destination_ctime, destination_ctime_nsec) =
        destination.identity();
    if same_host && (destination_dev, destination_ino) == (dev, ino) {
        return true;
    }
    let source_ctime = (ctime, ctime_nsec);
    let destination_ctime = (destination_ctime, destination_ctime_nsec);
    let times_match = if source_ctime == (0, 0) || destination_ctime == (0, 0) {
        destination.mtime() == source.mtime()
    } else {
        destination_ctime == source_ctime
    };
    (destination_ino, destination.size()) == (ino, source.size()) && times_match
}

enum Refusal {
    Changed,
    SameFile,
    Io(io::Error),
}

impl From<io::Error> for Refusal {
    fn from(error: io::Error) -> Self {
        Refusal::Io(error)
    }
}

fn remove(root: &Root, file: &Settled) -> Result<(), Refusal> {
    let invalid = |_| io::Error::from(io::ErrorKind::InvalidInput);
    let relative = RelativePath::new(file.source.relative()).map_err(invalid)?;
    let (_, name) = relative.leaf().map_err(invalid)?;
    let name = CString::new(name).map_err(io::Error::from)?;
    // The directory the file is in, beneath the pinned source directory and
    // without following a symlink: a directory replaced by a symlink since
    // the copy read it is a change.
    let directory = root.parent_directory(&relative).map_err(|error| {
        match error
            .root_cause()
            .downcast_ref::<io::Error>()
            .and_then(io::Error::raw_os_error)
        {
            Some(libc::ELOOP | libc::ENOTDIR) => Refusal::Changed,
            Some(code) => Refusal::Io(io::Error::from_raw_os_error(code)),
            None => Refusal::Io(io::Error::other(format!("{error:#}"))),
        }
    })?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::Entry;

    fn file(dev: u64, ino: u64, size: u64, ctime: (i64, u32), mtime: (i64, u32)) -> Entry {
        Entry {
            path: Vec::new(),
            kind: Kind::File,
            size,
            mtime: mtime.0,
            mtime_nsec: mtime.1,
            mode: 0o644,
            uid: 0,
            gid: 0,
            rdev: 0,
            dev,
            ino,
            nlink: 1,
            ctime: ctime.0,
            ctime_nsec: ctime.1,
            link: None,
            atime: Default::default(),
            inode_metadata: None,
        }
    }

    #[test]
    fn same_file_across_devices_needs_inode_size_and_change_time() {
        let source = file(1, 42, 10, (100, 5), (90, 1));
        // One machine: device and inode decide.
        assert!(same_file(true, &source, &file(1, 42, 99, (0, 0), (0, 0))));
        assert!(!same_file(
            true,
            &source,
            &file(1, 43, 10, (100, 5), (90, 1))
        ));
        // A second mount of the same share on this machine has another
        // device number; the inode, size and change time still match.
        assert!(same_file(
            true,
            &source,
            &file(2, 42, 10, (100, 5), (90, 1))
        ));
        assert!(!same_file(
            true,
            &source,
            &file(2, 42, 10, (100, 6), (90, 1))
        ));
        // Another machine's view: its device differs.
        assert!(same_file(
            false,
            &source,
            &file(7, 42, 10, (100, 5), (90, 1))
        ));
        assert!(!same_file(
            false,
            &source,
            &file(7, 43, 10, (100, 5), (90, 1))
        ));
        assert!(!same_file(
            false,
            &source,
            &file(7, 42, 11, (100, 5), (90, 1))
        ));
        assert!(!same_file(
            false,
            &source,
            &file(7, 42, 10, (100, 6), (90, 1))
        ));
        // Without change times, the modification time stands in.
        let untimed = file(1, 42, 10, (0, 0), (90, 1));
        assert!(same_file(
            false,
            &untimed,
            &file(7, 42, 10, (0, 0), (90, 1))
        ));
        assert!(same_file(
            false,
            &untimed,
            &file(7, 42, 10, (100, 5), (90, 1))
        ));
        assert!(!same_file(
            false,
            &untimed,
            &file(7, 42, 10, (0, 0), (91, 1))
        ));
        // A directory is never the source file.
        let mut directory = file(1, 42, 10, (100, 5), (90, 1));
        directory.kind = Kind::Dir;
        assert!(!same_file(true, &source, &directory));
        // What a queued job keeps of a source file decides as its scanned
        // entry does.
        let destinations = [
            file(1, 42, 99, (0, 0), (0, 0)),
            file(1, 43, 10, (100, 5), (90, 1)),
            file(2, 42, 10, (100, 5), (90, 1)),
            file(2, 42, 10, (100, 6), (90, 1)),
            file(7, 42, 10, (0, 0), (90, 1)),
            file(7, 42, 10, (0, 0), (91, 1)),
            file(7, 42, 11, (100, 5), (90, 1)),
            directory,
        ];
        for scanned in [&source, &untimed] {
            let kept = crate::sched::SourceFile::from(scanned.clone());
            for destination in &destinations {
                let kept_destination = crate::sched::Destination::from(destination.clone());
                for same_host in [false, true] {
                    let same = same_file(same_host, scanned, destination);
                    assert_eq!(same_file(same_host, &kept, destination), same);
                    assert_eq!(same_file(same_host, &kept, &kept_destination), same);
                    assert_eq!(same_file(same_host, scanned, &kept_destination), same);
                }
            }
        }
    }
}
