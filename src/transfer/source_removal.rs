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
//!
//! Where that takes a while, several threads do it, and what became of each
//! file is still reported in the order of their paths.
//!
//! The copy of a `syq mv` settles its files at the same points, but only tells
//! which they are (`ResultsWriter::emit_sources`).

use super::looked_up::LookedUp;
use super::Opts;
use crate::deletion::DirectoryBatch;
use crate::descriptor_broker::RegisteredRootId;
use crate::native_rm::{source_key, source_lookalike_key, Looks};
use crate::proto::{Entry, Kind, PathBytes, RegisteredPath, RegisteredSourceRoot};
use crate::rooted::{RelativePath, Root};
use crate::sched::ScannedFile;
use anyhow::{bail, Context, Result};
use std::collections::HashSet;
use std::ffi::CString;
use std::io;
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex, OnceLock};

/// How many files are removed before what became of them is reported.
const ROUND: usize = 4096;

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
    root: Arc<Root>,
}

/// A file of a move that can be its own destination.
#[derive(Debug)]
pub(crate) struct Doubtful {
    pub path: PathBytes,
    pub source: RegisteredPath,
    pub destination: PathBytes,
    /// Its device, inode and change time as it was copied, its looks, and whether
    /// these alone can tell it.
    pub copied: (u64, u64, i64, u32),
    pub looks: (Looks, bool),
}

/// What a last look at a doubtful file and at its destination says.
#[derive(Debug, PartialEq)]
pub(super) enum Verdict {
    /// It is its own destination.
    Itself,
    /// It has changed since it was copied. It can have done so just now, after its
    /// destination was looked at.
    Changed,
    /// It is another file, with these looks. If it can get another inode number and
    /// still is, they alone tell it.
    Another((Looks, bool)),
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
                    .context("pin a source directory for removal")?
                    .into(),
            });
        }
        if self.roots.set(roots).is_err() {
            bail!("source directories were already pinned for removal");
        }
        Ok(())
    }
}

impl Opts {
    /// Whether what a copy found at the destination of `source` is `source`
    /// itself. A copy must not write that on one machine. A move would go on to
    /// remove it, so it also has to notice another view of the same storage.
    pub(super) fn is_itself(&self, source: &Entry, destination: &Entry) -> bool {
        if self.same_host && (destination.dev, destination.ino) == (source.dev, source.ino) {
            return true;
        }
        self.moving
            && !self.are_apart(source.dev, destination.dev)
            && same_file(self.same_host, source, destination)
    }

    /// Whether a symlink or special file of a move is what was `found` at its
    /// destination, but for its change time and number of links: the copy can have
    /// replaced a link of it, and so changed both. Hard links of these are too rare
    /// for another one with the same number to have such.
    pub(super) fn is_itself_relinked(&self, source: &Entry, found: &Entry) -> bool {
        source.nlink != found.nlink
            && (source.ino, source.kind, source.rdev) == (found.ino, found.kind, found.rdev)
            && source.link == found.link
            && !self.are_apart(source.dev, found.dev)
    }

    /// Whether these are the devices of two local filesystems, which hold nothing
    /// together. But they can number what they hold alike, and two directories
    /// can have been made at one time.
    fn are_apart(&self, one: u64, other: u64) -> bool {
        let devices = self.local_devices.get();
        let local = |device| devices.is_some_and(|devices| devices.contains(device));
        one != other && [one, other].iter().all(local)
    }

    /// `settled_source_file` for a queued file job, whose source paths are
    /// built only when the copy's source files are to be removed.
    pub(crate) fn settled_source_job(
        &self,
        progress: &crate::progress::Progress,
        job: &crate::sched::FileJobData,
        destination: Option<&impl ScannedFile>,
    ) {
        if self.moving {
            let found = destination.map(|found| (found.identity().0, found.identity().1));
            let ends = || (job.source(), job.dst());
            let looks = (looks_of(&job.entry), true);
            self.moved_file(
                progress,
                job.src(),
                ends,
                job.entry.identity(),
                looks,
                found,
            );
        }
        if self.source_removals.is_some() {
            self.settled_source_file(&job.src(), &job.source(), &job.entry, destination);
        }
    }

    /// Tell `syq mv`, if this is its copy, that the file that it was to copy from
    /// `path` is at the destination. `source` is that file's device, inode and
    /// change time, `looks` what else tells it, and whether that can do so alone, and
    /// `found` the device and inode of what was at its destination before. `ends` gives
    /// both places.
    ///
    /// What was there with the file's inode number can be the file itself, even if
    /// `is_itself` said no: something can have changed the file before that was
    /// looked at, as the copy does by replacing a link of it. So look again at the
    /// end. An NFS client that then shows the present state helps as well, but it
    /// can show the old one for a minute.
    pub(super) fn moved_file(
        &self,
        progress: &crate::progress::Progress,
        path: PathBytes,
        ends: impl FnOnce() -> (RegisteredPath, PathBytes),
        source: (u64, u64, i64, u32),
        looks: (Looks, bool),
        found: Option<(u64, u64)>,
    ) {
        let same_number = |(dev, ino)| ino == source.1 && !self.are_apart(source.0, dev);
        // A memory card can have given the file another number before that.
        let card = self.is_card(source.0);
        if found.is_some_and(|found| card || same_number(found)) {
            let (from, destination) = ends();
            self.doubtful.lock().unwrap().push(Doubtful {
                path,
                source: from,
                destination,
                copied: source,
                looks,
            });
            return;
        }
        // So can SSHFS, and the destination can show the same file with a number of
        // its own. If anything was there, only the file's number is certain enough.
        let alone = looks.1 && found.is_none() && !self.numbers_files(source.0);
        tell_moved(progress, &path, source, (looks.0, alone));
    }

    /// What `file` is, going by a last look at it and at its destination.
    pub(super) fn judge(&self, file: &Doubtful, now: &Entry, there: &Entry) -> Verdict {
        if self.is_itself(now, there) {
            return Verdict::Itself;
        }
        let card = self.is_card(now.dev) && now.dev == file.copied.0;
        let (looks, alone) = file.looks;
        let same = (card && alone) || now.identity() == file.copied;
        if !same || looks != looks_of(now) {
            return Verdict::Changed;
        }
        // On one card, the file can even have got another number between these two
        // looks. Then only the number that it has when it is removed can still save
        // it, so the move must not know it by its looks.
        let elsewhere = now.dev != there.dev || self.numbered_destination.get() == Some(&there.dev);
        Verdict::Another((looks, alone && card && elsewhere))
    }

    /// Tell of those of the `doubtful` files that are not their own destinations.
    pub(super) fn tell_of_doubtful_files(
        &self,
        progress: &crate::progress::Progress,
        source: &mut dyn crate::conn::Conn,
        destination: &mut dyn crate::conn::Conn,
    ) -> Result<()> {
        let files = std::mem::take(&mut *self.doubtful.lock().unwrap());
        if files.is_empty() {
            return Ok(());
        }
        let targets = files.iter().map(|file| file.destination.clone()).collect();
        let there = super::looked_up::look_up_many(destination, targets)?;
        #[cfg(debug_assertions)]
        crate::fsops::test_race_barrier(
            "SYQ_TEST_SECOND_LOOK_READY_FILE",
            "SYQ_TEST_SECOND_LOOK_CONTINUE_FILE",
            "second look at the sources",
        )?;
        // The sources come last. One that is still as it was copied then was so all
        // the time, also when its destination was looked at (`Verdict::Changed`).
        let paths = files.iter().map(|file| file.path.clone()).collect();
        let sources = files.iter().map(|file| file.source.clone()).collect();
        let now = super::stat_many_registered(source, paths, Some(sources), false);
        // A named one that is gone by now fails the lookup of all. Then all stay.
        let now = now.unwrap_or_else(|_| vec![None; files.len()]);
        for (file, looks) in files.iter().zip(now.iter().zip(&there)) {
            let (now, there) = match looks {
                (Some(now), LookedUp::Found(there)) => (now, there),
                (_, LookedUp::Unread(error)) => {
                    progress.error_classified(
                        &format!(
                            "syq: keeping {}: cannot inspect destination {}: {error}",
                            crate::output::display_name(&file.path),
                            self.display_target(&file.destination)
                        ),
                        Some("io"),
                        super::wire_os_kind(error),
                    );
                    continue;
                }
                (None, _) | (_, LookedUp::Absent) => continue,
            };
            match self.judge(file, now, there) {
                Verdict::Itself if !self.quiet => progress.eprintln(&format!(
                    "syq: keeping {}: it looks like its own destination",
                    crate::output::display_name(&file.path)
                )),
                Verdict::Itself | Verdict::Changed => {}
                Verdict::Another(looks) => tell_moved(progress, &file.path, file.copied, looks),
            }
        }
        Ok(())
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
        for files in settled.chunks(ROUND) {
            for (file, result) in files.iter().zip(remove_all(roots, files)) {
                let shown = crate::output::display_name(&file.path);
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
}

pub(super) fn looks_of(file: &impl ScannedFile) -> Looks {
    (file.size(), file.mtime())
}

/// Tell `syq mv`, if this is its copy, that the file it was to copy from `path`
/// is at the destination. `source` is that file's device, inode and change time.
/// Its `looks` alone tell it as well, if it can get another inode number.
fn tell_moved(
    progress: &crate::progress::Progress,
    path: &[u8],
    (dev, ino, ..): (u64, u64, i64, u32),
    (looks, alone): (Looks, bool),
) {
    if let Some(results) = progress.results_writer() {
        let identity = (dev, ino, crate::sys::MODE_REGULAR);
        results.emit_source(|| source_key(path, b"", identity, looks));
        let other = alone.then(|| source_lookalike_key(path, b"", identity, looks));
        if let Some(other) = other.flatten() {
            results.emit_source(|| other);
        }
    }
}

/// Remove `files` from the directories they were read from, and say what
/// became of each, in order.
fn remove_all(roots: &[PinnedRoot], files: &[Settled]) -> Vec<Result<(), Refusal>> {
    remove_each(roots, files, |turns, file| remove_from(roots, turns, file))
}

/// `remove` each of `files`, in runs of which several are removed at a time
/// where that takes a while.
fn remove_each(
    roots: &[PinnedRoot],
    files: &[Settled],
    remove: impl Fn(&mut DirectoryBatch, &Settled) -> Result<(), Refusal> + Sync,
) -> Vec<Result<(), Refusal>> {
    let mut results = Vec::with_capacity(files.len());
    let mut left = files;
    while !left.is_empty() {
        let (run, later) = left.split_at(distinct(roots, left));
        let turns = DirectoryBatch::default;
        let mut removed = crate::fsops::look_up_each_with(run, turns, &remove);
        // Each thread opens a directory, so together they can need more
        // descriptors than there are.
        let short = |result: &Result<(), Refusal>| match result {
            Err(Refusal::Io(error)) => crate::resources::is_shortage(error),
            _ => false,
        };
        if removed.iter().any(short) {
            crate::fsops::wait_for_metadata_pool();
            for (file, result) in run.iter().zip(&mut removed) {
                if short(result) {
                    *result = remove(&mut DirectoryBatch::default(), file);
                }
            }
        }
        results.extend(removed);
        left = later;
    }
    results
}

/// How many of `files`, from the first, are certain to be different entries.
///
/// One entry can be there twice, by paths spelled differently or through two
/// mounts. If both were checked before one is removed, the other could then
/// remove a file that was created in its place. Only on one device, and where
/// inode numbers can be relied on (`Profile::link_counts_trusted`), do different
/// numbers tell that this cannot happen. Any other file goes by itself.
fn distinct(roots: &[PinnedRoot], files: &[Settled]) -> usize {
    let Some(first) = files.first() else {
        return 0;
    };
    let root = roots.iter().find(|root| root.id == first.source.root());
    let relied_on = root.is_some_and(|PinnedRoot { root, .. }| {
        root.identity().dev == first.dev && root.link_counts_trusted()
    });
    if !relied_on {
        return 1;
    }
    let mut inodes = HashSet::new();
    let distinct = |file: &&Settled| file.dev == first.dev && inodes.insert(file.ino);
    files.iter().take_while(distinct).count()
}

fn remove_from(
    roots: &[PinnedRoot],
    turns: &mut DirectoryBatch,
    file: &Settled,
) -> Result<(), Refusal> {
    if file.same_file {
        return Err(Refusal::SameFile);
    }
    match roots.iter().find(|root| root.id == file.source.root()) {
        Some(pinned) => remove(turns, &pinned.root, file),
        None => Err(Refusal::Io(io::Error::other(
            "its source directory was not pinned",
        ))),
    }
}

/// Whether `destination`, as the destination's scan found it, is the
/// source file itself, or the source directory or symlink. On one machine the
/// device and inode say so. Through another view of the same storage, such as
/// `localhost:`, an NFS or Lustre mount, or a second mount of one share on this
/// machine, the device differs, but the inode, size and change time (or, where
/// a scan reports no change time, modification time) match only for the same
/// file. SMB shows times in steps of 100 nanoseconds.
fn same_file(same_host: bool, source: &impl ScannedFile, destination: &impl ScannedFile) -> bool {
    if destination.kind() != source.kind() {
        return false;
    }
    let (dev, ino, ctime, ctime_nsec) = source.identity();
    let (destination_dev, destination_ino, destination_ctime, destination_ctime_nsec) =
        destination.identity();
    if same_host && (destination_dev, destination_ino) == (dev, ino) {
        return true;
    }
    if (source.link(), source.rdev()) != (destination.link(), destination.rdev()) {
        return false;
    }
    let source_ctime = (ctime, ctime_nsec);
    let destination_ctime = (destination_ctime, destination_ctime_nsec);
    let step = |(seconds, nanoseconds): (i64, u32)| (seconds, nanoseconds / 100);
    let times_match = if source_ctime == (0, 0) || destination_ctime == (0, 0) {
        step(destination.mtime()) == step(source.mtime())
    } else {
        step(destination_ctime) == step(source_ctime)
    };
    (destination_ino, destination.size()) == (ino, source.size()) && times_match
}

#[derive(Debug)]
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

/// Remove `file`. `turns` limits how many threads remove small files in one
/// directory at a time.
fn remove(turns: &mut DirectoryBatch, root: &Arc<Root>, file: &Settled) -> Result<(), Refusal> {
    let invalid = |_| io::Error::from(io::ErrorKind::InvalidInput);
    let relative = RelativePath::new(file.source.relative()).map_err(invalid)?;
    let (_, name) = relative.leaf().map_err(invalid)?;
    let name = CString::new(name).map_err(io::Error::from)?;
    // This can wait for other threads, so it comes before every check.
    turns
        .before_unlink(root, &relative, file.size)
        .map_err(invalid)?;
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
    // The size and the time can match an empty copy. This can take a while, so it
    // comes before the last check.
    if file.size == 0 && root.may_understate_sizes_on(file.dev) {
        let opened = root.open_regular_read(&relative);
        opened
            .and_then(|opened| crate::fsops::refuse_understated_size(&opened))
            .map_err(|error| io::Error::other(format!("{error:#}")))?;
    }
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
            &file(2, 42, 10, (100, 105), (90, 1))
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
            &file(7, 42, 10, (100, 105), (90, 1))
        ));
        // SMB shows the same time in coarser steps.
        assert!(same_file(
            false,
            &source,
            &file(7, 42, 10, (100, 0), (90, 0))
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
        // Two symlinks can be as old and have one number on two machines.
        let link = |target: &str| Entry {
            kind: Kind::Symlink,
            link: Some(target.as_bytes().to_vec()),
            ..source.clone()
        };
        assert!(same_file(false, &link("a"), &link("a")));
        assert!(!same_file(false, &link("a"), &link("b")));
        // What a queued job keeps of a source file decides as its scanned
        // entry does.
        let destinations = [
            file(1, 42, 99, (0, 0), (0, 0)),
            file(1, 43, 10, (100, 5), (90, 1)),
            file(2, 42, 10, (100, 5), (90, 1)),
            file(2, 42, 10, (100, 105), (90, 1)),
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

    /// Files are each removed only as the copy read them, and what became of
    /// them is told in their order.
    #[test]
    fn files_removed_together_are_each_checked_and_told_in_order() {
        check_removals(remove_all);
    }

    /// The same where every file goes to another thread than the one before.
    #[cfg(target_os = "linux")]
    #[test]
    fn files_removed_by_many_threads_are_each_checked() {
        check_removals(|roots, files| {
            crate::fsops::on_metadata_pool_for_test(files, |file| {
                remove_from(roots, &mut DirectoryBatch::default(), file)
            })
        });
    }

    /// A source given twice, by paths spelled differently or through two mounts,
    /// is removed once. A file that is created in the place of one that was just
    /// removed stays.
    #[test]
    fn a_file_that_takes_the_place_of_a_removed_one_stays() {
        use crate::fsops::Profile;
        use std::os::unix::fs::MetadataExt;
        let id = |number: u64| serde_json::from_value::<RegisteredRootId>(number.into()).unwrap();
        // How far the device and inode numbers of the other path are from these.
        // They differ on one device only where they cannot be relied on.
        let (known, unknown) = (Profile::LOCAL, Profile::CONSERVATIVE);
        for (other, profile, together) in [
            ((0, 0), known, 100),
            ((1, 0), known, 100),
            ((1, 1 << 40), known, 100),
            ((0, 1 << 40), unknown, 1),
        ] {
            let temp = crate::test_support::tempdir().unwrap();
            let base = temp.path();
            let roots = [1, 2].map(|number| PinnedRoot {
                id: id(number),
                root: Arc::new(Root::open(base).unwrap()),
            });
            let mut files = Vec::new();
            for (number, (dev, ino)) in [(1, (0, 0)), (2, other)] {
                for index in 0..100 {
                    let name = format!("f{index:03}");
                    let path = base.join(&name);
                    if number == 1 {
                        std::fs::write(&path, b"copied").unwrap();
                    }
                    let seen = std::fs::metadata(&path).unwrap();
                    files.push(Settled {
                        path: format!("{number}/{name}").into_bytes(),
                        source: RegisteredPath::new(id(number), name.into_bytes()).unwrap(),
                        dev: seen.dev() + dev,
                        ino: seen.ino() + ino,
                        size: seen.len(),
                        mtime: (seen.mtime(), seen.mtime_nsec() as u32),
                        same_file: false,
                    });
                }
            }
            for root in &roots {
                root.root.assume_profile_for_test(profile);
            }
            assert_eq!(distinct(&roots, &files), together);
            // What is on another device than its root goes by itself.
            let after = if other.0 == 0 { together } else { 1 };
            assert_eq!(distinct(&roots, &files[100..]), after);
            let busy = Mutex::new(HashSet::new());
            let results = remove_each(&roots, &files, |turns, file| {
                let name = String::from_utf8(file.source.relative().to_vec()).unwrap();
                assert!(busy.lock().unwrap().insert(name.clone()), "both at once");
                // Long enough for other threads to join.
                std::thread::sleep(std::time::Duration::from_millis(2));
                // The other path shows its own numbers here too.
                let (dev, ino) = if file.source.root() == id(2) {
                    other
                } else {
                    (0, 0)
                };
                let seen = Settled {
                    path: file.path.clone(),
                    source: file.source.clone(),
                    dev: file.dev - dev,
                    ino: file.ino - ino,
                    ..*file
                };
                let result = remove_from(&roots, turns, &seen);
                if result.is_ok() {
                    let created = std::fs::File::create_new(base.join(&name)).unwrap();
                    created.set_len(1).unwrap();
                }
                assert!(busy.lock().unwrap().remove(&name));
                result
            });
            assert!(results[..100].iter().all(Result::is_ok));
            for result in &results[100..] {
                assert!(
                    matches!(result, Err(Refusal::Changed)),
                    "{other:?}: {result:?}"
                );
            }
            assert_eq!(std::fs::read_dir(base).unwrap().count(), 100);
        }
    }

    fn check_removals(remove_all: impl Fn(&[PinnedRoot], &[Settled]) -> Vec<Result<(), Refusal>>) {
        use std::os::unix::fs::{symlink, MetadataExt};
        let temp = crate::test_support::tempdir().unwrap();
        let base = temp.path();
        let id = |number: u64| serde_json::from_value::<RegisteredRootId>(number.into()).unwrap();
        let root = || Arc::new(Root::open(base).unwrap());
        let roots = [
            PinnedRoot {
                id: id(1),
                root: root(),
            },
            PinnedRoot {
                id: id(2),
                root: root(),
            },
        ];
        let mut files = Vec::new();
        for index in 0..200 {
            let relative = format!("d{}/f{index:03}", index / 40);
            let path = base.join(&relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            // Some are too large to wait for others in their directory.
            let size = if index % 10 == 0 { 200_000 } else { index };
            std::fs::write(&path, vec![1; size]).unwrap();
            let seen = std::fs::metadata(&path).unwrap();
            files.push(Settled {
                path: relative.clone().into_bytes(),
                source: RegisteredPath::new(id(1 + index as u64 % 2), relative.into_bytes())
                    .unwrap(),
                dev: seen.dev(),
                ino: seen.ino(),
                size: seen.len(),
                mtime: (seen.mtime(), seen.mtime_nsec() as u32),
                same_file: index == 7,
            });
        }
        let path = |index: usize| base.join(format!("d{}/f{index:03}", index / 40));
        // One edited, one replaced by a file like it, one by a symlink to such
        // a file, one gone, and a directory replaced by a symlink to itself.
        std::fs::write(path(11), b"edited since the copy").unwrap();
        let replace = |index: usize| {
            let seen = std::fs::metadata(path(index)).unwrap();
            std::fs::rename(path(index), base.join(format!("old{index}"))).unwrap();
            let new = std::fs::File::create(path(index)).unwrap();
            new.set_len(seen.len()).unwrap();
            new.set_modified(seen.modified().unwrap()).unwrap();
        };
        replace(12);
        std::fs::rename(path(13), base.join("old13")).unwrap();
        symlink("../old13", path(13)).unwrap();
        std::fs::remove_file(path(14)).unwrap();
        std::fs::rename(base.join("d3"), base.join("moved")).unwrap();
        symlink("moved", base.join("d3")).unwrap();
        for again in [false, true] {
            let results = remove_all(&roots, &files);
            assert_eq!(results.len(), files.len());
            for (index, result) in results.iter().enumerate() {
                let as_expected = match (index, result) {
                    (7, Err(Refusal::SameFile)) => true,
                    (11..=13 | 120..160, Err(Refusal::Changed)) => true,
                    (7 | 11..=13 | 120..160, _) => false,
                    // These were removed the first time, or had gone before.
                    (_, Err(Refusal::Io(error))) => {
                        (again || index == 14) && error.kind() == io::ErrorKind::NotFound
                    }
                    (_, Ok(())) => !again && index != 14,
                    _ => false,
                };
                assert!(as_expected, "{again} {index}: {result:?}");
            }
        }
        let left = |path: &str| std::fs::read_dir(base.join(path)).unwrap().count();
        assert_eq!(
            ["d0", "d1", "d2", "moved", "d4"].map(left),
            [4, 0, 0, 40, 0]
        );
        assert_eq!(std::fs::read(path(11)).unwrap(), b"edited since the copy");
        assert!(base.join("old12").exists() && base.join("old13").exists());
    }
}
