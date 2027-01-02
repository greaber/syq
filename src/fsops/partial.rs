use super::*;
use crate::write_gate::HeldFile;
use std::borrow::Cow;

/// Bytes of a source a grouped comparison reads at once, rounded down to
/// whole comparison blocks, or one block when blocks are larger.
const DIFFERING_READ_CHUNK: u64 = 1 << 20;

/// The most files that are read as they are listed (`FsOps::read_listed`),
/// which a receiver would have copied with one worker, and how long that may
/// delay the listing. Several workers read faster where it takes this long.
pub(crate) const LISTED_FILES: usize = 128;
pub(crate) const LISTED_READING: std::time::Duration = std::time::Duration::from_millis(25);

impl ContentsAhead {
    /// Whether the receiver wants the contents of this entry.
    pub(crate) fn includes(&self, entry: &Entry) -> bool {
        entry.kind == Kind::File
            && entry.size <= self.largest
            && (entry.path.is_empty() || !self.only_sources)
            && self.since < Some((entry.ctime, entry.ctime_nsec))
    }

    /// Whether these files are few, and take no more than the receiver asked for
    /// together with their attributes.
    pub(crate) fn admits<'a>(&self, mut files: impl Iterator<Item = &'a Entry>) -> bool {
        let attributes = |entry: &Entry| {
            let attributes = entry.inode_metadata.as_ref();
            attributes.map_or(0, |attributes| attributes.size_hint()) as u64
        };
        let mut count = 0;
        let total = files.try_fold(0u64, |total, entry| {
            count += 1;
            let left = u64::from(self.bytes).checked_sub(total)?;
            let left = left.checked_sub(entry.size)?;
            left.checked_sub(attributes(entry))?;
            Some(total + entry.size + attributes(entry))
        });
        total.is_some() && count <= LISTED_FILES
    }
}

/// What `--in-place=update` would have done to a file it refuses
/// (`vouch::replace_required`).
const UPDATE_IN_PLACE: &str = "update it in place";

// The root profile is cached. Only inspect the directory for a
// local filesystem without hard links. A refused operation can also
// change the profile. Do not query a network server in that case.
// Another volume may be mounted under the root.
#[cfg(target_os = "linux")]
pub(super) fn fat_directory(root: &Root, name: &RelativePath) -> Option<fs::Metadata> {
    if root.profile().hard_links || root.on_network_file_system() {
        return None;
    }
    let dir = root.parent_directory(name).ok()?;
    let info = dir.metadata().ok()?;
    if info.dev() != root.identity().dev {
        return None;
    }
    let (_, mount) = opened_file_system(&dir).ok()?;
    let kind = fs_caps::type_facts(mount.file_system_type).kind;
    matches!(kind, fs_caps::FAT_KIND | "exfat").then_some(info)
}

/// Keep the existing small-file policy even for in-place copies and when
/// the user requests several workers.
#[cfg(target_os = "linux")]
const CROSS_FS_SMALL_FILE: u64 = 2 << 20;

/// Let different files supply the parallelism on an NFS read. A lone
/// file or a large one in a mixed tree can use several range readers.
/// If memory only allows one, splitting a large file would just retire
/// the other workers for the rest of the tree.
#[cfg(target_os = "linux")]
pub(super) fn nfs_read_copy(
    source: FileSystemTraits,
    destination: FileSystemTraits,
    size: u64,
    multiple: bool,
    staged_auto_or_one: bool,
    fresh: impl FnOnce() -> bool,
    initial_memory: impl FnOnce() -> u64,
) -> bool {
    source.is_nfs
        && !destination.network
        && !destination.is_nfs
        && destination.local_userspace_copy
        && multiple
        && staged_auto_or_one
        // Fill the shared directory listing before even a large file
        // tries kernel copying. Otherwise another worker can record
        // the transient stage as a candidate for resuming that file.
        && fresh()
        && (size <= crate::read_ahead::NFS_PARALLEL_THRESHOLD
            || crate::resources::Capacity::estimate(initial_memory(), u64::MAX).workers() == 1)
}

/// Workers can split a cold file across several readers. Between XFS and
/// ZFS use one reader per file only when there are other files to work on.
/// A tmpfs source doesn't need parallel disk reads.
#[cfg(target_os = "linux")]
pub(super) fn cross_fs_userspace_copy(
    source: u32,
    destination: u32,
    size: u64,
    multiple_files: bool,
    staged_auto_or_one: bool,
) -> bool {
    use fs_caps::{XFS_SUPER_MAGIC, ZFS_SUPER_MAGIC};
    const TMPFS: u32 = libc::TMPFS_MAGIC as u32;
    match (source, destination) {
        (XFS_SUPER_MAGIC, ZFS_SUPER_MAGIC) | (ZFS_SUPER_MAGIC, XFS_SUPER_MAGIC) => {
            let limit = if staged_auto_or_one {
                // One reader still won at 128 MiB with only a tiny
                // neighbour. Keep ranges for larger cold files that
                // can dominate a multi-file copy.
                128 << 20
            } else {
                CROSS_FS_SMALL_FILE
            };
            multiple_files && size <= limit
        }
        // Multi-file tmpfs copies already have their own local fallback.
        (TMPFS, XFS_SUPER_MAGIC) => !multiple_files && staged_auto_or_one,
        _ => false,
    }
}

/// A whole-file copy came to the end of its source too early.
#[cfg(target_os = "linux")]
fn source_shortened(source: &Path) -> anyhow::Error {
    let message = format!("source shortened while copying {}", source.display());
    io::Error::new(io::ErrorKind::UnexpectedEof, message).into()
}

/// Takes a whole-file copy past the holes of its source, which are neither read nor
/// written as zeros.
#[cfg(target_os = "linux")]
struct SourceHoles<'a> {
    source: &'a File,
    source_label: &'a Path,
    target_label: &'a Path,
    size: u64,
    spans: crate::sparse::Spans,
    /// Holes stay holes. Otherwise the copy gets room for them.
    keep: bool,
    /// The copy is written at its final name, where a hole can have to replace old bytes. It
    /// gets room hole by hole, so that one that fails does not leave a file with more room
    /// than it is long.
    in_place: bool,
    /// Holes that are shorter are read and written there (`sparse::least_hole`).
    least: u64,
    /// There is no room to be had without writing: all is read and written.
    dense: bool,
}

#[cfg(target_os = "linux")]
impl SourceHoles<'_> {
    /// What is at `at`. A hole has been dealt with when this returns.
    fn next(
        &mut self,
        at: u64,
        output: &File,
        pace: Option<&mut writeback::Local>,
    ) -> Result<crate::sparse::Span> {
        if self.dense {
            return Ok(crate::sparse::Span::Data(self.size));
        }
        let source = self.source_label.display();
        let span = match self.spans.at(self.source, at, self.size) {
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(source_shortened(self.source_label))
            }
            span => span.with_context(|| format!("find the data of {source}"))?,
        };
        let span = match span {
            crate::sparse::Span::Hole(end) if end - at < self.least => {
                crate::sparse::Span::Data(end)
            }
            span => span,
        };
        if let crate::sparse::Span::Hole(end) = span {
            #[cfg(debug_assertions)]
            test_race_barrier(
                "SYQ_TEST_COPY_LOCAL_HOLE_READY_FILE",
                "SYQ_TEST_COPY_LOCAL_HOLE_CONTINUE_FILE",
                "local copy at a hole",
            )?;
            let has_room = if self.keep {
                if self.in_place {
                    crate::sparse::punch_limit(output)
                        .and_then(|limit| crate::sparse::make_hole(output, at, end, limit))
                } else {
                    Ok(true)
                }
            } else if self.in_place {
                match allocate(output, libc::FALLOC_FL_ZERO_RANGE, at, end - at) {
                    // Zeros may still fit into the old blocks. But it can also have been
                    // an earlier write that found no room, and that must not get lost.
                    Err(error)
                        if matches!(error.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT)) =>
                    {
                        writeback::check_written(output).map(|()| false)
                    }
                    cleared => cleared,
                }
            } else {
                // It was reserved before the copy began.
                Ok(true)
            };
            if !has_room.with_context(|| format!("write {}", self.target_label.display()))? {
                self.dense = true;
                return Ok(crate::sparse::Span::Data(self.size));
            }
            #[cfg(debug_assertions)]
            record_test_event("SYQ_TEST_COPY_LOCAL_HOLES", format_args!("{at} {end}"))?;
            if let Some(pace) = pace {
                pace.skip(end - at);
            }
        }
        Ok(span)
    }
}

/// A single resolved source and this worker's reusable read state.
struct SourceReader<'a> {
    cached: &'a mut CachedFile,
    buffer: &'a mut Option<Vec<u8>>,
    operation: &'a Arc<crate::transfer_observations::Actor>,
    #[cfg(target_os = "linux")]
    preparation: &'a mut crate::read_ahead::ReadAhead,
}

impl SourceReader<'_> {
    fn sparse_range(
        &mut self,
        off: u64,
        len: u32,
    ) -> Result<Option<Vec<crate::proto::SparseExtent>>> {
        let Some(end) = off
            .checked_add(u64::from(len))
            .filter(|end| *end <= i64::MAX as u64)
        else {
            return Ok(None);
        };
        let crate::sparse::ExtentScan::Sparse(ranges) = self.cached.source_extents(off, end)?
        else {
            return Ok(None);
        };
        let mut extents = Vec::with_capacity(ranges.len());
        for (start, stop) in ranges {
            let mut data = vec![0; (stop - start) as usize];
            let reading = self
                .operation
                .span(crate::transfer_observations::Stage::SourceRead);
            self.cached.file().read_exact_at(&mut data, start)?;
            reading.bytes(stop - start);
            extents.push(crate::proto::SparseExtent {
                off: (start - off) as u32,
                data,
            });
        }
        #[cfg(debug_assertions)]
        record_test_event(
            "SYQ_TEST_SOURCE_READ_EVENTS",
            format_args!("read {off} {len}"),
        )?;
        Ok(Some(extents))
    }

    fn dense_block(&mut self, off: u64, len: u32, compress: bool) -> Result<Vec<u8>> {
        let len = len as usize;
        // The codecs need about 0.4% headroom. Allow twice that on bulk
        // reads for the frame metadata as well. Growing after serialization
        // can leave another whole block resident in the worker's allocator.
        let capacity = if compress && len >= 64 << 10 {
            (len + len / 128).min(MAX_READ_BYTES as usize)
        } else {
            len
        };
        let mut data = match self.buffer.take() {
            Some(mut data) => {
                if data.capacity() < capacity {
                    data.reserve_exact(capacity - data.len());
                }
                data.resize(len, 0);
                data
            }
            None => {
                let mut data = vec![0; capacity];
                data.truncate(len);
                data
            }
        };
        if let Err(e) = self.dense_into(&mut data, off) {
            *self.buffer = Some(data);
            return Err(e);
        }
        Ok(data)
    }

    fn dense_into(&mut self, data: &mut [u8], off: u64) -> Result<()> {
        #[cfg(target_os = "linux")]
        self.preparation
            .read_exact_at(self.cached.file(), data, off)?;
        #[cfg(not(target_os = "linux"))]
        {
            let reading = self
                .operation
                .span(crate::transfer_observations::Stage::SourceRead);
            self.cached.file().read_exact_at(data, off)?;
            reading.bytes(data.len() as u64);
        }
        #[cfg(debug_assertions)]
        record_test_event(
            "SYQ_TEST_SOURCE_READ_EVENTS",
            format_args!("read {off} {}", data.len()),
        )?;
        Ok(())
    }
}

impl FsOps {
    /// Create a sidecar exclusively, read-write or for writing only.
    fn create_partial_rooted(
        &self,
        root: &Root,
        relative: &RelativePath,
        mode: u32,
        write_only: bool,
    ) -> Result<File> {
        #[cfg(target_os = "macos")]
        if self.inode_preservation.acls {
            return root.create_private_file(relative);
        }
        if write_only {
            root.create_write_only_file(relative, mode)
        } else {
            root.create_file(relative, mode)
        }
    }

    /// Open or create a sidecar, read-write or for writing only, with the
    /// metadata read when it was opened. The caller checks that metadata:
    /// the name may have held something other than a new file.
    pub(super) fn open_or_create_partial(
        &self,
        root: &Root,
        relative: &RelativePath,
        mode: u32,
        write_only: bool,
    ) -> Result<(File, fs::Metadata)> {
        #[cfg(target_os = "macos")]
        if self.inode_preservation.acls {
            let file = root.create_private_file(relative)?;
            let metadata = file.metadata()?;
            return Ok((file, metadata));
        }
        if write_only {
            root.open_or_create_write_only_file(relative, mode)
        } else {
            root.open_or_create_file(relative, mode)
        }
    }

    fn create_inplace_file(&self, root: &Root, relative: &RelativePath, mode: u32) -> Result<File> {
        // Every writer goes through the descriptor this creates (`stages`),
        // and Finalize applies the requested mode after they are done.
        // The data arrives before finalization, so the file is created no
        // wider than its final mode: as creating it with that mode allows,
        // limited by the directory's default ACL or else the umask, never
        // with a special bit. Creation is exclusive: syq writes contents
        // only into a file it created.
        let mode = mode & 0o777;
        let file = self.create_new_inplace_file(root, relative, mode | 0o200, false)?;
        let created = file.metadata()?;
        note_created_owner(&created);
        if created.mode() & 0o200 == 0 {
            // A umask or inherited default ACL can remove even owner write.
            file.set_permissions(fs::Permissions::from_mode(created.mode() | 0o200))?;
        }
        Ok(file)
    }

    /// Create, exclusively, a new file the copy writes in place. With ACL
    /// copying on macOS it is created inside a private directory and moved
    /// into place, as a stage is: a new file there takes its directory's
    /// inheritable ACL entries whatever its mode, and they would let others
    /// open it before finalize sets its ACL.
    fn create_new_inplace_file(
        &self,
        root: &Root,
        relative: &RelativePath,
        mode: u32,
        write_only: bool,
    ) -> Result<File> {
        #[cfg(target_os = "macos")]
        let file = if self.inode_preservation.acls {
            root.create_private_file(relative)
        } else if write_only {
            root.create_write_only_file(relative, mode)
        } else {
            root.create_file(relative, mode)
        }?;
        #[cfg(not(target_os = "macos"))]
        let file = if write_only {
            root.create_write_only_file(relative, mode)
        } else {
            root.create_file(relative, mode)
        }?;
        if let Some(owned) = &self.owned {
            owned.record(&file.metadata()?);
        }
        Ok(file)
    }

    /// The mode for a new in-place file at `target`, created with `mode`
    /// unless it would start with a group other than `group`, the one
    /// publication gives it: then it is created owner-only, so the group the
    /// kernel gives it cannot read what is written before finalize changes
    /// it. Deciding looks up its directory, so it is done only when a file
    /// is to be created and its group is set; within a small-file batch
    /// (`in_batch`) once per directory.
    pub(super) fn inplace_group_mode(
        &self,
        target: &RootedTarget,
        mode: u32,
        group: Option<u32>,
        in_batch: bool,
    ) -> u32 {
        let differs = |group| {
            if in_batch {
                let mut parents = self.inplace_parents.lock().unwrap();
                apply::new_file_group_may_differ(target, group, Some(&mut parents))
            } else {
                apply::new_file_group_may_differ(target, group, None)
            }
        };
        if group.is_some_and(differs) {
            PRIVATE_PARTIAL_MODE
        } else {
            mode
        }
    }

    /// The file this copy writes for an in-place request at `target`
    /// (`stages`): the new file it created at that name, while the name
    /// still leads to it, or the stage it writes instead because the name
    /// already held a file (`create_inplace_output`). When the new file is no
    /// longer at its name, the file fails: nothing is written to what is
    /// there now. A stage no longer at its own name, or that failed to keep what
    /// was written, is let go, and a new one is made, as for any stage.
    /// With it comes its metadata.
    fn held_inplace(
        &self,
        target: &RootedTarget,
        copy_id: &CopyId,
    ) -> Result<Option<(stages::Got, fs::Metadata)>> {
        let held_for = stages::of(self.stage_scope, target, copy_id, true);
        let Some(held) = stages::get(held_for)? else {
            return Ok(None);
        };
        let opened = held.file.metadata()?;
        let named = target.root.metadata_optional(&held.relative)?;
        let stage = held.relative != target.relative;
        // As in `reuse_held_stage`.
        let unkept = stage
            && held
                .file
                .writes()
                .is_some_and(|writes| writes.closed().is_err());
        if !unkept
            && named.is_some_and(|named| (named.dev, named.ino) == (opened.dev(), opened.ino()))
        {
            return Ok(Some((held, opened)));
        }
        if !stage {
            return Err(stages::moved(&target.label));
        }
        drop(held);
        stages::take(held_for);
        Ok(None)
    }

    /// What an in-place request at `target` writes (`stages`): the file this
    /// copy already holds for it, as on a retry or for a worker that
    /// connected again; else, under `--in-place=update`, the existing file it
    /// can vouch for (`open_inplace_update`); else, when it may `create`
    /// (with the creation mode and the group publication gives), a new one
    /// (`create_inplace_output`). `None` when it may not. When the
    /// coordinator `compared` a file, whose hashes it reuses, that must be
    /// the file written.
    pub(super) fn open_inplace_output(
        &mut self,
        target: &RootedTarget,
        copy_id: &CopyId,
        update: Option<&InPlaceUpdate>,
        compared: Option<&HeldBasis>,
        create: Option<(u32, Option<u32>)>,
        declared: u64,
    ) -> Result<Option<InplaceOutput>> {
        if let Some((held, opened)) = self.held_inplace(target, copy_id)? {
            if let Some(compared) = compared {
                let (compared, written) = (compared.file.metadata()?, held.file.metadata()?);
                if (compared.dev(), compared.ino()) != (written.dev(), written.ino()) {
                    bail!(
                        "destination {} changed after it was compared",
                        target.label.display()
                    );
                }
            }
            // The source can have changed since this copy created the file, and more may
            // be able to read that than what is to come. So another one takes its place.
            if let Some((mode, group)) = create.filter(|_| held.mode_counts) {
                let others = match group.is_some_and(|group| opened.gid() != group) {
                    true => 0,
                    false => mode & 0o077,
                };
                if opened.mode() & 0o077 & !others != 0 {
                    target.root.unlink(&target.relative)?;
                    if held.file.metadata()?.nlink() == 0 {
                        // Where others have it open, its contents would still take up room.
                        let _ = held.file.set_len(0);
                    }
                    stages::take(stages::of(self.stage_scope, target, copy_id, true));
                    // The copy may never hear of this, and compare what is there again.
                    self.create_inplace_output(target, copy_id, mode, group, declared)?;
                    return Err(vouch::start_over(&target.label));
                }
            }
            if let Some(update) = update.filter(|_| !held.created) {
                let refused = vouch::update_refusal(
                    target.into(),
                    &held.file,
                    &held.file.metadata()?,
                    &update.meta,
                    update.flags,
                    || self.inherited_acl(target),
                )?;
                if let Some(refused) = refused {
                    return Err(vouch::replace_required(
                        &target.label,
                        UPDATE_IN_PLACE,
                        refused,
                    ));
                }
            }
            return Ok(Some(InplaceOutput::Held(held)));
        }
        if let Some(update) = update {
            if let Some(file) =
                self.open_inplace_update(target, copy_id, update, compared, declared)?
            {
                return Ok(Some(InplaceOutput::Updated(file)));
            }
            if update.only.is_some() {
                return Err(condition_not_met(format!(
                    "destination {} is gone, and nothing is created there (--only-existing)",
                    target.label.display()
                )));
            }
        }
        if compared.is_some() {
            // Its blocks would be skipped in a file that lacks them. An earlier attempt may
            // have finished it without the copy hearing of that.
            return Err(vouch::start_over(&target.label));
        }
        let Some((mode, group)) = create else {
            return Ok(None);
        };
        self.create_inplace_output(target, copy_id, mode, group, declared)
            .map(Some)
    }

    /// Create what an in-place request at `target` writes, and hold it for
    /// the request's file (`stages`): a new file at the target's name,
    /// created exclusively in `mode`, or, when the name already holds a
    /// file, a new stage beside it. syq writes contents only into files it
    /// created, so an existing file is replaced as any changed file is: the
    /// stage is published over it when the file is finalized.
    fn create_inplace_output(
        &mut self,
        target: &RootedTarget,
        copy_id: &CopyId,
        mode: u32,
        group: Option<u32>,
        declared: u64,
    ) -> Result<InplaceOutput> {
        let held_for = stages::of(self.stage_scope, target, copy_id, true);
        let mode = self.inplace_group_mode(target, mode, group, false);
        match self.create_inplace_file(&target.root, &target.relative, mode) {
            Ok(file) => {
                let created = file.metadata()?;
                note_created_owner(&created);
                let mode_counts = created.mode() & 0o777 & !(mode | 0o200) == 0;
                let file = stages::hold_as(
                    held_for,
                    &target.relative,
                    file.into(),
                    Some(created),
                    true,
                    declared,
                    Some(mode_counts),
                )?;
                return Ok(InplaceOutput::Created { file, stage: None });
            }
            Err(error) if !error_is_kind(&error, io::ErrorKind::AlreadyExists) => {
                return Err(error);
            }
            Err(_) => {}
        }
        // The stage is private until finalize gives it its final mode.
        let stage = self.open_stage(target, copy_id, StagePolicy::new(Sidecar::Partial))?;
        let opened = stage.metadata()?;
        let file = stages::hold(
            held_for,
            &stage.relative,
            stage.file,
            Some(opened),
            true,
            declared,
        )?;
        Ok(InplaceOutput::Created {
            file,
            stage: Some(stage.relative),
        })
    }

    /// For `--in-place=update`: open the existing regular file at `target`
    /// for writing, and hold it for the request's file (`stages`), when the
    /// receiver can vouch for writing it in place
    /// (`vouch::update_refusal`). A file it cannot vouch for, or cannot open
    /// for writing, is refused with `vouch::replace_required`, and the copy
    /// replaces it. `None` when the name holds no regular file: a new one is
    /// then created, and anything else is replaced, as under
    /// `--in-place=new`. When the coordinator `compared` a file, it must be
    /// the one opened, whose blocks it reuses.
    fn open_inplace_update(
        &mut self,
        target: &RootedTarget,
        copy_id: &CopyId,
        update: &InPlaceUpdate,
        compared: Option<&HeldBasis>,
        declared: u64,
    ) -> Result<Option<HeldFile>> {
        let Some((file, opened)) = self.open_to_update(target, &update.meta, update.flags)? else {
            return Ok(None);
        };
        if let Some(only) = update.only {
            if (opened.dev(), opened.ino()) != only {
                return Err(condition_not_met(format!(
                    "destination {} changed since it was found, and only it is updated (--only-existing)",
                    target.label.display()
                )));
            }
        }
        let mut checked = None;
        if let Some(compared) = compared {
            let identity = compared.file.metadata()?;
            if (identity.dev(), identity.ino()) != (opened.dev(), opened.ino()) {
                bail!(
                    "destination {} changed after it was compared",
                    target.label.display()
                );
            }
            // The comparison asked already, through this file: its answer
            // holds while the file is as it was then, which the metadata
            // just read through the descriptor to write shows. Anything else
            // is checked again before a byte is written.
            checked =
                (compared.update_check.as_ref()).and_then(|check| check.still(&opened, update));
        }
        let refused = match checked {
            Some(refused) => refused,
            None => vouch::update_refusal(
                target.into(),
                &file,
                &opened,
                &update.meta,
                update.flags,
                || self.inherited_acl(target),
            )?,
        };
        if let Some(refused) = refused {
            return Err(vouch::replace_required(
                &target.label,
                UPDATE_IN_PLACE,
                refused,
            ));
        }
        #[cfg(target_os = "macos")]
        let sparse_growth = self.sparse && opened.len() < declared;
        let file = stages::hold(
            stages::of(self.stage_scope, target, copy_id, true),
            &target.relative,
            file.into(),
            Some(opened),
            false,
            declared,
        )?;
        #[cfg(target_os = "macos")]
        if let Some(writes) = file.writes().filter(|_| sparse_growth) {
            writes.growing();
        }
        Ok(Some(file))
    }

    /// For `--in-place=update`: open the existing regular file at `target`
    /// for writing, with its metadata read through the descriptor, to be
    /// finished with `meta` under `flags`. One that will not open for
    /// writing, as a file in use as a program or one its permissions keep
    /// closed, is refused with `vouch::replace_required`: where it can be
    /// read, for a reason the checks give (`vouch::update_refusal`), as the
    /// sender's scan predicts it, and otherwise as not writable. `None`
    /// when the name holds no regular file.
    pub(super) fn open_to_update(
        &self,
        target: &RootedTarget,
        meta: &Meta,
        flags: u8,
    ) -> Result<Option<(File, fs::Metadata)>> {
        // Another connection, or another process, may be taking old contents
        // over into a file with such a name.
        if self.whole_unit_writes
            && target
                .relative
                .to_path_buf()
                .file_name()
                .is_some_and(|name| {
                    // Filesystems can ignore case.
                    is_partial_name(OsStr::from_bytes(&name.as_bytes().to_ascii_lowercase()))
                })
        {
            return Err(vouch::replace_required(
                &target.label,
                UPDATE_IN_PLACE,
                (
                    ReplaceReason::NotWritable,
                    "its name is one that syq gives files it is still writing",
                ),
            ));
        }
        let open = || target.root.open_regular_read_write_known(&target.relative);
        let error = match open() {
            Ok(opened) => return Ok(Some(opened)),
            // A lease refuses an open that does not wait, and starts to
            // break. One of this receiver's own, which a comparison of the
            // file on another connection may still hold, is let go at once,
            // and the open tried again (`leases`).
            Err(error)
                if error
                    .chain()
                    .find_map(|cause| cause.downcast_ref::<io::Error>())
                    .and_then(io::Error::raw_os_error)
                    == Some(libc::EAGAIN) =>
            {
                super::leases::release_broken();
                match open() {
                    Ok(opened) => return Ok(Some(opened)),
                    Err(error) => error,
                }
            }
            Err(error) => error,
        };
        let raw = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<io::Error>())
            .map(|error| (error.kind(), error.raw_os_error()));
        match raw {
            Some((_, Some(libc::EACCES | libc::EPERM | libc::ETXTBSY))) => {
                let refused = match target.root.open_regular_read(&target.relative) {
                    Ok(file) => {
                        let opened = file.metadata()?;
                        vouch::update_refusal(target.into(), &file, &opened, meta, flags, || {
                            self.inherited_acl(target)
                        })?
                    }
                    Err(_) => None,
                };
                Err(vouch::replace_required(
                    &target.label,
                    UPDATE_IN_PLACE,
                    refused.unwrap_or((
                        ReplaceReason::NotWritable,
                        "it cannot be opened for writing",
                    )),
                ))
            }
            Some((io::ErrorKind::NotFound, _))
            | Some((_, Some(libc::ELOOP | libc::EISDIR | libc::ENXIO)))
            // Opened, but not a regular file.
            | None => Ok(None),
            Some(_) => Err(error),
        }
    }

    pub(super) fn reusable_partial_permissions(&self, file: &File) -> Result<bool> {
        #[cfg(target_os = "macos")]
        if self.inode_preservation.acls {
            // A previously public inode may have readers with open descriptors.
            // Do not write further protected data through that inode on resume.
            return Ok(file.metadata()?.mode() & 0o077 == 0
                && crate::inode_metadata::staging_acl_is_empty(file)?);
        }
        let _ = file;
        Ok(true)
    }

    /// The sidecar this receiver holds at `relative` for its target, to
    /// resume, with its length. A sidecar this receiver does not hold is
    /// never written: whoever could rename a file into its place could have
    /// chosen it, and a chmod does not stop someone who opened it while its
    /// mode was wider. Nor is one that failed to keep what was written. A held one whose group or other bits exceed `widest`,
    /// the mode this attempt would create it in, is removed instead, and one
    /// someone renamed away is let go. `None` for `widest` leaves that check
    /// to the Prepare that came first in the attempt.
    pub(super) fn reuse_held_stage(
        &mut self,
        held: stages::For<'_>,
        relative: &RelativePath,
        label: &Path,
        widest: Option<u32>,
    ) -> Result<HeldStage> {
        let root = held.root;
        self.uncache_rooted(root, relative);
        let Some(file) = stages::get(held)?
            .filter(|got| &got.relative == relative)
            .map(|got| got.file)
        else {
            return Ok(HeldStage::NotHeld);
        };
        let opened = file.metadata()?;
        // A held sidecar someone has renamed away is let go: what its name
        // holds now is replaced, and the held one is never published.
        let named = root.metadata_optional(relative)?;
        if named.is_none_or(|named| (named.dev, named.ino) != (opened.dev(), opened.ino())) {
            stages::take(held);
        } else if !self.reusable_partial_permissions(&file)?
            || self.wider_than(opened.mode(), opened.dev(), widest)
            // What was written may read back right from this machine's cache.
            || file.writes().is_some_and(|writes| writes.closed().is_err())
        {
            stages::take(held);
            drop(file);
            discard_safe_rooted_partial_if_same(root, relative, opened.dev(), opened.ino(), label)?;
        } else {
            return Ok(HeldStage::Reused(file, opened.len()));
        }
        Ok(HeldStage::LetGo)
    }

    /// The stage (sidecar) of `target` for `copy_id`, beside it under its
    /// partial name, obtained as `policy` says: the one this receiver holds
    /// there when the policy resumes, or else a new one, removing whatever
    /// the name holds. A held stage it does not resume is replaced
    /// exclusively and owner-only (`StagePolicy::new`), whatever else the
    /// policy allows. A stage this creates is registered, so that an
    /// interrupted receiver removes it (`sidecars`).
    pub(super) fn open_stage(
        &mut self,
        target: &RootedTarget,
        copy_id: &CopyId,
        policy: StagePolicy,
    ) -> Result<Stage> {
        self.open_stage_with(target, copy_id, policy, |_| ())
            .map(|(stage, ())| stage)
    }

    /// `open_stage`, calling `inspect` with the stage's name before
    /// anything is opened or created there.
    pub(super) fn open_stage_with<T>(
        &mut self,
        target: &RootedTarget,
        copy_id: &CopyId,
        policy: StagePolicy,
        mut inspect: impl FnMut(&RelativePath) -> T,
    ) -> Result<(Stage, T)> {
        let creation = sidecars::begin()?;
        let (relative, label, (file, opened, inspected)) =
            with_rooted_partial(target, copy_id, |relative, label| {
                let inspected = inspect(relative);
                let mut create = policy;
                if let Some(widest) = policy.resume {
                    let held = stages::of(self.stage_scope, target, copy_id, false);
                    match self.reuse_held_stage(held, relative, label, widest)? {
                        HeldStage::Reused(file, len) => {
                            return Ok((file, OpenedPartial::Reused(len), inspected));
                        }
                        HeldStage::LetGo => create = StagePolicy::new(policy.kind),
                        HeldStage::NotHeld => {}
                    }
                } else {
                    self.uncache_rooted(&target.root, relative);
                }
                let (file, created) =
                    self.create_stage_file(&target.root, relative, label, create)?;
                Ok((file.into(), OpenedPartial::Created(created), inspected))
            })?;
        if let Some(identity) = opened.identity() {
            creation.register(&target.root, &relative, identity, policy.kind);
        }
        Ok((
            Stage {
                relative,
                label,
                file,
                opened,
            },
            inspected,
        ))
    }

    /// The stage of a descriptor copy's destination `target` below `root`,
    /// under a partial name of a copy of its own: a new file, created
    /// exclusively and owner-only, and registered, as any stage is, with
    /// its metadata read as it was created.
    pub(crate) fn open_descriptor_stage(
        &mut self,
        root: &Arc<Root>,
        target: &RelativePath,
    ) -> Result<(RelativePath, File, fs::Metadata)> {
        let mut copy_id = CopyId::default();
        getrandom::fill(&mut copy_id).context("generate a descriptor copy's identity")?;
        let target = RootedTarget {
            root: Arc::clone(root),
            relative: target.clone(),
            label: target.to_path_buf(),
            create_missing_parents: false,
        };
        let stage = self.open_stage(&target, &copy_id, StagePolicy::new(Sidecar::Stage))?;
        let created = stage.metadata()?;
        Ok((stage.relative, stage.file.into_file(), created))
    }

    /// Create a new stage at `relative` as `policy` says, with its metadata
    /// read as it was created.
    pub(super) fn create_stage_file(
        &mut self,
        root: &Root,
        relative: &RelativePath,
        label: &Path,
        policy: StagePolicy,
    ) -> Result<(File, fs::Metadata)> {
        let StagePolicy {
            mode, write_only, ..
        } = policy;
        let as_asked = |created: &fs::Metadata| {
            is_fresh_partial(created, mode)
                && (!policy.keeps_owner_access || created.mode() & 0o600 == 0o600)
        };
        // Where the root's filesystem's link counts can be trusted
        // (`Profile::link_counts_trusted`), a stage that will hold only new
        // contents is opened without exclusive creation, which costs an NFS
        // client a further request. Whatever the name held is opened too:
        // a new empty file of ours, on a filesystem whose counts are trusted
        // (judged through the file: another can be mounted below the root),
        // is used as created; a count of one shows that no other name leads
        // to it. Anything else, or an open the kernel refused, is replaced
        // by an exclusive creation, as everywhere else.
        // Fresh files on Linux FAT and exFAT can have fixed permissions.
        // Go straight to exclusive creation to avoid creating a stage only
        // to replace it when its mode differs from the requested one.
        #[cfg(target_os = "linux")]
        let try_open = || root.link_counts_trusted() && fat_directory(root, relative).is_none();
        #[cfg(not(target_os = "linux"))]
        let try_open = || root.link_counts_trusted();
        // Two operations of a restricted copy could both find it empty, and one
        // fill it with bytes of the file it replaces, beside those of the other.
        // So each creates its own, except where that costs a request.
        let may_share = !self.whole_unit_writes
            || self.destination_on_network_file_system(&[&relative.to_bytes()]);
        if policy.new_contents_only
            && may_share
            && try_open()
            && !creates_foreign_owners(root.identity().dev)
        {
            match self.open_or_create_partial(root, relative, mode, write_only) {
                Ok((file, created))
                    if as_asked(&created) && root.link_counts_trusted_on(created.dev(), &file) =>
                {
                    return Ok((file, created));
                }
                Ok(_) => {}
                Err(error) if existing_leaf_refused(&error) => {}
                Err(error) => return Err(error),
            }
        }
        let create = |mode| {
            create_fresh_rooted_partial(root, relative, label, || {
                self.create_partial_rooted(root, relative, mode, write_only)
            })
        };
        let (mut file, mut created) = create(mode)?;
        let mut mode = mode;
        if policy.keeps_owner_access && mode != PRIVATE_PARTIAL_MODE && !as_asked(&created) {
            // A umask or default ACL took owner access away, or the
            // filesystem made it wider than asked or another owner's: it is
            // created owner-only instead.
            mode = PRIVATE_PARTIAL_MODE;
            (file, created) = create(mode)?;
        }
        #[cfg(test)]
        if let Some(wider) = WIDEN_NEW_STAGES.get() {
            file.set_permissions(fs::Permissions::from_mode(wider))?;
            created = file.metadata()?;
        }
        // Publication decides its chmod from this metadata, so it must show
        // what a probe left.
        if let Some(probed) = self.note_created_mode(&file, &created, mode) {
            created = probed;
        }
        Ok((file, created))
    }

    /// Remove this copy's sidecar when its group or other bits exceed
    /// `widest`, as `reuse_held_stage` replaces such a sidecar.
    fn discard_wider_partial(
        &mut self,
        target: &RootedTarget,
        copy_id: &CopyId,
        widest: u32,
    ) -> Result<()> {
        with_rooted_partial(target, copy_id, |relative, label| {
            self.uncache_rooted(&target.root, relative);
            match target.root.metadata_optional(relative)? {
                Some(metadata)
                    if is_owned_rooted_partial(metadata)
                        && self.wider_than(metadata.mode, metadata.dev, Some(widest)) =>
                {
                    stages::take(stages::of(self.stage_scope, target, copy_id, false));
                    discard_safe_rooted_partial_if_same(
                        &target.root,
                        relative,
                        metadata.dev,
                        metadata.ino,
                        label,
                    )
                }
                _ => Ok(()),
            }
        })?;
        Ok(())
    }

    pub(super) fn candidate_partials(&self, target: &RootedTarget) -> Vec<PathBytes> {
        self.descriptor_session
            .partials
            .names(target)
            .unwrap_or_default()
    }

    /// Once this copy has published `target`, remove the partials earlier
    /// copies left for it that no copy is still writing, and return whether
    /// any remain. A copy writes its partial only through the descriptor
    /// that created it, held open for writing until publication (`stages`),
    /// and never reopens a partial it no longer holds to write it. So a
    /// partial that no process has open for writing is no longer any copy's
    /// output, and is at most read as a donor, which works on through a
    /// descriptor after its name is gone. On Linux a read lease shows that,
    /// and only on the local filesystems where every write comes through
    /// this kernel (`fs_caps::leases_show_writers`); a partial elsewhere, or
    /// that another account owns, stays.
    ///
    /// A partial whose name may hold only the start of the name it was for
    /// (`paths::partial_path_with_name_max`) stays too: it can be another,
    /// longer-named file's. A failed scan leaves the answer unknown.
    pub(super) fn remove_earlier_partials(&mut self, target: &RootedTarget) -> Option<bool> {
        let shortened = may_be_shortened_partial(target);
        self.descriptor_session.partials.remove(target, |name| {
            !shortened(name)
                && RelativePath::new(name)
                    .is_ok_and(|relative| remove_unwritten_partial(&target.root, &relative))
        })
    }

    fn set_copy_length(&self, file: &File, size: u64) -> io::Result<()> {
        if self.sparse {
            crate::sparse::set_len(file, size)
        } else {
            file.set_len(size)
        }
    }

    pub(super) fn preallocate_new_partial(&mut self, file: &File, size: u64) -> Result<()> {
        if self.sparse {
            return crate::sparse::set_len(file, size).context("set sparse partial length");
        }
        #[cfg(target_os = "linux")]
        {
            preallocate_new_file_on(file, file.metadata()?.dev(), size)
        }
        #[cfg(not(target_os = "linux"))]
        {
            preallocate_new_file(file, size)
        }
    }

    pub(super) fn prepare(
        &mut self,
        target: PartialTarget<'_>,
        options: PrepareOptions,
    ) -> Result<Preparation> {
        let PartialTarget { path, id: copy_id } = target;
        let PrepareOptions {
            size,
            inplace,
            mode,
            attempt,
            create_if_missing,
            group,
            update,
        } = options;
        let target = self.destination_mutation_target(path)?;
        // Existing finals get their equality check first. For new files,
        // defer allocation until seeding so a fresh preallocation cannot be
        // mistaken for bytes already written by this invocation on a retry.
        // An unknown scan cannot defer ordinary preparation and validation.
        if !inplace
            && create_if_missing
            && size > 0
            && self.descriptor_session.partials.contains(&target) == Some(true)
        {
            if attempt > 0 {
                // Seeding resumes from a sidecar an earlier attempt left,
                // without this attempt's mode to check it against.
                let _changing =
                    stages::changing(stages::of(self.stage_scope, &target, copy_id, false));
                self.discard_wider_partial(&target, copy_id, mode | 0o600)?;
            }
            return Ok(Preparation {
                partial_size: None,
                has_candidates: true,
            });
        }
        if inplace {
            self.uncache_rooted(&target.root, &target.relative);
            // The coordinator reuses the hashes of a file it compared; they
            // must be of the file this writes.
            let compared = self
                .held_basis
                .take_if(|held| held.location == target.location() && held.copy_id == *copy_id);
            // A preparation that may neither create nor update its file
            // only looks: it creates nothing and resizes nothing, as a
            // restricted receiver counts it (`charge_request`), and reports
            // that it found nothing to resume.
            let looks_only = !create_if_missing && update.is_none();
            let output = self.open_inplace_output(
                &target,
                copy_id,
                update,
                compared.as_ref(),
                create_if_missing.then_some((mode, group)),
                size,
            )?;
            let file = match output {
                None => return Ok(Preparation::default()),
                Some(InplaceOutput::Held(held)) => {
                    if looks_only {
                        return Ok(Preparation::default());
                    }
                    if held.created {
                        ensure_copy_length(&held.file, size).with_context(|| {
                            format!("resize confined file {}", target.label.display())
                        })?;
                    }
                    #[cfg(target_os = "macos")]
                    if let Some(writes) = held.file.writes().filter(|_| !held.created) {
                        if self.sparse && held.file.metadata()?.len() < size {
                            writes.growing();
                        }
                        if size != held.declared {
                            writes.redeclare();
                        }
                    }
                    stages::declare(stages::of(self.stage_scope, &target, copy_id, true), size);
                    held.file
                }
                // Prepare can run ahead of another file's failure. Keep the
                // old bytes and length until writes arrive. The declared
                // size still bounds every range, including on a retry.
                Some(InplaceOutput::Updated(file)) => file,
                Some(InplaceOutput::Created { file, stage }) => {
                    if stage.is_some() {
                        self.preallocate_new_partial(&file, size)?;
                    } else {
                        self.set_copy_length(&file, size).with_context(|| {
                            format!("resize confined file {}", target.label.display())
                        })?;
                        #[cfg(debug_assertions)]
                        test_race_barrier(
                            "SYQ_TEST_INPLACE_CREATED_READY_FILE",
                            "SYQ_TEST_INPLACE_CREATED_CONTINUE_FILE",
                            "in-place file created",
                        )?;
                    }
                    file
                }
            };
            self.cache_entry(
                target.location(),
                attempt,
                false,
                CachedFile::held(file, size),
            );
            return Ok(Preparation::default());
        }
        // A new sidecar is created in its staged mode after removing
        // whatever the name held: only a file this receiver created is
        // written. Its metadata, read at once, serves publication. It is
        // opened read-write, so that a resume, a comparison or a retry reads
        // it through the descriptor too, and keeps owner access until
        // publication sets the final mode, as an in-place file does; that
        // chmod is paid only by files whose final mode lacks it. It holds
        // only what the copy sends; one that seeding fills with other bytes
        // is created again (`seed_basis_impl`). It is registered, so that an
        // interrupted receiver removes it when it is too short to be worth
        // resuming.
        let staged = mode | 0o600;
        let changing = stages::changing(stages::of(self.stage_scope, &target, copy_id, false));
        let opened = if create_if_missing {
            let mut policy = StagePolicy::new(Sidecar::Partial)
                .mode(staged)
                .keeps_owner_access()
                .resume(Some(staged));
            // Another worker's stream can still be open, even empty,
            // when its retry arrives. Never adopt that descriptor by
            // name: the old worker can still write it or discard it.
            if !changing.streaming() {
                policy = policy.new_contents_only();
            }
            let stage = self.open_stage(&target, copy_id, policy)?;
            let created = match &stage.opened {
                OpenedPartial::Created(created) => Some(created.clone()),
                OpenedPartial::Reused(_) => None,
            };
            Some((
                stage.relative,
                stage.file,
                stage.opened.basis_size(),
                created,
            ))
        } else {
            let (relative, _, held) = with_rooted_partial(&target, copy_id, |relative, label| {
                self.reuse_held_stage(
                    stages::of(self.stage_scope, &target, copy_id, false),
                    relative,
                    label,
                    Some(staged),
                )
            })?;
            match held {
                HeldStage::Reused(file, len) => Some((relative, file, Some(len), None)),
                HeldStage::LetGo | HeldStage::NotHeld => None,
            }
        };
        let Some((relative, file, basis_size, created)) = opened else {
            return Ok(Preparation {
                partial_size: None,
                // This is an observation used for cleanup notices. An
                // unavailable hint is never evidence of a past copy.
                has_candidates: self.descriptor_session.partials.contains(&target) == Some(true),
            });
        };
        if let Some(old_size) = basis_size {
            // A retry can write directly into the held sidecar without
            // seeding it. Give sparse stages their full length as on first
            // creation: a trailing hole need not write anything at EOF.
            if old_size > size || ((self.sparse || self.whole_unit_writes) && old_size < size) {
                let length = self.guarded_length(&file, None)?;
                let mut declared = length.as_ref().map(|length| length.alone());
                keep_reusable(&file, size, self.whole_unit_writes)?;
                self.set_copy_length(&file, size)?;
                if let Some(declared) = &mut declared {
                    declared.declare(size);
                }
            }
        } else {
            self.preallocate_new_partial(&file, size)?;
        }
        #[cfg(debug_assertions)]
        test_race_barrier(
            "SYQ_TEST_PARTIAL_READY_FILE",
            "SYQ_TEST_PARTIAL_CONTINUE_FILE",
            "partial-ready",
        )?;
        let file = stages::hold(
            stages::of(self.stage_scope, &target, copy_id, false),
            &relative,
            file,
            created.clone(),
            true,
            size,
        )?;
        let location = FileLocation::Rooted {
            root: target.root.identity(),
            relative,
        };
        self.cache_entry(location, attempt, true, CachedFile::held(file, size));
        Ok(Preparation {
            partial_size: basis_size,
            has_candidates: false,
        })
    }

    #[cfg(test)]
    pub fn hash_and_hold(
        &mut self,
        path: &[u8],
        copy_id: &CopyId,
        block: u64,
        len: u64,
        condition: TargetCondition,
    ) -> Result<(Vec<ContentDigest>, u64)> {
        self.hash_and_hold_window(path, copy_id, 0, block, len, condition, None)
            .map(|(hashes, len, _)| (hashes, len))
    }

    #[allow(clippy::too_many_arguments)]
    fn hash_and_hold_window(
        &mut self,
        path: &[u8],
        copy_id: &CopyId,
        off: u64,
        block: u64,
        len: u64,
        condition: TargetCondition,
        update: Option<&InPlaceUpdate>,
    ) -> Result<(Vec<ContentDigest>, u64, Option<ReplaceReason>)> {
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_FAIL_HASH_BASIS").is_some() {
            bail!("injected retained-basis hash failure");
        }
        anyhow::ensure!(
            block > 0 && off.is_multiple_of(block) && off.checked_add(len).is_some(),
            "invalid hash interval"
        );
        let target = self.destination_mutation_target(path)?;
        let location = target.location();
        let (file, location, label, mut update_check) = if off > 0 {
            let held = self
                .held_basis
                .take()
                .context("no retained comparison basis")?;
            anyhow::ensure!(
                held.location == location && held.copy_id == *copy_id,
                "retained comparison basis does not match requested file"
            );
            (held.file, held.location, held.label, held.update_check)
        } else {
            (
                target.root.open_regular_read(&target.relative)?,
                target.location(),
                target.label.clone(),
                None,
            )
        };
        require_open_target(&file, &label, condition)?;
        // `--in-place=update`: the sender learns with the hashes whether the
        // receiver would update the file in place. It finishes a matching
        // file through its metadata, and replaces a differing one it may not
        // update from this held file. A preparation to update it then reuses
        // the answer.
        if let (Some(update), 0) = (update, off) {
            let current = file.metadata()?;
            let refused = vouch::update_refusal(
                (&target).into(),
                &file,
                &current,
                &update.meta,
                update.flags,
                || self.inherited_acl(&target),
            )?;
            update_check = Some(UpdateCheck::new(refused, &current, update));
        }
        #[cfg(debug_assertions)]
        record_test_event(
            "SYQ_TEST_BASIS_HASH_EVENTS",
            format_args!("hash {off} {len}"),
        )?;
        let hashes = self.hash_file_blocks(&file, off, block, len)?;
        let refused = update_check.as_ref().and_then(|check| check.refused);
        self.held_basis = Some(HeldBasis {
            location,
            label,
            copy_id: *copy_id,
            file,
            update_check,
        });
        #[cfg(debug_assertions)]
        if off == 0 {
            test_race_barrier(
                "SYQ_TEST_BASIS_READY_FILE",
                "SYQ_TEST_BASIS_CONTINUE_FILE",
                "basis-ready",
            )?;
        }
        // Hashing is intentionally limited to the source length. Report the
        // retained inode's length afterward so a file that grew since the
        // planner's stat cannot be mistaken for an exact content match.
        let held_len = self
            .held_basis
            .as_ref()
            .expect("basis retained above")
            .file
            .metadata()?
            .len();
        Ok((hashes, held_len, refused.map(|(reason, _)| reason)))
    }

    /// What a new file at `target` gets of its directory's ACL, read once
    /// per directory and connection.
    pub(super) fn inherited_acl(
        &self,
        target: &RootedTarget,
    ) -> Result<crate::inode_metadata::Inherited> {
        let (parents, _) = target.relative.leaf()?;
        let identity = target.root.identity();
        let key = (identity.dev, identity.ino, parents.to_vec());
        if let Some(inherited) = self.inherited_acls.lock().unwrap().get(&key) {
            return Ok(inherited.clone());
        }
        let inherited =
            crate::inode_metadata::inherited_acl(&target.root.parent_directory(&target.relative)?)?;
        let mut cache = self.inherited_acls.lock().unwrap();
        if cache.len() >= receiver_mode::CREATION_PERMISSION_DIRECTORIES {
            cache.clear();
        }
        cache.insert(key, inherited.clone());
        Ok(inherited)
    }

    pub(super) fn take_held_basis(
        &mut self,
        path: &[u8],
        copy_id: &CopyId,
    ) -> Result<(HeldBasis, RootedTarget)> {
        let held = self
            .held_basis
            .take()
            .context("no retained destination basis")?;
        let target = self.destination_mutation_target(path)?;
        if held.location != target.location() || held.copy_id != *copy_id {
            bail!("retained destination basis does not match requested file");
        }
        Ok((held, target))
    }

    pub fn finish_basis(
        &mut self,
        path: &[u8],
        copy_id: &CopyId,
        meta: &Meta,
        flags: u8,
        condition: TargetCondition,
    ) -> Result<KeptFile> {
        let (held, target) = self.take_held_basis(path, copy_id)?;
        // An earlier attempt can have written these contents in place. They
        // then match in this machine's cache even if they were not kept.
        if let Some(written) = stages::get(stages::of(self.stage_scope, &target, copy_id, true))? {
            check_written_file(&target.root, None, &written.file, &target.label)?;
        }
        require_open_target(&held.file, &held.label, condition)?;
        // A content-identical file is kept only when the receiver can vouch
        // for changing its metadata in place; the copy replaces any other
        // (`vouch`).
        if flags
            & (flags::MODE | flags::OWNER | flags::GROUP | flags::TIMES | flags::REPORT_IDENTITY)
            != 0
            || meta.inode_metadata.is_some()
        {
            let current = held.file.metadata()?;
            // A basis another job replaced at its name meanwhile has no name
            // left: the complete file there remains the winner, and the old
            // one needs nothing.
            if current.nlink() > 0 {
                // `Any` may finish through the retained inode after a
                // concurrent publication.
                let keeping = keep::Keeping {
                    handle: keep::Handle::Open,
                    recheck_any: false,
                    setting: Some("set metadata on basis"),
                };
                return keep::keep_existing(
                    (&target).into(),
                    &held.file,
                    &current,
                    (meta, flags),
                    condition,
                    keeping,
                )?
                .required();
            }
        }
        // `Any` may finish through the retained inode after a concurrent
        // publication.
        if condition != TargetCondition::Any {
            require_rooted_named_identity(
                &target.root,
                &target.relative,
                &target.label,
                &held.file,
                condition,
            )?;
        }
        Ok(KeptFile {
            identity: published_identity(&held.file, flags)?,
            metadata: MetadataOutcome::default(),
        })
    }

    #[cfg(test)]
    pub(super) fn seed_basis(
        &mut self,
        target: PartialTarget<'_>,
        len: u64,
        block: u64,
        final_ranges: Option<&[(u64, u64)]>,
        attempt: u32,
    ) -> Result<SeededBasis> {
        self.seed_basis_impl(
            target,
            len,
            block,
            final_ranges,
            attempt,
            SeedHow::default(),
        )
        .map(|(basis, _)| basis)
    }

    #[allow(clippy::too_many_arguments)]
    fn seed_basis_impl(
        &mut self,
        target: PartialTarget<'_>,
        len: u64,
        block: u64,
        final_ranges: Option<&[(u64, u64)]>,
        attempt: u32,
        how: SeedHow,
    ) -> Result<(SeededBasis, bool)> {
        let SeedHow {
            stage_only,
            clone_final,
        } = how;
        let PartialTarget { path, id: copy_id } = target;
        if !hash_response_fits(block, if stage_only { 0 } else { len }) {
            bail!("invalid block reuse request");
        }
        if let Some(ranges) = final_ranges {
            let mut previous_end = 0;
            for &(start, end) in ranges {
                if start < previous_end
                    || start >= end
                    || end > len
                    || !start.is_multiple_of(block)
                    || (end != len && !end.is_multiple_of(block))
                {
                    bail!("invalid final basis ranges");
                }
                previous_end = end;
            }
        }
        let target = self.destination_mutation_target(path)?;
        let expected = target.location();
        // A previous failed job may have left a hold on this connection. It is
        // only an optional donor here, unlike the explicit FinishBasis request.
        let held = self
            .held_basis
            .take()
            .filter(|held| held.location == expected && held.copy_id == *copy_id);
        let scope = self.stage_scope;
        // When Prepare found donors, seeding creates and registers the
        // output instead. Coordinate that whole operation with the other
        // users of this file's temporary name too.
        let _changing = stages::changing(stages::of(scope, &target, copy_id, false));
        // On macOS a clone is a new file, made before the sidecar: then the
        // whole sidecar is hashed, as a resumed one is.
        #[cfg(target_os = "macos")]
        if stage_only || (clone_final && final_ranges.is_some_and(|ranges| !ranges.is_empty())) {
            self.try_clone_basis(
                &target,
                copy_id,
                final_ranges.is_none_or(|ranges| !ranges.is_empty()),
            )?;
        }
        #[cfg(not(target_os = "macos"))]
        let _ = clone_final;
        // Prepare has replaced an earlier attempt's sidecar that is wider
        // than this attempt's staged mode, which is not sent here. One that
        // is not is resumed as it is.
        let (stage, own_donor) = self.open_stage_with(
            &target,
            copy_id,
            StagePolicy::new(Sidecar::Partial).resume(None),
            |relative| {
                // A sidecar of this copy that this receiver does not hold,
                // as one a receiver that has since ended left, is only a
                // donor: it is opened for reading before the new sidecar
                // replaces it at the name.
                (!stages::holds(stages::of(scope, &target, copy_id, false), relative))
                    .then(|| target.root.open_regular_read(relative).ok())
                    .flatten()
                    .filter(|file| {
                        file.metadata()
                            .is_ok_and(|m| is_owned_partial(&m) && m.len() > 0)
                    })
            },
        )?;
        let basis_size = stage.opened.basis_size();
        let (relative, label, output) = (stage.relative, stage.label, stage.file);
        let location = FileLocation::Rooted {
            root: target.root.identity(),
            relative: relative.clone(),
        };
        // Retry bytes already belong to this invocation. Hash them in place;
        // copying them onto themselves adds writes without improving safety.
        let mut input = None;
        let access = SeedAccess::new(&output);
        if basis_size.unwrap_or(0) == 0 && len > 0 {
            input = own_donor.filter(|donor| access.admits(donor));
        }
        if input.is_none() && basis_size.unwrap_or(0) == 0 && len > 0 {
            for candidate in self.candidate_partials(&target) {
                let Ok(relative) = RelativePath::new(&candidate) else {
                    continue;
                };
                let candidate_location = FileLocation::Rooted {
                    root: target.root.identity(),
                    relative,
                };
                if candidate_location == location {
                    continue;
                }
                // Donors are read-only hints. Missing or unsuitable files are
                // cache misses; successful reads are hashed from the same buffer
                // that is written, even if the donor changes or is unlinked.
                let opened = RelativePath::new(&candidate)
                    .and_then(|relative| target.root.open_regular_read(&relative));
                if let Ok(file) = opened {
                    if file
                        .metadata()
                        .is_ok_and(|m| is_owned_partial(&m) && m.len() > 0)
                        && access.admits(&file)
                    {
                        input = Some(file);
                        break;
                    }
                }
            }
        }
        // A previous transfer's partial is usually closer to the source than
        // the old final. Use the final only when no readable candidate exists.
        let mut selected_final = None;
        let mut final_donor = false;
        if final_ranges.is_none_or(|ranges| !ranges.is_empty())
            && basis_size.unwrap_or(0) == 0
            && input.is_none()
        {
            let open_noatime = self.inode_preservation.open_noatime;
            input = held.map(|held| held.file).or_else(|| {
                snapshots::final_or_older_file(&target, open_noatime).map(|(file, _)| file)
            });
            selected_final = input.as_ref().and(final_ranges);
            final_donor = input.is_some();
        }
        // A partial's bytes, and the final file's when no matching ranges
        // were selected, are not just the new contents. A staged basis on
        // macOS copies nothing from the final: it compares it instead, and
        // clones it only where no ACL entries are inherited.
        let seeds_other_bytes = !final_donor || (!stage_only && selected_final.is_none());
        if final_donor
            && seeds_other_bytes
            && !input.as_ref().is_some_and(|donor| access.admits(donor))
        {
            input = None;
            final_donor = false;
        }
        // A donor's bytes go only into a sidecar created for them: an empty
        // one found at the name may have been opened while its mode was
        // wider, as when an earlier attempt created it in the final mode.
        let (output, basis_size) = if input.is_some() && basis_size.is_some() {
            drop(output);
            let stage = self.open_stage(&target, copy_id, StagePolicy::new(Sidecar::Partial))?;
            anyhow::ensure!(
                stage.relative == relative,
                "partial {} changed its name while creating it",
                label.display()
            );
            // The new sidecar takes the directory's entries as they are now.
            let access = SeedAccess::new(&stage.file);
            if seeds_other_bytes && !input.as_ref().is_some_and(|donor| access.admits(donor)) {
                input = None;
                selected_final = None;
                final_donor = false;
            }
            (stage.file, None)
        } else {
            (output, basis_size)
        };
        // Neither the donor nor the stage changes while the stage takes the
        // donor's contents over.
        let stage_length = self.guarded_length(&output, None)?;
        let mut donor_length = match &input {
            Some(donor) => self.guarded_length(donor, None)?,
            None => None,
        };
        if let (Some(donor), Some(stage)) = (&donor_length, &stage_length) {
            if Arc::ptr_eq(donor, stage) {
                // Where inode numbers can collide, these two cannot be held
                // apart. The stage does without the donor.
                donor_length = None;
                input = None;
                selected_final = None;
                final_donor = false;
            }
        }
        let _donor = donor_length.as_ref().map(|length| length.alone());
        let mut seeding = stage_length.as_ref().map(|length| length.alone());
        // How long the older contents are that the stage takes or holds, and
        // how much of them it may keep.
        let old_len = match &input {
            Some(donor) => donor.metadata()?.len(),
            // Not what it was before it was held.
            None if basis_size.is_some() => output.metadata()?.len(),
            None => 0,
        };
        let reusable = reusable_len(old_len, len, self.whole_unit_writes);
        if input.is_none() {
            // The stage's own contents, before anything is hashed: the hashes
            // tell what it keeps.
            keep_reusable(&output, len, self.whole_unit_writes)?;
        }
        // Another process can change the donor all the same. A sender that may
        // read what the destination holds learns nothing from that.
        let donor = input
            .as_ref()
            .filter(|_| self.whole_unit_writes)
            .map(File::try_clone)
            .transpose()?;
        let donor_changed = || -> io::Result<bool> {
            match &donor {
                Some(donor) => Ok(donor.metadata()?.len() != old_len),
                None => Ok(false),
            }
        };
        if stage_only {
            let mut compare_final = false;
            if let Some(input) = input.as_ref() {
                let _copy = self
                    .operation
                    .span(crate::transfer_observations::Stage::FilesystemCopy);
                if final_donor {
                    let donor = input.metadata()?;
                    // Several workers write into the stage next, which ZFS
                    // may not take in a file that was just cloned
                    // (openzfs/zfs#19739).
                    #[cfg(target_os = "linux")]
                    let cloned = reusable > 0
                        && shares_blocks_safely(&output)
                        && super::basis_copy::try_clone(input, &output, reusable);
                    #[cfg(not(target_os = "linux"))]
                    let cloned = false;
                    // APFS was tried before creating the sidecar. Without a
                    // clone, retain bounded windows instead of copying bytes
                    // that comparison may immediately replace.
                    compare_final = !cloned;
                    if compare_final
                        && donor.len() > 0
                        && donor.blocks().saturating_mul(512) >= donor.len()
                    {
                        // Keep the existing dense-file allocation policy. Do
                        // not materialize sparse donor holes or cloned extents.
                        self.preallocate_new_partial(&output, len)?;
                    }
                } else {
                    let donor = input.metadata()?;
                    let stop = Some(&self.stop.clone());
                    let kept = reusable;
                    super::basis_copy::seed_stage(
                        input,
                        &output,
                        kept,
                        !self.sparse,
                        stop,
                        || {
                            // Preserve sparse extents and successful clones. Dense
                            // donors still reserve capacity before copying begins.
                            if donor.blocks().saturating_mul(512) >= donor.len() {
                                self.preallocate_new_partial(&output, len)?;
                            }
                            Ok(())
                        },
                    )?;
                }
            }
            #[cfg(debug_assertions)]
            test_race_barrier(
                "SYQ_TEST_STAGED_BASIS_READY_FILE",
                "SYQ_TEST_STAGED_BASIS_CONTINUE_FILE",
                "staged comparison basis",
            )?;
            // Never replace an existing partial with an older final-file donor.
            if donor_changed()? {
                keep_reusable(&output, unit_start(reusable), true)?;
            }
            ensure_copy_length(&output, len)?;
            if let Some(declared) = &mut seeding {
                declared.declare(len);
            }
            drop(seeding);
            let output = stages::hold(
                stages::of(self.stage_scope, &target, copy_id, false),
                &relative,
                output,
                None,
                true,
                len,
            )?;
            self.cache_entry(location, attempt, true, CachedFile::held(output, len));
            return Ok((
                SeededBasis {
                    hashes: Vec::new(),
                    selected_final: false,
                },
                compare_final,
            ));
        }
        // Where the filesystem can clone, the final file the comparison
        // selected is cloned into the sidecar when asked, and its matching
        // blocks are hashed from the sidecar: nothing is written for them,
        // and the hashes show what the sidecar holds, whatever the file held
        // when it was compared. The sidecar then holds the file's other
        // bytes too until they are replaced, so only a file whose access the
        // sidecar's admits is cloned.
        #[cfg(target_os = "linux")]
        let cloned = clone_final
            && selected_final.is_some()
            && !self.sparse
            && basis_size.unwrap_or(0) == 0
            && match input.as_ref() {
                Some(donor) if SeedAccess::new(&output).admits(donor) => {
                    let size = reusable;
                    let cloned = size > 0 && super::basis_copy::try_clone(donor, &output, size);
                    #[cfg(debug_assertions)]
                    if cloned {
                        record_test_event("SYQ_TEST_SEED_CLONES", format_args!("clone {size}"))?;
                    }
                    cloned
                }
                _ => false,
            };
        #[cfg(not(target_os = "linux"))]
        let cloned = false;
        if cloned && donor_changed()? {
            // Before anything is hashed, too.
            keep_reusable(&output, unit_start(reusable), true)?;
        }
        // Keep the holes of a sparse donor when copying its matching blocks.
        let holes = match &input {
            Some(donor) if !self.fills_holes => {
                let donor = donor.metadata()?;
                donor.blocks().saturating_mul(512) < donor.len()
            }
            _ => false,
        };
        // Sparse writes on macOS need F_PUNCHHOLE even for a fresh file.
        // APFS supports it. HFS+ can report few blocks for a compressed
        // file but refuses that request, so keep ordinary writes there.
        #[cfg(target_os = "macos")]
        let holes = holes && crate::rooted::filesystem_is(&output, b"apfs").unwrap_or(false);
        if basis_size.unwrap_or(0) == 0 && !cloned {
            if holes {
                crate::sparse::set_len(&output, len)?;
            } else {
                self.preallocate_new_partial(&output, len)?;
            }
        }
        // A cached donor can disappear or become unsuitable before opening.
        // Freshly allocated zeros are not old copy data worth scanning.
        // Retry bytes are read through the held sidecar's own descriptor.
        let own = input.is_none() && basis_size.unwrap_or(0) > 0;
        let reader: Option<&File> = if cloned {
            Some(&output)
        } else {
            input.as_ref().or(own.then_some(&*output))
        };
        // Seeding from another file can write most of a large replacement.
        // Clones and checks of the stage's own bytes do not issue writes.
        #[cfg(target_os = "linux")]
        let mut copied = if input.is_some() && !cloned && !self.sparse {
            writeback::Target::on_file(&output, output.metadata()?.dev())
                .map(writeback::Target::stream)
        } else {
            None
        };
        let mut hashes = Vec::new();
        if let Some(reader) = reader {
            let whole = [(0, len)];
            let ranges = selected_final.unwrap_or(&whole);
            let count: u64 = ranges
                .iter()
                .map(|(start, end)| (end - start).div_ceil(block))
                .sum();
            hashes.reserve(count as usize);
            let mut buffer = vec![0; block.min(len) as usize];
            'ranges: for &(start, end) in ranges {
                for off in (start..end).step_by(block as usize) {
                    self.stop.check()?;
                    let bytes = &mut buffer[..(len - off).min(block) as usize];
                    if reader.read_exact_at(bytes, off).is_err()
                        || (ends_short(bytes.len() as u64, block)
                            && (old_len != len || donor_changed()?))
                    {
                        // An absent trailing hash means the controller must transfer
                        // that block, even when subsequent selected ranges exist.
                        break 'ranges;
                    }
                    let hash = self.hash_policy.algorithm.hash(bytes);
                    if input.is_some() && !cloned {
                        #[cfg(debug_assertions)]
                        test_race_barrier(
                            "SYQ_TEST_REUSE_READY_FILE",
                            "SYQ_TEST_REUSE_CONTINUE_FILE",
                            "reuse buffered bytes",
                        )?;
                        if self.sparse || holes {
                            crate::sparse::write_at(&output, bytes, off, false)
                        } else {
                            output.write_all_at(bytes, off)
                        }
                        .context("write reused block")?;
                        #[cfg(target_os = "linux")]
                        if let Some(pending) = &mut copied {
                            pending.piece(&output, bytes.len() as u64, false)?;
                        }
                    }
                    hashes.push(hash);
                }
            }
        }
        // It is no longer than that. Nothing hashed goes.
        ensure_copy_length(&output, len)?;
        if let Some(declared) = &mut seeding {
            declared.declare(len);
        }
        drop(seeding);
        #[cfg(target_os = "linux")]
        if let Some(mut pending) = copied {
            pending.finish(&output)?;
        }
        let output = stages::hold(
            stages::of(self.stage_scope, &target, copy_id, false),
            &relative,
            output,
            None,
            true,
            len,
        )?;
        self.cache_entry(location, attempt, true, CachedFile::held(output, len));
        Ok((
            SeededBasis {
                hashes,
                selected_final: selected_final.is_some(),
            },
            false,
        ))
    }

    #[cfg(target_os = "macos")]
    fn try_clone_basis(
        &mut self,
        target: &RootedTarget,
        copy_id: &CopyId,
        allow_final: bool,
    ) -> Result<()> {
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_BASIS_CLONE_UNSUPPORTED").is_some() {
            return Ok(());
        }
        // APFS cloning creates a new name. Try it before opening a new sidecar,
        // and never unlink or replace an existing resumable output to clone.
        let creation = sidecars::begin()?;
        let (relative, _, cloned) = with_rooted_partial(target, copy_id, |relative, _| {
            if target.root.metadata_optional(relative)?.is_some() {
                return Ok(None);
            }
            let mut donor = None;
            for candidate in self.candidate_partials(target) {
                let file = RelativePath::new(&candidate)
                    .and_then(|path| target.root.open_regular_read(&path));
                if let Ok(file) = file {
                    if file
                        .metadata()
                        .is_ok_and(|m| is_owned_partial(&m) && m.len() > 0)
                    {
                        donor = Some(file);
                        break;
                    }
                }
            }
            if donor.is_none() && allow_final {
                let open_noatime = self.inode_preservation.open_noatime;
                donor = snapshots::final_or_older_file(target, open_noatime).map(|(file, _)| file);
            }
            let Some(file) = donor else {
                return Ok(None);
            };
            let metadata = file.metadata()?;
            // Clone the donor's actual size; preparation resizes it to the
            // planned output length, including growth and shrinkage.
            target
                .root
                .clone_file_open(&file, &metadata, relative, metadata.len())
        })?;
        if let Some(clone) = cloned {
            creation.register_with(&target.root, &relative, Sidecar::Partial, || {
                clone.metadata().map(|metadata| identity_of(&metadata))
            })?;
            // Preparation resizes the clone and declares its size.
            let cloned = clone.metadata()?.len();
            stages::hold(
                stages::of(self.stage_scope, target, copy_id, false),
                &relative,
                clone.into(),
                None,
                true,
                cloned,
            )?;
        }
        Ok(())
    }

    /// `inspect_parent` sees the directory that will hold the copy, so a
    /// caller can learn about the destination filesystem before it creates
    /// anything there.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(super) fn prepare_local_copy<T>(
        &self,
        source: &RegisteredPath,
        dst: &[u8],
        inspect_parent: impl FnOnce(&File) -> T,
    ) -> Result<(File, fs::Metadata, RootedTarget, T)> {
        let source_target = self
            .registered_source_target(source)
            .context("resolve registered local-copy source")?;
        let source_label = PathBuf::from(OsStr::from_bytes(source.relative()));
        let s = open_registered_source(&source_target, self.inode_preservation.open_noatime)
            .with_context(|| format!("open registered source {}", source_label.display()))?;
        let destination_root = self
            .destination_root
            .clone()
            .context("local copy requires a registered destination root")?;
        let dp = PathBuf::from(OsStr::from_bytes(dst));
        let destination_relative = RelativePath::new(dst)?;
        let destination_label = self.logical_destination_path(&dp);
        #[cfg(debug_assertions)]
        hold_copy_local_before_destination_open_for_test()?;
        let source_metadata = s.metadata()?;
        let parent = destination_root.resolve_parent(&destination_relative)?;
        let inspected = inspect_parent(parent.directory());
        drop(parent);
        Ok((
            s,
            source_metadata,
            RootedTarget {
                root: destination_root,
                relative: destination_relative,
                label: destination_label,
                create_missing_parents: false,
            },
            inspected,
        ))
    }

    /// A staged copy could safely replace a hard-linked destination, but a
    /// command that names the same file is still a self-copy and should not
    /// silently replace its own selected source. The in-place open repeats
    /// this check against the exact descriptor before truncation. It is made
    /// right before the destination is touched: looking the name up costs an
    /// NFS client a request, which a pair known to need the range path spares.
    pub(super) fn require_not_self_copy(
        target: &RootedTarget,
        source_metadata: &fs::Metadata,
    ) -> Result<()> {
        let parent = target.root.resolve_parent(&target.relative)?;
        match parent.metadata() {
            Ok(metadata)
                if metadata.is_file()
                    && metadata.dev == source_metadata.dev()
                    && metadata.ino == source_metadata.ino() =>
            {
                bail!(
                    "source and destination are the same file: {}",
                    target.label.display()
                )
            }
            Ok(_) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error).with_context(|| format!("stat {}", target.label.display())),
        }
    }

    /// Copy a whole same-machine file without routing its bytes through the
    /// transport. Prefer copy_file_range; eligible local filesystems and the
    /// measured asynchronous NFS destination case use a sequential userspace
    /// writer when offload is unsupported. File workers still run in parallel;
    /// other filesystem pairs retain the adaptive range path.
    #[cfg(target_os = "linux")]
    pub(super) fn copy_local(
        &mut self,
        source: &RegisteredPath,
        dst: &[u8],
        policy: CopyLocalPolicy<'_>,
        copy_id: &CopyId,
        size: u64,
        mode: u32,
    ) -> Result<CopyLocalOutcome> {
        let _copy = self
            .operation
            .span(crate::transfer_observations::Stage::FilesystemCopy);
        // An equality probe that found a difference may have retained the
        // destination inode; the replacement is staged and published by name.
        self.held_basis.take();
        let CopyLocalPolicy {
            inplace,
            group,
            update,
            replace_partial,
            allow_sequential_nfs_fallback,
            allow_sequential_local_fallback,
            progress,
        } = policy;
        let mut progress = CopyProgress::new(progress, size);
        // A new entry lives on its directory's filesystem, so the directory
        // answers every filesystem question before a sidecar exists.
        let (s, source_metadata, target, destination) =
            self.prepare_local_copy(source, dst, opened_file_system)?;
        let (destination_key, destination_fs) =
            destination.context("inspect the destination filesystem")?;
        let source_label = PathBuf::from(OsStr::from_bytes(source.relative()));
        let destination_root = target.root.clone();
        let source_key = file_system_key(&s, source_metadata.dev());
        let source_fs = file_system_traits(&s, source_key);
        // Exercise fallback policy independently of the filesystem hosting the
        // integration tests. Apply before the NFS/synchronous overrides so those
        // exclusions can still be tested with otherwise eligible local traits.
        #[cfg(debug_assertions)]
        let (source_fs, destination_fs) = match std::env::var("SYQ_TEST_COPY_LOCAL_FS").as_deref() {
            Ok("local") => {
                let local = FileSystemTraits {
                    measured_local_source: true,
                    local_userspace_copy: true,
                    ..FileSystemTraits::default()
                };
                (local, local)
            }
            Ok(pair @ ("zfs-xfs" | "tmpfs-xfs")) => (
                FileSystemTraits {
                    file_system_type: if pair == "tmpfs-xfs" {
                        libc::TMPFS_MAGIC as u32
                    } else {
                        fs_caps::ZFS_SUPER_MAGIC
                    },
                    local_userspace_copy: pair == "tmpfs-xfs",
                    ..FileSystemTraits::default()
                },
                FileSystemTraits {
                    file_system_type: fs_caps::XFS_SUPER_MAGIC,
                    local_userspace_copy: true,
                    ..FileSystemTraits::default()
                },
            ),
            Ok("unsupported") => (FileSystemTraits::default(), FileSystemTraits::default()),
            Ok(value) => panic!("unknown SYQ_TEST_COPY_LOCAL_FS value: {value}"),
            Err(_) => (source_fs, destination_fs),
        };
        #[cfg(debug_assertions)]
        let source_fs = FileSystemTraits {
            is_nfs: source_fs.is_nfs
                || std::env::var_os("SYQ_TEST_COPY_LOCAL_SOURCE_NFS").is_some(),
            measured_local_source: source_fs.measured_local_source
                || std::env::var_os("SYQ_TEST_COPY_LOCAL_SOURCE_DISK").is_some(),
            ..source_fs
        };
        #[cfg(debug_assertions)]
        let destination_fs = FileSystemTraits {
            is_nfs: destination_fs.is_nfs || std::env::var_os("SYQ_TEST_COPY_LOCAL_NFS").is_some(),
            synchronous: destination_fs.synchronous
                || std::env::var_os("SYQ_TEST_COPY_LOCAL_NFS_SYNC").is_some(),
            ..destination_fs
        };
        // A synchronous NFS mount makes every write wait for the server.
        // Leave those writes and NFS-to-NFS copies on the existing path.
        let use_sequential_nfs_fallback = allow_sequential_nfs_fallback
            && !source_fs.is_nfs
            && source_fs.measured_local_source
            && destination_fs.is_nfs
            && !destination_fs.synchronous;
        let staged_auto_or_one = !inplace && allow_sequential_nfs_fallback;
        // An unlistable parent cannot rule out a resumable partial.
        let fresh = || {
            inplace
                || replace_partial
                || self.descriptor_session.partials.contains(&target) == Some(false)
        };
        let can_stream = !self.sparse && !destination_fs.synchronous;
        let nfs_read = can_stream
            && nfs_read_copy(
                source_fs,
                destination_fs,
                size,
                allow_sequential_local_fallback,
                staged_auto_or_one,
                fresh,
                crate::resources::Capacity::initial_memory,
            );
        // Keep the range path's space reservation and hole detection
        // outside the original small XFS/ZFS fallback.
        let previously_ranged =
            nfs_read || !allow_sequential_local_fallback || size > CROSS_FS_SMALL_FILE;
        let cross_fs = can_stream
            && (nfs_read || cross_fs_userspace_copy(
                source_fs.file_system_type,
                destination_fs.file_system_type,
                size,
                allow_sequential_local_fallback,
                staged_auto_or_one,
            ))
            // Even dense files can report few blocks on ZFS before the
            // transaction commits or when compressed. Check the first hole
            // on this private descriptor when the block count is ambiguous.
            && (!previously_ranged
                || source_metadata.blocks().saturating_mul(512) >= source_metadata.len()
                || crate::sparse::seek_extent(&s, 0, libc::SEEK_HOLE)
                    .is_ok_and(|off| off >= source_metadata.len()))
            && (nfs_read || fresh());
        let use_userspace_fallback = cross_fs
            || self.sparse
            || use_sequential_nfs_fallback
            || (allow_sequential_local_fallback
                && source_fs.local_userspace_copy
                && destination_fs.local_userspace_copy
                && !source_fs.is_nfs
                && !destination_fs.is_nfs
                && !destination_fs.synchronous);
        let copy_pair = (source_key, destination_key);
        let copy_pair_unsupported = unsupported_copy_pairs()
            .lock()
            .unwrap()
            .contains(&copy_pair);
        if copy_pair_unsupported && !use_userspace_fallback {
            // An earlier file already showed that this pair cannot offload.
            // Leave the destination alone: a sidecar created only to be
            // removed costs two directory changes for every file, and an
            // in-place file opened or created only to be closed costs the
            // requests of its open and the one that Prepare repeats.
            return Ok(CopyLocalOutcome::Unsupported);
        }
        Self::require_not_self_copy(&target, &source_metadata)?;
        // Advisory sequential readahead for the kernel copy on Linux.
        unsafe {
            libc::posix_fadvise(s.as_raw_fd(), 0, 0, libc::POSIX_FADV_SEQUENTIAL);
        }
        self.uncache_rooted(&destination_root, &target.relative);
        let (mut target_relative, mut target_label) =
            (target.relative.clone(), target.label.clone());
        // Old bytes must be overwritten even where the source has holes.
        let mut old_len = 0;
        // Whether this copy created the file it writes in place, rather
        // than updating an existing one (`--in-place=update`).
        let mut created_inplace = true;
        let d = if inplace {
            // A retry writes the file this copy already holds, and
            // `--in-place=update` an existing one it can vouch for. The
            // coordinator sends the in-place creation mode
            // (`inplace_creation_mode`).
            let output = self
                .open_inplace_output(&target, copy_id, update, None, Some((mode, group)), size)?
                .context("in-place creation was requested")?;
            let (file, fresh, stage) = match output {
                InplaceOutput::Held(held) => {
                    created_inplace = held.created;
                    // A stage, when the name held another file.
                    let stage = (held.relative != target.relative).then_some(held.relative);
                    (held.file, false, stage)
                }
                InplaceOutput::Updated(file) => {
                    created_inplace = false;
                    (file, false, None)
                }
                InplaceOutput::Created { file, stage } => (file, true, stage),
            };
            if let Some(stage) = stage {
                target_label = stages::label(&target, &stage);
                target_relative = stage;
            }
            if !fresh {
                let metadata = file.metadata()?;
                if metadata.dev() == source_metadata.dev()
                    && metadata.ino() == source_metadata.ino()
                {
                    bail!(
                        "source and destination are the same file: {}",
                        target_label.display()
                    );
                }
                // Only shorten our own earlier creation here. A refused
                // offload can still hand an existing file back to Prepare
                // without ever having written to it.
                if created_inplace && metadata.len() > size {
                    file.set_len(size).with_context(|| {
                        format!("shorten confined file {}", target_label.display())
                    })?;
                }
                old_len = metadata.len();
            }
            file
        } else {
            // On the cross-filesystem fallback, a rerun with a partial uses
            // ranges to reuse it. Other whole-file copies restart from zero.
            let kind = if cross_fs {
                Sidecar::Partial
            } else {
                Sidecar::Stage
            };
            let Stage {
                relative,
                label,
                file: d,
                opened,
            } = self.open_stage(
                &target,
                copy_id,
                StagePolicy::new(kind).resume(Some(PRIVATE_PARTIAL_MODE)),
            )?;
            target_relative = relative;
            target_label = label;
            if opened.basis_size().is_some() {
                if !replace_partial {
                    // Preserve resumable data unless the coordinator chose
                    // whole-file copying for a source-change retry.
                    return Ok(CopyLocalOutcome::Unsupported);
                }
                d.set_len(0)
                    .context("truncate partial for local-copy retry")?;
            }
            d
        };
        let mut userspace_fallback = copy_pair_unsupported && use_userspace_fallback;
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_COPY_LOCAL_EXDEV").is_some() {
            unsupported_copy_pairs().lock().unwrap().insert(copy_pair);
            if use_userspace_fallback {
                userspace_fallback = true;
            } else {
                let partial_metadata = d.metadata()?;
                drop(d);
                if !inplace {
                    discard_rooted_copy_partial(
                        &destination_root,
                        &target_relative,
                        &target_label,
                        partial_metadata.dev(),
                        partial_metadata.ino(),
                    )?;
                }
                return Ok(CopyLocalOutcome::Unsupported);
            }
        }
        // Preserve physical clones before considering read-ahead. A clone
        // needs no source data in memory; metadata I/O is not a reason to
        // prefetch the contents of a successfully cloned file.
        let local_read_ahead = source_fs.local_userspace_copy
            && destination_fs.local_userspace_copy
            && !source_fs.is_nfs
            && !destination_fs.is_nfs
            && !destination_fs.synchronous
            && !userspace_fallback;
        // copy_file_range can clone on filesystems outside the measured
        // read-ahead set too. Sparse mode cannot use its byte-copy fallback,
        // which can fill holes, so try an explicit clone before scanning zeros.
        // Preserve a whole-file reflink before splitting a large staged
        // copy for writeback. An overlay can pass cloning to its upper layer.
        let clone_before_pacing = !inplace
            && !destination_fs.synchronous
            && size > crate::read_ahead::BLOCK
            && source_fs.file_system_type == destination_fs.file_system_type
            && (destination_fs.file_system_type == fs_caps::BTRFS_SUPER_MAGIC
                || destination_fs.file_system_type == libc::OVERLAYFS_SUPER_MAGIC as u32);
        // A partial last block can be cloned at EOF but not over the
        // interior of a longer file. Share the complete blocks and write
        // just the tail, leaving the old length until Finalize.
        let clone_len = if !created_inplace && old_len > size {
            // Use the source's I/O size as an alignment hint, including
            // the record size on ZFS.
            let block = source_metadata.blksize().max(1);
            size - size % block
        } else {
            size
        };
        // On ZFS copy_file_range otherwise copies the entire unaligned
        // file into a longer one, even when whole records can be shared.
        let clone_records = clone_len < size
            && source_fs.file_system_type == fs_caps::ZFS_SUPER_MAGIC
            && destination_fs.file_system_type == fs_caps::ZFS_SUPER_MAGIC;
        let has_holes =
            crate::sparse::Spans::worthwhile(&s, source_fs.file_system_type, &source_metadata);
        let cloned = (local_read_ahead
            || self.sparse
            || has_holes
            || clone_before_pacing
            || (clone_records && source_key == destination_key))
            && !userspace_fallback
            && clone_len > 0
            && crate::local_copy::try_clone(&s, &d, clone_len);
        #[cfg(debug_assertions)]
        if cloned {
            record_test_event(
                "SYQ_TEST_COPY_LOCAL_CLONES",
                format_args!("clone {clone_len}"),
            )?;
        }
        userspace_fallback |= if cloned {
            clone_len < size
        } else {
            self.sparse
        };
        // Keep server-side copies and successful clones intact. A buffered
        // local copy can consume just as much cache as a remote write.
        let mut pace = if inplace
            || self.sparse
            || cloned
            || destination_fs.synchronous
            || (source_fs.network
                && destination_fs.network
                && !(destination_fs.is_nfs && writeback::nfs_client_copy(&d)))
        {
            None
        } else {
            writeback::Local::new(destination_fs.file_system_type)
        };
        let preparation = &mut self.read_ahead;
        let mut read_ahead = (local_read_ahead && !cloned).then(|| preparation.range(&s, 0..size));
        let mut source_offset: libc::off64_t = 0;
        let mut destination_offset: libc::off64_t = 0;
        let mut remaining = if cloned { 0 } else { size };
        let mut previous_input = crate::read_ahead::Activity::sample();
        let mut refused = (remaining > 0 && !userspace_fallback)
            .then(|| crate::local_copy::settle(&s, &d).err())
            .flatten();
        // A clone has the holes already.
        let has_holes = has_holes && !cloned;
        // Otherwise a staged copy gets room for the whole file. That takes no longer than for
        // one hole. Later XFS would count twice what is written by then, and also what it
        // sets aside for a file that grows. That would also stay in the holes.
        let keeps_holes = self.sparse || !self.fills_holes;
        let dense = if !has_holes || inplace {
            false
        } else if keeps_holes {
            ensure_copy_length(&d, size)?;
            false
        } else {
            !allocate(&d, libc::FALLOC_FL_KEEP_SIZE, 0, size)
                .with_context(|| format!("write {}", target_label.display()))?
        };
        let mut holes = has_holes.then(|| SourceHoles {
            source: &s,
            source_label: &source_label,
            target_label: &target_label,
            size,
            spans: Default::default(),
            keep: keeps_holes,
            in_place: inplace,
            least: if inplace && keeps_holes {
                crate::sparse::least_hole(&d)
            } else {
                0
            },
            dense,
        });
        while remaining > 0 && !userspace_fallback {
            let at = size - remaining;
            let len = match &mut holes {
                None => remaining,
                // The kernel gets the start, data or not: if it refuses that, nothing is
                // written yet.
                Some(_) if at == 0 => size.min(if keeps_holes {
                    4096
                } else {
                    crate::read_ahead::BLOCK
                }),
                Some(holes) => match holes.next(at, &d, pace.as_mut())? {
                    crate::sparse::Span::Data(end) => end - at,
                    crate::sparse::Span::Hole(end) => {
                        remaining = size - end;
                        source_offset = end as libc::off64_t;
                        destination_offset = source_offset;
                        progress.advance(end)?;
                        continue;
                    }
                },
            };
            // SAFETY: each offset is its own local that outlives the call, so
            // the kernel reads and advances the two through distinct pointers.
            let mut copy = || unsafe {
                libc::copy_file_range(
                    s.as_raw_fd(),
                    &mut source_offset,
                    d.as_raw_fd(),
                    &mut destination_offset,
                    if clone_records && size - remaining < clone_len {
                        // ZFS can also share records between datasets in
                        // one pool via copy_file_range. Send the partial
                        // last record in a separate call.
                        (clone_len - (size - remaining)) as usize
                    } else if pace.is_some() && source_fs.is_nfs && destination_fs.is_nfs {
                        len.min(writeback::LOCAL_STEP) as usize
                    } else if read_ahead.is_some() || pace.is_some() {
                        len.min(crate::read_ahead::BLOCK) as usize
                    } else {
                        // Preserve server-side copy offload as one operation.
                        // Progress follows its successful return, like a clone.
                        len as usize
                    },
                    0,
                )
            };
            let n = if refused.is_some() { -1 } else { copy() };
            if n < 0 {
                // What is not left to the kernel is as if it refused.
                let e = refused.take().unwrap_or_else(io::Error::last_os_error);
                let raw = e.raw_os_error().unwrap_or(0);
                // First-block failure with a "can't offload" errno: signal fallback.
                if remaining == size
                    && matches!(
                        raw,
                        libc::EXDEV | libc::ENOSYS | libc::EOPNOTSUPP | libc::EINVAL
                    )
                {
                    if matches!(raw, libc::EXDEV | libc::ENOSYS | libc::EOPNOTSUPP) {
                        unsupported_copy_pairs().lock().unwrap().insert(copy_pair);
                    }
                    if use_userspace_fallback {
                        userspace_fallback = true;
                        continue;
                    }
                    let partial_metadata = d.metadata()?;
                    drop(d);
                    if !inplace {
                        // The planner probed before this empty sidecar existed.
                        // A content-identical fallback completes through its
                        // retained basis fd and would otherwise orphan it.
                        discard_rooted_copy_partial(
                            &destination_root,
                            &target_relative,
                            &target_label,
                            partial_metadata.dev(),
                            partial_metadata.ino(),
                        )?;
                    }
                    return Ok(CopyLocalOutcome::Unsupported);
                }
                if raw == libc::EINTR {
                    continue;
                }
                return Err(e).with_context(|| {
                    format!(
                        "copy_file_range {} -> {}",
                        source_label.display(),
                        target_label.display()
                    )
                });
            }
            if n == 0 {
                return Err(source_shortened(&source_label));
            }
            remaining -= n as u64;
            if let Some(p) = pace.as_mut() {
                p.advance(&d, n as u64, remaining == 0)?;
            }
            progress.advance(size - remaining)?;
            if let Some(read_ahead) = &mut read_ahead {
                let prepare = if read_ahead.needs_observation() {
                    let current = crate::read_ahead::Activity::sample();
                    let input = current.input_since(previous_input);
                    previous_input = current;
                    input
                } else {
                    false
                };
                read_ahead.advance(size - remaining, prepare);
                #[cfg(debug_assertions)]
                if size - remaining == n as u64 {
                    test_race_barrier(
                        "SYQ_TEST_OVERLAP_READY",
                        "SYQ_TEST_OVERLAP_CONTINUE",
                        "local copy first block",
                    )?;
                }
            }
        }
        drop(read_ahead);

        if userspace_fallback {
            // Reserve before writing as the range path would.
            if cross_fs && previously_ranged && !(has_holes && keeps_holes) {
                reserve_stream_space(&d, destination_fs, size)?;
            }
            // Keep every complete block of a successful clone. A refused
            // offload still restarts from the beginning.
            let start = if cloned { clone_len } else { 0 };
            if let Some(p) = pace.take() {
                p.finish(&d)?;
                pace = writeback::Local::new(destination_fs.file_system_type);
                if cross_fs && source_fs.file_system_type == libc::TMPFS_MAGIC as u32 {
                    if let Some(local) = &mut pace {
                        local.tmpfs_input(size);
                    }
                }
            }
            let mut prepared = preparation.range(&s, start..size);
            let nfs_read = cross_fs && nfs_read;
            let mut remaining = size - start;
            let block = if nfs_read || cloned {
                remaining.min(1 << 20) as usize
            } else {
                1 << 20
            };
            let mut buffer = vec![0u8; block];
            while remaining > 0 {
                let at = size - remaining;
                let len = match &mut holes {
                    None => remaining,
                    Some(holes) => match holes.next(at, &d, pace.as_mut())? {
                        crate::sparse::Span::Data(end) => end - at,
                        crate::sparse::Span::Hole(end) => {
                            remaining = size - end;
                            progress.advance(end)?;
                            continue;
                        }
                    },
                };
                let want = len.min(buffer.len() as u64) as usize;
                let before = prepared
                    .needs_observation()
                    .then(crate::read_ahead::Activity::sample);
                let n = s
                    .read_at(&mut buffer[..want], at)
                    .with_context(|| format!("read {}", source_label.display()))?;
                if n == 0 {
                    return Err(source_shortened(&source_label));
                }
                let prepare = before.is_some_and(|before| {
                    crate::read_ahead::Activity::sample().read_wait_since(before)
                });
                if self.sparse {
                    // Zeros over an in-place file's old bytes must clear them.
                    crate::sparse::write_at(&d, &buffer[..n], at, at < old_len)
                } else {
                    d.write_all_at(&buffer[..n], at)
                }
                .with_context(|| format!("write {}", target_label.display()))?;
                if let Some(p) = pace.as_mut() {
                    p.advance(&d, n as u64, remaining == n as u64)?;
                }
                progress.advance(size - remaining + n as u64)?;
                #[cfg(debug_assertions)]
                if remaining == size - start {
                    test_race_barrier(
                        "SYQ_TEST_COPY_LOCAL_WRITTEN_FILE",
                        "SYQ_TEST_COPY_LOCAL_CONTINUE_FILE",
                        "local-copy first write",
                    )?;
                    if std::env::var_os("SYQ_TEST_FAIL_COPY_LOCAL_AFTER_WRITE").is_some() {
                        return Err(io::Error::from_raw_os_error(libc::ENOSPC))
                            .context("test local-copy write failure");
                    }
                }
                remaining -= n as u64;
                prepared.advance_copy(size - remaining, prepare, nfs_read);
            }
            drop(prepared);
            if created_inplace {
                ensure_copy_length(&d, size)?;
            }
        }
        // Nothing was written for a hole at the end. A longer file that is updated in place
        // is cut later.
        if has_holes && d.metadata()?.len() < size {
            ensure_copy_length(&d, size)?;
        }
        if let Some(p) = pace {
            p.finish(&d)?;
        }
        if inplace {
            // Creation can return a writable descriptor for a read-only mode.
            // Keep it for the immediately following Finalize: reopening the
            // completed file for writing would fail. Finalize removes every
            // attempt for this path, so CopyLocal needs no wire attempt field.
            let d = stages::hold(
                stages::of(self.stage_scope, &target, copy_id, true),
                &target_relative,
                d,
                None,
                created_inplace,
                size,
            )?;
            self.cache_entry(target.location(), 0, false, CachedFile::held(d, size));
        } else {
            // Finalize takes the held duplicate. Collect errors on this
            // descriptor now: closing it flushes, as an NFS client does at
            // every close, and reports what the writes left.
            let d = stages::hold(
                stages::of(self.stage_scope, &target, copy_id, false),
                &target_relative,
                d,
                None,
                true,
                size,
            )?;
            close_writer(d, &target_label)?;
        }
        _copy.bytes(size);
        #[cfg(debug_assertions)]
        if !inplace {
            test_race_barrier(
                "SYQ_TEST_COPY_LOCAL_COPIED_READY_FILE",
                "SYQ_TEST_COPY_LOCAL_COPIED_CONTINUE_FILE",
                "local copy written to its partial",
            )?;
        }
        Ok(CopyLocalOutcome::Copied)
    }

    #[cfg(target_os = "macos")]
    pub(super) fn copy_local(
        &mut self,
        source: &RegisteredPath,
        dst: &[u8],
        policy: CopyLocalPolicy<'_>,
        copy_id: &CopyId,
        size: u64,
        _mode: u32,
    ) -> Result<CopyLocalOutcome> {
        let _copy = self
            .operation
            .span(crate::transfer_observations::Stage::FilesystemCopy);
        self.held_basis.take();
        #[cfg(debug_assertions)]
        record_test_event("SYQ_TEST_COPY_LOCAL_REQUESTS", format_args!("copy-local"))?;
        // This operation stages a new inode; callers must stream in-place
        // writes even if a future coordinator bypasses copy selection.
        if policy.inplace {
            return Ok(CopyLocalOutcome::Unsupported);
        }
        let (source, source_metadata, target, ()) = self.prepare_local_copy(source, dst, |_| ())?;
        Self::require_not_self_copy(&target, &source_metadata)?;
        let root = target.root.clone();
        let (partial, label) = rooted_partial_target(&target, copy_id)?;
        self.uncache_rooted(&root, &target.relative);
        self.uncache_rooted(&root, &partial);
        if policy.replace_partial {
            if let Some(metadata) = root.metadata_optional(&partial)? {
                if is_owned_rooted_partial(metadata) {
                    discard_rooted_copy_partial(
                        &root,
                        &partial,
                        &label,
                        metadata.dev,
                        metadata.ino,
                    )?;
                }
            }
        }
        let creation = sidecars::begin()?;
        let staging_cache = policy
            .allow_sequential_local_fallback
            .then(|| self.clone_staging.cache());
        let outcome = match root.clone_file_open_cached(
            &source,
            &source_metadata,
            &partial,
            size,
            staging_cache,
        )? {
            Some(clone) => {
                // As on Linux, a later copy on this machine clones the file
                // again rather than resuming this partial.
                creation.register_with(&root, &partial, Sidecar::Stage, || {
                    clone.metadata().map(|metadata| identity_of(&metadata))
                })?;
                // Finalize publishes the clone through this descriptor, as
                // on Linux. Like staged Linux offload, it leaves no
                // writer-cache entry: CopyLocal has no attempt field.
                stages::hold(
                    stages::of(self.stage_scope, &target, copy_id, false),
                    &partial,
                    clone.into(),
                    None,
                    true,
                    size,
                )?;
                _copy.bytes(size);
                #[cfg(debug_assertions)]
                test_race_barrier(
                    "SYQ_TEST_COPY_LOCAL_COPIED_READY_FILE",
                    "SYQ_TEST_COPY_LOCAL_COPIED_CONTINUE_FILE",
                    "local copy written to its partial",
                )?;
                CopyLocalOutcome::Copied
            }
            None => CopyLocalOutcome::Unsupported,
        };
        Ok(outcome)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    pub(super) fn copy_local(
        &mut self,
        _source: &RegisteredPath,
        _dst: &[u8],
        _policy: CopyLocalPolicy<'_>,
        _copy_id: &CopyId,
        _size: u64,
        _mode: u32,
    ) -> Result<CopyLocalOutcome> {
        Ok(CopyLocalOutcome::Unsupported)
    }

    fn read_small_batch(&mut self, reads: &[SmallRead]) -> Result<Response> {
        let blocks = self.read_small_sources(reads, |_, _, data, hash| SmallBlock {
            source: None,
            data,
            hash,
        })?;
        Ok(Response::SmallBlocks(blocks))
    }

    /// The files among `listed`, by their place there, that the receiver wants, if
    /// there are few and they take no more than it asked for together with their
    /// attributes. None of one that could not be read. The last ones are left out if
    /// reading takes long.
    pub(crate) fn read_listed(
        &mut self,
        listed: &[(&RegisteredPath, &Entry)],
        wanted: &ContentsAhead,
    ) -> Result<Vec<(usize, Option<SmallBlock>)>> {
        let bytes = u64::from(wanted.bytes);
        let files: Vec<_> = listed
            .iter()
            .enumerate()
            .filter(|(_, (_, entry))| wanted.includes(entry))
            .collect();
        if files.is_empty() || !wanted.admits(files.iter().map(|(_, (_, entry))| *entry)) {
            #[cfg(debug_assertions)]
            record_test_event("SYQ_TEST_LISTED_CONTENTS", format_args!("sent 0"))?;
            return Ok(Vec::new());
        }
        let reads = files
            .iter()
            .map(|(_, (source, entry))| {
                Ok(SmallRead {
                    path: entry.path.clone(),
                    source: Some(source.join(&entry.path)?),
                    // So that a request for the file opens it again.
                    attempt: u32::MAX,
                    len: entry.size as u32,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        self.small_read_limit = Some(LISTED_READING);
        #[cfg(debug_assertions)]
        if let Ok(milliseconds) = std::env::var("SYQ_TEST_LISTED_READING_MS") {
            self.small_read_limit = Some(std::time::Duration::from_millis(milliseconds.parse()?));
        }
        let blocks = self.read_small_sources(&reads, |_, _, data, hash| SmallBlock {
            source: None,
            data,
            hash,
        })?;
        // The attributes were read again.
        let mut room = bytes;
        let files: Vec<_> = files
            .into_iter()
            .zip(blocks)
            .map(|((index, _), block)| (index, block.ok()))
            .take_while(|(_, block)| {
                let bytes = block.as_ref().map_or(0, SmallBlock::bytes_with_attributes);
                let left = room.checked_sub(bytes);
                room = left.unwrap_or(0);
                left.is_some()
            })
            .collect();
        Ok(files)
    }

    /// Return only the blocks of each source whose comparison hashes differ
    /// from what the destination holds. Each source is compared a chunk of
    /// whole blocks at a time, so no more of it is held than one chunk and
    /// its differing blocks.
    fn read_differing_batch(
        &mut self,
        block: u64,
        reads: &[DifferingRead],
        inline: u64,
    ) -> Result<Response> {
        if !(MIN_HASH_BLOCK_BYTES..=MAX_HASH_BLOCK_BYTES).contains(&block) {
            bail!("invalid comparison block size {block}");
        }
        let total: u64 = reads.iter().map(|read| u64::from(read.len)).sum();
        if total > MAX_READ_BYTES {
            bail!("small-file batch requests {total} bytes, exceeding the {MAX_READ_BYTES}-byte protocol limit");
        }
        let chunk = DIFFERING_READ_CHUNK.max(block) / block * block;
        // A compact reply has one budget for the group. Keeping the
        // ordinary comparison groups is important for lightly edited
        // trees. Many fully changed neighbours can otherwise fill a
        // large reply even when each one fits by itself.
        let mut remaining = if inline == COMPACT_PATCH_BYTES {
            inline
        } else {
            MAX_READ_BYTES
        };
        let mut differing: Vec<_> = reads
            .iter()
            .map(|read| {
                let result = self
                    .read_differing(read, block, chunk, inline.min(remaining))
                    .map_err(|error| errstr(&error))?;
                remaining -= result.data.len() as u64;
                Ok(result)
            })
            .collect();
        self.recheck_small_sources(reads, &mut differing, errstr)?;
        Ok(Response::DifferingBlocks(differing))
    }

    /// Compare one source with the destination's block hashes, `chunk` bytes
    /// at a time. A comparison that only decides whether the file is
    /// unchanged stops at its first differing block. A file whose differing
    /// blocks pass `inline` is compared to its end but
    /// returns no data: the sender reads its differing blocks itself and
    /// streams its patch. A file read in one chunk sends its differing
    /// blocks as read; a longer one reads them again once compared, into a
    /// buffer of exactly their size, rather than keeping blocks that might
    /// all be discarded.
    fn read_differing(
        &mut self,
        read: &DifferingRead,
        block: u64,
        chunk: u64,
        inline: u64,
    ) -> Result<DifferingBlocks> {
        let len = u64::from(read.len);
        let algorithm = self.hash_policy.algorithm;
        let mut matching = Vec::with_capacity(len.div_ceil(block) as usize);
        if len == 0 {
            // Metadata is enough for an empty file, even with mode 000.
            self.source_content_target(read.source.as_ref())?;
        }
        let mut buffer = vec![0; chunk.min(len) as usize];
        // Prepare the next chunks while this one is compared.
        let chunks = len > chunk;
        if chunks {
            self.begin_source_range(0..len);
        }
        // An in-place update carried in compact pieces still needs the
        // source digest of the ordinary patch for the commit-time check.
        let mut aggregate = (self.hash_policy.transfer_integrity
            && !read.compare_only
            && inline < len
            && len <= MAX_DIFFERING_FILE_BYTES)
            .then(|| self.hash_policy.payload_algorithm().hasher());
        // The bytes of the blocks that differ.
        let mut differing = 0;
        let compared = (|| -> Result<()> {
            let mut off = 0;
            while off < len {
                let read_len = chunk.min(len - off) as usize;
                let contents = &mut buffer[..read_len];
                self.read_source_into(
                    &read.path,
                    read.source.as_ref(),
                    read.attempt,
                    off,
                    contents,
                )?;
                let _hash = self
                    .operation
                    .span(crate::transfer_observations::Stage::Hashing);
                for piece in contents.chunks(block as usize) {
                    let same = read.expected.get(matching.len()) == Some(&algorithm.hash(piece));
                    matching.push(same);
                    if !same {
                        if let Some(hasher) = &mut aggregate {
                            hasher.update(piece);
                        }
                        differing += piece.len() as u64;
                        if read.compare_only {
                            return Ok(());
                        }
                    }
                }
                off += read_len as u64;
            }
            Ok(())
        })();
        if chunks {
            self.end_source_range();
        }
        if read.compare_only {
            // By the time it is copied, or compared with another destination,
            // another file can have its name.
            self.close_source(&read.path, read.source.as_ref());
        }
        compared?;
        let streamed = !read.compare_only && differing > inline;
        let data = if read.compare_only || differing == 0 || streamed {
            Vec::new()
        } else if !chunks && differing == len {
            // Every block of a file read in one chunk differs: send it as
            // read.
            buffer
        } else {
            let mut data = Vec::with_capacity(differing as usize);
            let block = block as usize;
            let mut index = 0;
            while index < matching.len() {
                if matching[index] {
                    index += 1;
                    continue;
                }
                let start = index;
                while index < matching.len() && !matching[index] {
                    index += 1;
                }
                let range = start * block..(index * block).min(len as usize);
                if chunks {
                    let at = data.len();
                    data.resize(at + range.len(), 0);
                    self.read_source_into(
                        &read.path,
                        read.source.as_ref(),
                        read.attempt,
                        range.start as u64,
                        &mut data[at..],
                    )?;
                } else {
                    data.extend_from_slice(&buffer[range]);
                }
            }
            data
        };
        // Only the differing blocks are sent, so only they take a payload
        // hash, and only when transfers are checked. Each streamed piece
        // also carries its own hash from the actual read.
        let hash = if streamed {
            aggregate.map_or([0; 32], |hash| hash.finalize())
        } else if self.hash_policy.transfer_integrity {
            self.observed_payload_hash(&data)
        } else {
            [0; 32]
        };
        Ok(DifferingBlocks {
            source: None,
            matching,
            data,
            hash,
        })
    }

    /// Tests give each file the delay of distant storage, whether
    /// the sender or the receiver reads it.
    #[cfg(debug_assertions)]
    pub(super) fn delay_small_read() {
        if let Some(delay) = std::env::var("SYQ_TEST_SMALL_READ_MS")
            .ok()
            .and_then(|value| value.parse().ok())
        {
            std::thread::sleep(std::time::Duration::from_millis(delay));
        }
    }

    /// Read each small source whole, convert its contents and payload hash
    /// with `convert` as soon as it is read, and attach the source's metadata
    /// rechecked after every read.
    fn read_small_sources<R: SmallSourceRead, T: SmallSourceResult>(
        &mut self,
        reads: &[R],
        mut convert: impl FnMut(&Self, &R, Vec<u8>, ContentDigest) -> T,
    ) -> Result<Vec<std::result::Result<T, WireError>>> {
        let limit = (self.small_read_limit.take()).map(|limit| (std::time::Instant::now(), limit));
        let total: u64 = reads.iter().map(|read| u64::from(read.len())).sum();
        if total > MAX_READ_BYTES {
            bail!("small-file batch requests {total} bytes, exceeding the {MAX_READ_BYTES}-byte protocol limit");
        }
        let mut blocks = Vec::with_capacity(reads.len());
        for read in reads {
            #[cfg(debug_assertions)]
            Self::delay_small_read();
            // Metadata is enough for an empty file, even with mode 000.
            let result = if read.len() == 0 {
                self.source_content_target(read.source())
                    .map(|_| (Vec::new(), self.observed_payload_hash(&[])))
            } else {
                self.read_small_source(read.path(), read.source(), read.attempt(), read.len())
            };
            blocks.push(
                result
                    .map(|(data, hash)| convert(self, read, data, hash))
                    .map_err(|error| wire_error(&error)),
            );
            if limit.is_some_and(|(started, limit)| started.elapsed() >= limit) {
                break;
            }
        }
        self.recheck_small_sources(&reads[..blocks.len()], &mut blocks, wire_error)?;
        Ok(blocks)
    }

    /// Attach to each source read without error its metadata, rechecked
    /// after every file of the batch was read. A source that cannot be
    /// checked fails alone.
    fn recheck_small_sources<R: SmallSourceRead, T: SmallSourceResult, E: std::fmt::Debug>(
        &mut self,
        reads: &[R],
        blocks: &mut [std::result::Result<T, E>],
        failure: impl Fn(&anyhow::Error) -> E,
    ) -> Result<()> {
        #[cfg(debug_assertions)]
        test_race_barrier(
            "SYQ_TEST_SOURCE_RECHECK_READY_FILE",
            "SYQ_TEST_SOURCE_RECHECK_CONTINUE_FILE",
            "small-file source recheck before sending",
        )?;
        // Return the metadata alongside the data, avoiding a separate round
        // trip. Never substitute a diagnostic path for a registered source's
        // capability.
        for registered in [true, false] {
            let indices: Vec<_> = reads
                .iter()
                .enumerate()
                .filter_map(|(i, read)| {
                    (blocks[i].is_ok() && read.source().is_some() == registered).then_some(i)
                })
                .collect();
            if indices.is_empty() {
                continue;
            }
            let paths: Vec<_> = indices.iter().map(|&i| reads[i].path().clone()).collect();
            let sources: Option<Vec<_>> = registered.then(|| {
                indices
                    .iter()
                    .map(|&i| reads[i].source().cloned().unwrap())
                    .collect()
            });
            let entries = self.stat_sources_request(&paths, sources.as_deref(), false, true);
            let entries: Vec<Result<_>> = match entries {
                Ok(lookups) => lookups.found.into_iter().map(Ok).collect(),
                Err(error) if paths.len() == 1 => vec![Err(error)],
                Err(_) => (0..paths.len())
                    .map(|i| {
                        let source = sources.as_ref().map(|sources| &sources[i..=i]);
                        self.stat_sources_request(&paths[i..=i], source, false, true)
                            .map(|mut lookups| lookups.found.pop().flatten())
                    })
                    .collect(),
            };
            for (i, entry) in indices.into_iter().zip(entries) {
                match entry {
                    Ok(entry) => blocks[i].as_mut().unwrap().set_source(entry),
                    Err(error) => blocks[i] = Err(failure(&error)),
                }
            }
        }
        Ok(())
    }

    /// Create `put`'s file at its name, exclusively, write it and set its
    /// metadata, for `--in-place=new`. Returns `None`, having written
    /// nothing, when the name already holds something, or when the file
    /// must be published without replacing: then it is staged.
    fn create_small_inplace(
        &mut self,
        put: &SmallPut,
        rooted: &RootedTarget,
        meta: &mut Cow<'_, Meta>,
        flags: &mut u8,
    ) -> Result<Option<Option<(u64, u64)>>> {
        if matches!(
            put.condition,
            TargetCondition::Matches { .. } | TargetCondition::MatchesFingerprint { .. }
        ) {
            return Ok(None);
        }
        let acl = has_acl(meta.inode_metadata.as_deref());
        // The group publication sets, which a new file created with another
        // one waits for owner-only (`inplace_group_mode`).
        let group = (*flags & flags::GROUP != 0).then_some(meta.gid);
        let create_mode = inplace_creation_mode(meta.mode, *flags, acl);
        let mode = self.inplace_group_mode(rooted, create_mode, group, true);
        // The whole file is written here and never read back. Its metadata,
        // read as soon as it is created, costs an NFS client nothing and
        // serves the metadata step and the identity.
        let file = match self.create_new_inplace_file(&rooted.root, &rooted.relative, mode, true) {
            Ok(file) => HeldFile::from(file),
            Err(error) if error_is_kind(&error, io::ErrorKind::AlreadyExists) => return Ok(None),
            Err(error) => {
                return Err(error.context(format!("create {}", rooted.label.display())));
            }
        };
        let created = file.metadata()?;
        note_created_owner(&created);
        // Without -p a new file gets the mode creating it gives.
        if *flags & flags::RECEIVER_MODE != 0 {
            meta.to_mut().mode = self.new_file_mode(rooted, meta.mode)?;
            *flags = (*flags & !flags::RECEIVER_MODE) | flags::MODE;
        }
        let data = &put.data;
        // Tests stop a small in-place copy after it created its file, as a
        // destination that refuses the write does.
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_FAIL_INPLACE_PUT").is_some() {
            return Err(io::Error::from_raw_os_error(libc::EPERM))
                .with_context(|| format!("write {}", rooted.label.display()));
        }
        observed_write(&self.operation, &file, data, 0, self.sparse)
            .with_context(|| format!("write {}", rooted.label.display()))?;
        check_written_file(&rooted.root, Some(created.dev()), &file, &rooted.label)?;
        set_meta_written_file(&file, meta, *flags, &created)
            .with_context(|| format!("set metadata {}", rooted.label.display()))?;
        // As when an in-place file is finalized (`finalize_held`): the file
        // is finished only while its name still leads to it.
        if rooted.root.link_counts_trusted_on(created.dev(), &file) {
            require_rooted_named_identity_known(
                &rooted.root,
                &rooted.relative,
                &rooted.label,
                &created,
                TargetCondition::Any,
            )?;
        }
        Ok(Some(known_identity(&created, *flags)))
    }

    /// Write a whole small file through its private partial and atomically
    /// rename it into place. Keeping this as one request preserves pipelining;
    /// unlike an in-place write, no partial final-named file is ever visible.
    pub(super) fn put_small(&mut self, put: &SmallPut) -> Result<Option<(u64, u64)>> {
        let target = PartialTarget {
            path: &put.path,
            id: &put.copy_id,
        };
        let mut meta = Cow::Borrowed(&put.meta);
        let mut flags = put.flags;
        let inplace = put.inplace;
        self.check_put(put)?;
        if inplace && put.expected_hash.is_some() {
            bail!("a file with an expected hash is staged, not written in place");
        }
        if inplace && put.clone_of.is_some() {
            bail!("a clone is staged, not written in place");
        }
        let rooted = self.destination_mutation_target(target.path)?;
        self.uncache_rooted(&rooted.root, &rooted.relative);
        if inplace {
            // Only a file this creates is written at its name. Whatever else
            // the name holds is replaced through a stage, below, as any
            // changed file is.
            if let Some(identity) =
                self.create_small_inplace(put, &rooted, &mut meta, &mut flags)?
            {
                return Ok(identity);
            }
            let mut put = put.clone();
            let replaced = self.resolve_publication(
                &rooted,
                &mut put.meta,
                &mut put.flags,
                &mut None,
                put.scanned,
            )?;
            let mut stage = self.create_small_stage(&put, rooted)?;
            stage.replaced = replaced;
            self.write_small_stage(&put, None, &stage, None)?;
            let published = self.publish_small_stage(&put, &stage)?;
            return self.finish_small_stage(&put, stage, published);
        }
        let stage = self.create_small_stage(put, rooted)?;
        self.write_small_stage(put, None, &stage, None)?;
        let published = self.publish_small_stage(put, &stage)?;
        self.finish_small_stage(put, stage, published)
    }

    pub(super) fn hash_blocks(
        &mut self,
        target: HashTarget<'_>,
        options: HashOptions,
        copy_id: &CopyId,
    ) -> Result<Vec<ContentDigest>> {
        let HashOptions {
            off,
            which,
            block,
            len,
            attempt,
        } = options;
        anyhow::ensure!(
            block > 0 && off.is_multiple_of(block) && off.checked_add(len).is_some(),
            "invalid hash interval"
        );
        if target.source.is_some()
            || (self.destination_root.is_none() && !self.source_roots.is_empty())
        {
            #[cfg(debug_assertions)]
            if std::env::var_os("SYQ_TEST_FAIL_SOURCE_BLOCK_HASH").is_some() {
                bail!("injected whole-source hash failure");
            }
            if which != Which::Final {
                bail!("source block hash is only valid for the final source file");
            }
            if let Some((_, source_target)) = self.source_content_target(target.source)? {
                let file =
                    open_registered_source(&source_target, self.inode_preservation.open_noatime)?;
                // A partial block describes only the source's actual EOF
                // tail, not an arbitrary prefix that could be queried byte
                // by byte. Full-block windows need no extra metadata lookup.
                anyhow::ensure!(
                    len.is_multiple_of(block) || off + len == file.metadata()?.len(),
                    "short source hash block must end at the file's current EOF"
                );
                return self.hash_file_blocks(&file, off, block, len);
            }
            // Only an explicitly unconfined rsync source session can reach
            // this legacy branch after source roots have been initialized.
        }
        if let Some(target) = self.rooted_destination_target(target.path)? {
            let file = if which == Which::Partial {
                // The sidecar this receiver holds, read with positioned
                // reads: its duplicates on other connections share one
                // offset.
                with_rooted_partial(&target, copy_id, |relative, label| {
                    let held = stages::of(self.stage_scope, &target, copy_id, false);
                    let (file, _) = self.cached_held(label, held, relative, attempt)?;
                    Ok(file.file().try_clone()?)
                })?
                .2
            } else {
                let location = target.location();
                match self.cached_clone(location, attempt, false)? {
                    Some(file) => file,
                    None => target.root.open_regular_read(&target.relative)?.into(),
                }
            };
            return self.hash_file_blocks(&file, off, block, len);
        }
        // A sidecar is only ever read beneath a destination root.
        if which == Which::Partial {
            bail!("{UNROOTED_MUTATION}");
        }
        let p = resolve(target.path);
        let f = match self.cached_clone(FileLocation::Path(p.clone()), attempt, false)? {
            Some(file) => file,
            None => open_existing_regular(&p, false)?.into(),
        };
        crate::inode_metadata::prepare_read(&f, self.inode_preservation.open_noatime);
        self.hash_file_blocks(&f, off, block, len)
    }

    /// The hashes of `len` bytes of `file` at `off`, block by block. A short
    /// last block has none unless the file ends there (`proto::ends_short`),
    /// and counts as different.
    fn hash_file_blocks(
        &mut self,
        file: &File,
        off: u64,
        block: u64,
        len: u64,
    ) -> Result<Vec<ContentDigest>> {
        if !ends_short(len, block) {
            return self.hash_blocks_of(file, off, block, len);
        }
        let whole = len / block * block;
        let mut hashes = self.hash_blocks_of(file, off, block, whole)?;
        let length = self.guarded_length(file, None)?;
        let _alone = length.as_ref().map(|length| length.alone());
        // As in `read_end`, which cannot lend this executor's read buffer.
        let ends = || Ok::<_, io::Error>(file.metadata()?.len() == off + len);
        if ends()? {
            let end = self.hash_blocks_of(file, off + whole, block, len - whole)?;
            if ends()? {
                hashes.extend(end);
            }
        }
        Ok(hashes)
    }

    fn hash_blocks_of(
        &mut self,
        file: &File,
        off: u64,
        block: u64,
        len: u64,
    ) -> Result<Vec<ContentDigest>> {
        // Reading a MiB at a time lets NFS use a full read request. Linux
        // caches mount traits, so we can use smaller buffers on local disks
        // without asking a network server about the mount for every file.
        let wide = block.min(len) > HASH_READ_BYTES as u64;
        #[cfg(target_os = "linux")]
        let wide = wide && opened_file_system(file).is_ok_and(|(_, fs)| fs.network);
        let limit = if wide {
            NETWORK_HASH_READ_BYTES
        } else {
            HASH_READ_BYTES
        };
        let stop = self.stop.clone();
        let mut reader = stop.reading(ReadAt { file, pos: off });
        self.hash_reader(&mut reader, block, len, limit)
    }

    fn hash_window(
        &mut self,
        partial: PartialTarget<'_>,
        off: u64,
        len: u32,
        block: u64,
        attempt: u32,
        final_basis: bool,
    ) -> Result<Vec<ContentDigest>> {
        anyhow::ensure!(
            crate::proto::hash_window_fits(off, len, block),
            "invalid hash window"
        );
        let target = self.destination_mutation_target(partial.path)?;
        if !final_basis {
            self.comparison_window = None;
        }
        if final_basis {
            let location = target.location();
            // Only the bytes need to survive this request. Keeping a donor
            // descriptor in the window would pin replaced files after an error
            // or cancellation, while the connection continues serving other work.
            let open_noatime = self.inode_preservation.open_noatime;
            let Some((file, older)) = snapshots::final_or_older_file(&target, open_noatime) else {
                return Ok(vec![
                    self.hash_policy.algorithm.hash(&[]);
                    u64::from(len).div_ceil(block) as usize
                ]);
            };
            let metadata = file.metadata()?;
            let mut window = self
                .comparison_window
                .take()
                .filter(|window| {
                    window.location == location
                        && window.copy_id == *partial.id
                        && window.attempt == attempt
                })
                .unwrap_or_else(|| ComparisonWindow {
                    location,
                    copy_id: *partial.id,
                    attempt,
                    blocks: Vec::new(),
                    // A snapshot's holes can be on a filesystem that has them
                    // when this one does not.
                    sparse: !older && metadata.blocks().saturating_mul(512) < metadata.len(),
                });
            let retained: u64 = window
                .blocks
                .iter()
                .map(|(_, bytes)| bytes.len() as u64)
                .sum();
            anyhow::ensure!(
                retained + u64::from(len) <= MAX_READ_BYTES,
                "too many unconsumed comparison bytes"
            );
            anyhow::ensure!(
                window
                    .blocks
                    .iter()
                    .all(|(pos, bytes)| *pos >= off + u64::from(len)
                        || pos + bytes.len() as u64 <= off),
                "overlapping comparison windows"
            );
            let mut hashes = Vec::new();
            let end = off + u64::from(len);
            let mut pos = off;
            while pos < end {
                let n = (end - pos).min(block) as usize;
                let mut bytes = vec![0; n];
                let mut got = 0;
                {
                    let reading = self
                        .operation
                        .span(crate::transfer_observations::Stage::SourceRead);
                    let mut read = || {
                        while got < n {
                            match file.read_at(&mut bytes[got..], pos + got as u64) {
                                Ok(0) => break,
                                Ok(n) => got += n,
                                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                                // The copy does not need a snapshot: the
                                // source has these bytes.
                                Err(_) if older => {
                                    got = 0;
                                    break;
                                }
                                Err(e) => return Err(e.into()),
                            }
                        }
                        Ok(())
                    };
                    let ended = if ends_short(n as u64, block) {
                        self.read_end(&file, &metadata, end, read)?.is_some()
                    } else {
                        read()?;
                        true
                    };
                    if !ended {
                        got = 0;
                    }
                    reading.bytes(got as u64);
                }
                let _hash = self
                    .operation
                    .span(crate::transfer_observations::Stage::Hashing);
                if got == n {
                    hashes.push(self.hash_policy.algorithm.hash(&bytes));
                    window.blocks.push((pos, bytes));
                } else {
                    // Missing donor bytes, and a short last block that the
                    // file goes on after, can never be confirmed as a match.
                    hashes.push(self.hash_policy.algorithm.hash(&[]));
                }
                pos += n as u64;
            }
            self.comparison_window = (!window.blocks.is_empty()).then_some(window);
            return Ok(hashes);
        }

        // The comparison reads the sidecar this receiver holds, which the
        // range writes that follow write through.
        let copy_id = *partial.id;
        let (_, _, file) = with_rooted_partial(&target, partial.id, |relative, label| {
            let held = stages::of(self.stage_scope, &target, &copy_id, false);
            let (file, _) = self.cached_held(label, held, relative, attempt)?;
            Ok(file.file().try_clone()?)
        })?;
        let end = off + u64::from(len);
        let mut buffer = vec![0; block.min(u64::from(len)) as usize];
        let mut hashes = Vec::with_capacity(u64::from(len).div_ceil(block) as usize);
        let mut pos = off;
        while pos < end {
            let n = (end - pos).min(block) as usize;
            let bytes = &mut buffer[..n];
            let mut lost = false;
            {
                let reading = self
                    .operation
                    .span(crate::transfer_observations::Stage::SourceRead);
                if self.whole_unit_writes && ends_short(n as u64, block) {
                    let known = file.metadata()?;
                    self.read_end(&file, &known, end, || Ok(file.read_exact_at(bytes, pos)?))?
                        .context("invalid hash window")?;
                } else if let Err(error) = file.read_exact_at(bytes, pos) {
                    // As a clone, the stage can hold damaged blocks of an
                    // older file: the source sends them again.
                    lost = error.raw_os_error() == Some(libc::EIO);
                    if !lost {
                        return Err(error.into());
                    }
                }
                reading.bytes(n as u64);
            }
            {
                let _hash = self
                    .operation
                    .span(crate::transfer_observations::Stage::Hashing);
                let bytes = if lost { &[] } else { &*bytes };
                hashes.push(self.hash_policy.algorithm.hash(bytes));
            }
            pos += n as u64;
        }
        Ok(hashes)
    }

    fn reuse_compared_range(
        &mut self,
        partial: PartialTarget<'_>,
        attempt: u32,
        off: u64,
        len: u32,
    ) -> Result<()> {
        let target = self.destination_mutation_target(partial.path)?;
        let window = self
            .comparison_window
            .as_mut()
            .context("no retained comparison window")?;
        anyhow::ensure!(
            window.location == target.location()
                && window.copy_id == *partial.id
                && window.attempt == attempt,
            "comparison window belongs to another file or attempt"
        );
        let index = window
            .blocks
            .iter()
            .position(|(pos, bytes)| *pos == off && bytes.len() == len as usize)
            .context("no retained comparison block at this offset and length")?;
        let (_, bytes) = window.blocks.remove(index);
        let sparse = self.sparse || window.sparse;
        self.write_range_bytes(partial, false, attempt, off, &bytes, sparse)
    }

    pub(crate) fn begin_source_range(&mut self, _range: std::ops::Range<u64>) {
        #[cfg(target_os = "linux")]
        self.read_ahead.begin_stream(_range);
    }

    pub(crate) fn shrink_source_range(&mut self, _end: u64) {
        #[cfg(target_os = "linux")]
        self.read_ahead.shrink_stream(_end);
    }

    pub(crate) fn end_source_range(&mut self) {
        #[cfg(target_os = "linux")]
        self.read_ahead.end_stream();
    }

    pub fn read_range(
        &mut self,
        path: &[u8],
        source: Option<&RegisteredPath>,
        attempt: u32,
        off: u64,
        len: u32,
    ) -> Result<Response> {
        if u64::from(len) > MAX_READ_BYTES {
            bail!("read length {len} exceeds the {MAX_READ_BYTES}-byte protocol limit");
        }
        let path = resolve(path);
        let compress = self.compress_ranges;
        let mut reader = self.source_reader(&path, source, attempt)?;
        if let Some(extents) = reader
            .sparse_range(off, len)
            .with_context(|| format!("read {} @{off}+{len}", path.display()))?
        {
            let hash = if self.hash_policy.transfer_integrity {
                let _hash = self
                    .operation
                    .span(crate::transfer_observations::Stage::Hashing);
                self.hash_policy
                    .payload_algorithm()
                    .hash_sparse(u64::from(len), &extents)
            } else {
                [0; 32]
            };
            return Ok(Response::SparseBlock {
                off,
                len,
                hash,
                extents,
            });
        }
        let data = reader
            .dense_block(off, len, compress)
            .with_context(|| format!("read {} @{off}+{len}", path.display()))?;
        Ok(Response::Block {
            off,
            hash: self.dense_range_hash(&data),
            data: data.into(),
        })
    }

    fn dense_range_hash(&self, data: &[u8]) -> ContentDigest {
        if self.hash_policy.transfer_integrity {
            let _hash = self
                .operation
                .span(crate::transfer_observations::Stage::Hashing);
            self.hash_policy.payload_algorithm().hash(data)
        } else {
            [0; 32]
        }
    }

    /// The batch wire format carries whole files, including their zero bytes.
    fn read_small_source(
        &mut self,
        path: &[u8],
        source: Option<&RegisteredPath>,
        attempt: u32,
        len: u32,
    ) -> Result<(Vec<u8>, ContentDigest)> {
        let path = resolve(path);
        let data = self
            .source_reader(&path, source, attempt)?
            .dense_block(0, len, false)
            .with_context(|| format!("read {} @0+{len}", path.display()))?;
        let hash = self.dense_range_hash(&data);
        Ok((data, hash))
    }

    /// Keep a sent range's allocation for another range or for hashing.
    /// Keep at most one, no larger than a read may be.
    pub(crate) fn reuse_read_buffer(&mut self, buffer: Vec<u8>) {
        if self.read_buffer.is_none() && buffer.capacity() as u64 <= MAX_READ_BYTES {
            self.read_buffer = Some(buffer);
        }
    }

    /// Release the shared read buffer when this connection pauses range reads.
    pub(crate) fn release_read_buffer(&mut self) {
        self.read_buffer = None;
    }

    /// Fill `data` from a source at `off`.
    fn read_source_into(
        &mut self,
        path: &[u8],
        source: Option<&RegisteredPath>,
        attempt: u32,
        off: u64,
        data: &mut [u8],
    ) -> Result<()> {
        let path = resolve(path);
        self.source_reader(&path, source, attempt)?
            .dense_into(data, off)
            .with_context(|| format!("read {} @{off}+{}", path.display(), data.len()))
    }

    fn source_reader(
        &mut self,
        path: &Path,
        source: Option<&RegisteredPath>,
        attempt: u32,
    ) -> Result<SourceReader<'_>> {
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_FAIL_READ_RANGE").is_some()
            || std::env::var_os("SYQ_TEST_FAIL_READ_RANGE_NAME")
                .is_some_and(|name| path.file_name() == Some(name.as_os_str()))
        {
            bail!("test read-range failure");
        }
        #[cfg(debug_assertions)]
        test_race_barrier(
            "SYQ_TEST_SOURCE_READ_READY_FILE",
            "SYQ_TEST_SOURCE_READ_CONTINUE_FILE",
            "source read",
        )?;
        let key = if let Some((root_id, target)) = self.source_content_target(source)? {
            let relative = source
                .expect("rooted source target requires a registered reference")
                .relative();
            self.cache_registered_source(root_id, relative, &target, attempt)?
        } else {
            self.cache_source_path(path, attempt)?
        };
        Ok(SourceReader {
            cached: self.fds.get_mut(&key).unwrap(),
            buffer: &mut self.read_buffer,
            operation: &self.operation,
            #[cfg(target_os = "linux")]
            preparation: &mut self.read_ahead,
        })
    }

    /// Close what this connection has open of a source.
    fn close_source(&mut self, path: &[u8], source: Option<&RegisteredPath>) {
        self.uncache_location(&match source {
            Some(source) => FileLocation::RegisteredSource {
                root: source.root(),
                relative: source.relative().to_vec(),
            },
            None => FileLocation::Path(resolve(path)),
        });
    }

    pub(super) fn write_range(
        &mut self,
        target: PartialTarget<'_>,
        inplace: bool,
        attempt: u32,
        off: u64,
        hash: ContentDigest,
        data: &[u8],
    ) -> Result<()> {
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_FAIL_WRITE_RANGE_NAME")
            .is_some_and(|name| resolve(target.path).file_name() == Some(name.as_os_str()))
        {
            bail!("test range write failure");
        }
        self.check_payload(data, hash)?;
        self.write_range_bytes(target, inplace, attempt, off, data, self.sparse)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn write_sparse_range(
        &mut self,
        target: PartialTarget<'_>,
        inplace: bool,
        attempt: u32,
        off: u64,
        len: u32,
        hash: ContentDigest,
        extents: &[crate::proto::SparseExtent],
    ) -> Result<()> {
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_FAIL_WRITE_RANGE_NAME")
            .is_some_and(|name| resolve(target.path).file_name() == Some(name.as_os_str()))
        {
            bail!("test range write failure");
        }
        crate::proto::validate_sparse_extents(len, extents)?;
        let len = u64::from(len);
        anyhow::ensure!(
            off.checked_add(len)
                .is_some_and(|end| end <= i64::MAX as u64),
            "sparse write offset overflow"
        );
        self.check_sparse_payload(len, extents, hash)?;
        let sparse = self.sparse;
        let units = self.writes_units_at_once();
        // APFS fills holes when a file grows, as one can that is written in place.
        let fills_holes = self.fills_holes || inplace && cfg!(target_os = "macos");
        self.write_held_range(target, inplace, attempt, off, len, |file, padding| {
            if !fills_holes {
                file.keep_holes();
            }
            let len = len + padding as u64;
            file.write_sparse_range_at(off, len, extents, sparse, inplace, units)
        })
    }

    fn write_range_bytes(
        &mut self,
        target: PartialTarget<'_>,
        inplace: bool,
        attempt: u32,
        off: u64,
        data: &[u8],
        sparse: bool,
    ) -> Result<()> {
        let len = data.len() as u64;
        self.write_held_range(target, inplace, attempt, off, len, |file, padding| {
            write_padded(data, off, padding, |data, off| {
                file.write_range_at(data, off, sparse)
            })?;
            Ok(len)
        })
    }

    fn write_held_range(
        &mut self,
        target: PartialTarget<'_>,
        inplace: bool,
        attempt: u32,
        off: u64,
        len: u64,
        apply: impl Fn(&CachedFile, usize) -> io::Result<u64>,
    ) -> Result<()> {
        let operation = self.operation.clone();
        let rooted = self.destination_mutation_target(target.path)?;
        if let Some(window) = self.comparison_window.as_mut().filter(|window| {
            window.location == rooted.location()
                && window.copy_id == *target.id
                && window.attempt == attempt
        }) {
            window.blocks.retain(|(pos, _)| *pos != off);
        }
        if self
            .comparison_window
            .as_ref()
            .is_some_and(|window| window.blocks.is_empty())
        {
            self.comparison_window = None;
        }
        let copy_id = *target.id;
        let whole_units_only = self.whole_unit_writes;
        #[cfg(target_os = "linux")]
        let staged_dense = !inplace && !self.sparse;
        let mut write = |relative: &RelativePath, label: &Path| {
            let held = stages::of(self.stage_scope, &rooted, &copy_id, inplace);
            let (file, _) = self.cached_held(label, held, relative, attempt)?;
            // No write goes past the size declared for the file.
            if crate::checks::enabled(crate::checks::Check::BoundedWrites)
                && file
                    .declared()
                    .is_some_and(|declared| off.checked_add(len).is_none_or(|end| end > declared))
            {
                return Ok(Err(anyhow!(
                    "write {} @{off} extends past the size declared for it",
                    label.display()
                )));
            }
            let whole = off.is_multiple_of(MIN_HASH_BLOCK_BYTES)
                && len.is_multiple_of(MIN_HASH_BLOCK_BYTES);
            let length = file.length().filter(|_| whole_units_only);
            let (within, mut end) = if whole {
                (length.map(|length| length.shared()), None)
            } else {
                (None, length.map(|length| length.alone()))
            };
            if whole_units_only {
                let stop = off.checked_add(len);
                let fits = match (&within, &end) {
                    (Some(declared), _) => stop.is_some_and(|stop| stop <= declared.size),
                    (_, Some(declared)) => {
                        off.is_multiple_of(MIN_HASH_BLOCK_BYTES) && stop == Some(declared.size)
                    }
                    _ => false,
                };
                if !fits {
                    return Ok(Err(anyhow!(
                        "write {} @{off} does not cover whole blocks of the file",
                        label.display()
                    )));
                }
            }
            // Only a file updated in place is longer than its new contents.
            let padding = match &end {
                Some(end) => match end_padding(&rooted, file.file(), end.size) {
                    Ok(padding) => padding,
                    Err(error) => return Ok(Err(error)),
                },
                None => 0,
            };
            let writing = operation.span(crate::transfer_observations::Stage::DestinationWrite);
            #[cfg(debug_assertions)]
            record_test_event(
                "SYQ_TEST_DESTINATION_WRITES",
                format_args!("write {off} {len}"),
            )?;
            let result = apply(file, padding);
            #[cfg(debug_assertions)]
            let result = crate::write_gate::write_error_for_test(off).and(result);
            #[cfg(target_os = "linux")]
            let result = result.and_then(|dirty| {
                if staged_dense {
                    writeback::range(file, off, len, dirty)
                } else {
                    Ok(())
                }
            });
            #[cfg(not(target_os = "linux"))]
            let result = result.map(|_| ());
            if let (Err(error), Some(writes)) = (&result, file.file().writes()) {
                writes.failed(error);
            }
            if result.is_ok() {
                writing.bytes(len);
                if let Some(end) = &mut end {
                    end.written_end = Some(end.size);
                }
            }
            // Keep a write error inside the successful access result: only
            // opening the name may trigger the filename-limit retry.
            Ok(result.with_context(|| format!("write {} @{off}", label.display())))
        };
        if inplace {
            write(&rooted.relative, &rooted.label)?
        } else {
            with_rooted_partial(&rooted, target.id, write)?.2
        }
    }

    /// Check a held file against `expected`: through its own descriptor,
    /// with positioned reads that leave the offset its duplicates share
    /// alone, or, for one opened for writing only, as an existing file a
    /// same-machine copy writes in place is, through `relative`, which must
    /// still lead to it.
    pub(super) fn verify_expected_held(
        root: &Root,
        relative: &RelativePath,
        file: &File,
        expected: &crate::hashing::ExpectedHashes,
        buffer: &mut [u8],
    ) -> Result<()> {
        // SAFETY: F_GETFL only reads the descriptor's status flags.
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        if flags >= 0 && flags & libc::O_ACCMODE == libc::O_WRONLY {
            let reader = root.open_regular_read(relative)?;
            let (written, read) = (file.metadata()?, reader.metadata()?);
            if (written.dev(), written.ino()) != (read.dev(), read.ino()) {
                bail!("destination changed before digest validation");
            }
            return Self::verify_expected_file(&reader, expected, buffer);
        }
        expected
            .verify_reader(&mut ReadAt { file, pos: 0 }, buffer)
            .context("expected file digest mismatch")
    }

    pub(super) fn verify_expected_file(
        file: &File,
        expected: &crate::hashing::ExpectedHashes,
        buffer: &mut [u8],
    ) -> Result<()> {
        let mut reader = file;
        reader.seek(SeekFrom::Start(0))?;
        expected
            .verify_reader(&mut reader, buffer)
            .context("expected file digest mismatch")
    }

    pub(super) fn validate_expected_path(
        &mut self,
        path: &[u8],
        expected: &crate::hashing::ExpectedHashes,
    ) -> Result<()> {
        self.stop.check()?;
        let target = self.destination_mutation_target(path)?;
        let (file, metadata) = target.root.open_regular_read_known(&target.relative)?;
        let mut reader = self.stop.reading(file);
        expected
            .verify_reader(
                &mut reader,
                crate::hashing::reusable_buffer(&mut self.read_buffer, Some(metadata.len())),
            )
            .context("expected file digest mismatch")
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn finish_basis_expected(
        &mut self,
        path: &[u8],
        copy_id: &CopyId,
        meta: &Meta,
        flags: u8,
        condition: TargetCondition,
        expected: Option<&crate::hashing::ExpectedHashes>,
    ) -> Result<KeptFile> {
        if let Some(expected) = expected {
            Self::verify_expected_file(
                &self.held_basis.as_ref().context("no retained basis")?.file,
                expected,
                crate::hashing::reusable_buffer(&mut self.read_buffer, None),
            )?;
        }
        self.finish_basis(path, copy_id, meta, flags, condition)
    }

    #[cfg(test)]
    pub(super) fn finalize(
        &mut self,
        path: &[u8],
        inplace: bool,
        copy_id: &CopyId,
        meta: &Meta,
        flags: u8,
        condition: TargetCondition,
    ) -> Result<Option<(u64, u64)>> {
        self.finalize_expected(
            None,
            path,
            inplace,
            copy_id,
            meta,
            flags,
            ScannedDestination::Unknown,
            condition,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn finalize_expected(
        &mut self,
        expected: Option<&crate::hashing::ExpectedHashes>,
        path: &[u8],
        inplace: bool,
        copy_id: &CopyId,
        meta: &Meta,
        flags: u8,
        scanned: ScannedDestination,
        condition: TargetCondition,
    ) -> Result<Option<(u64, u64)>> {
        let target = self.destination_mutation_target(path)?;
        self.finalize_rooted(
            &target, inplace, copy_id, meta, flags, scanned, condition, expected,
        )
    }

    /// Finalize the file this receiver holds for `target` (`stages`), never
    /// whatever the name holds now. A finalize that fails leaves the file
    /// held while its name still leads to it and the copy goes on, so that
    /// it can be finalized again. A Finalize sent again after its connection dropped waits for
    /// the first one, and then finds the file held again, or published, and
    /// then answers as the first one did.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn finalize_rooted(
        &mut self,
        target: &RootedTarget,
        inplace: bool,
        copy_id: &CopyId,
        meta: &Meta,
        flags: u8,
        scanned: ScannedDestination,
        condition: TargetCondition,
        expected: Option<&crate::hashing::ExpectedHashes>,
    ) -> Result<Option<(u64, u64)>> {
        let held_for = stages::of(self.stage_scope, target, copy_id, inplace);
        let (held, finalizing) = match stages::finalize(held_for) {
            Some(stages::Found::Held(held, finalizing)) => (*held, finalizing),
            Some(stages::Found::Published(identity)) => {
                self.repeated.push(0);
                return Ok(identity);
            }
            None => return Err(stages::not_held(&target.label)),
        };
        // An in-place request whose name held another file wrote a stage
        // (`create_inplace_output`), which is published as any stage is.
        let in_place = inplace && held.relative == target.relative;
        // What is known of its length outlives an attempt that fails.
        let _length = self.guarded_length(&held.file, held.opened.as_ref())?;
        let kept = (
            held.file.try_clone()?,
            held.opened.clone(),
            held.relative.clone(),
            held.created,
            held.declared,
            held.mode_counts,
        );
        let result = self.finalize_held(
            target, held, in_place, meta, flags, scanned, condition, expected,
        );
        if let Ok(identity) = &result {
            finalizing.published(self.stage_connection, *identity);
            if !inplace {
                // It has replaced what this copy may have written to in place before.
                stages::take(stages::of(self.stage_scope, target, copy_id, true));
            }
        }
        if let Err(error) = &result {
            let (file, opened, relative, created, declared, mode_counts) = kept;
            // A stage whose file the copy skips, its name taken under keep
            // or its file gone under `--only-existing`, is no use to a later
            // copy either: it goes, as `publish_partial_rooted` removes one.
            if !in_place
                && self.skips_unmet_conditions
                && matches!(
                    condition,
                    TargetCondition::Absent | TargetCondition::Matches { .. }
                )
                && is_condition_not_met(error)
            {
                if let Ok(staged) = file.metadata() {
                    let identity = (staged.dev(), staged.ino());
                    drop(file);
                    if target.root.unlink_if_same_regular(&relative, identity) {
                        sidecars::forget(identity);
                    }
                }
                return result;
            }
            // A stage that publication removed is let go. An in-place file
            // stays held whatever its name holds now: a retry then finds a
            // new file that moved away, and fails it.
            let at_name = || -> Result<bool> {
                let held = file.metadata()?;
                Ok(target
                    .root
                    .metadata_optional(&relative)?
                    .is_some_and(|named| (named.dev, named.ino) == (held.dev(), held.ino())))
            };
            if in_place || at_name().unwrap_or(false) {
                finalizing.hold_again(&relative, &file, opened, created, declared, mode_counts)?;
            }
        }
        result
    }

    /// Finish an existing in-place update after checking its writes. A
    /// sparse write can leave a trailing hole beyond EOF. Keep an old
    /// suffix until now, then trim it before checking hashes or applying
    /// metadata. Both need the file at its final length. `written_end` is as in
    /// `write_gate::Declared`.
    pub(super) fn finish_update_length(
        &self,
        target: &RootedTarget,
        file: &File,
        current: fs::Metadata,
        size: u64,
        written_end: Option<u64>,
    ) -> Result<fs::Metadata> {
        if current.len() == size {
            return Ok(current);
        }
        anyhow::ensure!(
            current.len() > size || self.sparse,
            "incomplete in-place write to {}",
            target.label.display()
        );
        // If the copy never wrote the new end, the cut would leave part of a
        // unit of old contents.
        anyhow::ensure!(
            !self.whole_unit_writes
                || size.is_multiple_of(MIN_HASH_BLOCK_BYTES)
                || current.len() < size
                || written_end == Some(size),
            "the new end of {} was not written",
            target.label.display()
        );
        // Checking the writes can block. Read the name and link count
        // together afterwards, immediately before resizing.
        require_only_name(target, &current)?;
        file.set_len(size)
            .with_context(|| format!("resize confined file {}", target.label.display()))?;
        Ok(file.metadata()?)
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_held(
        &mut self,
        target: &RootedTarget,
        held: stages::Held,
        inplace: bool,
        meta: &Meta,
        flags: u8,
        scanned: ScannedDestination,
        condition: TargetCondition,
        expected: Option<&crate::hashing::ExpectedHashes>,
    ) -> Result<Option<(u64, u64)>> {
        if inplace {
            self.uncache_rooted(&target.root, &target.relative);
            let (file, opened, created) = (held.file, held.opened, held.created);
            // Reuse a new file's creation metadata to save a stat on NFS.
            // An existing file needs its current size and link count, and
            // a fingerprint condition needs the ctime after the writes.
            // The copy created the file exclusively at its name, so a
            // condition that the name be free was met then.
            let condition = match condition {
                TargetCondition::Absent if created => TargetCondition::Any,
                condition => condition,
            };
            let fingerprint = matches!(condition, TargetCondition::MatchesFingerprint { .. });
            let mut current = match &opened {
                Some(opened) if !fingerprint && created => opened.clone(),
                _ => file.metadata()?,
            };
            require_open_target_known(&current, &target.label, condition)?;
            check_written_file(&target.root, Some(current.dev()), &file, &target.label)?;
            if !created {
                let length = self.guarded_length(&file, Some(&current))?;
                let declared = length.as_ref().map(|length| length.alone());
                if let Some(declared) = &declared {
                    anyhow::ensure!(
                        declared.size == held.declared,
                        "another copy writes {} now",
                        target.label.display()
                    );
                    current = file.metadata()?;
                }
                let written_end = declared.as_ref().and_then(|declared| declared.written_end);
                current =
                    self.finish_update_length(target, &file, current, held.declared, written_end)?;
            }
            if let Some(expected) = expected {
                Self::verify_expected_held(
                    &target.root,
                    &target.relative,
                    &file,
                    expected,
                    crate::hashing::reusable_buffer(&mut self.read_buffer, Some(held.declared)),
                )?;
            }
            if !created {
                finish_updated_metadata(target, &file, &current, meta, flags)?;
            } else {
                let resolved = self.inplace_final_mode(target, meta, flags)?;
                let (meta, flags) = resolved
                    .as_ref()
                    .map_or((meta, flags), |(meta, flags)| (meta, *flags));
                match &opened {
                    Some(opened) => set_meta_written_file(&file, meta, flags, opened),
                    None => set_meta_file_known(&file, meta, flags, &current),
                }
                .with_context(|| format!("set metadata {}", target.label.display()))?;
            }
            // The file is finished only while its name still leads to it:
            // a file someone renamed into its place got nothing of the
            // copy's, and the copy fails it. Where inode numbers cannot show
            // which file a name leads to, only a conditional update is
            // checked, against its condition.
            if condition != TargetCondition::Any
                || target.root.link_counts_trusted_on(current.dev(), &file)
            {
                require_rooted_named_identity_known(
                    &target.root,
                    &target.relative,
                    &target.label,
                    &current,
                    condition,
                )?;
            }
            return Ok(known_identity(&current, flags));
        }
        // The sidecar this receiver holds, never whatever its name holds
        // now. The descriptor that created it carries the metadata read then,
        // which the metadata step and the identity use instead of a read
        // after the data: on NFS that read is a request. A sidecar resumed
        // from an earlier attempt has no such read and takes the reads it
        // always did.
        self.uncache_rooted(&target.root, &held.relative);
        let src = stages::label(target, &held.relative);
        let (src_relative, file, created) = (held.relative, held.file, held.opened);
        // The name is checked against the held inode before anything reads
        // the sidecar or changes its metadata, and again before publication.
        // For a sidecar created by this attempt that check waits for the
        // metadata step, whose SETATTR lets an NFS client answer the check's
        // reads of the written file from its cache, where before the step
        // they are a request.
        let checked_early = created.is_none();
        if checked_early {
            require_safe_rooted_named_partial(&target.root, &src_relative, &src, &file)?;
        }
        let resolved = (flags & flags::RECEIVER_MODE != 0)
            .then(|| {
                let (mut meta, mut flags) = (meta.clone(), flags);
                self.resolve_publication(target, &mut meta, &mut flags, &mut None, scanned)
                    .map(|replaced| (meta, flags, replaced))
            })
            .transpose()?;
        let (meta, flags, replaced) = resolved
            .as_ref()
            .map_or((meta, flags, None), |(meta, flags, replaced)| {
                (meta, *flags, *replaced)
            });
        // A sidecar with no metadata read, as one resumed from an earlier
        // attempt or written by a whole-file local copy, is checked
        // whatever it is on.
        let dev = created.as_ref().map(MetadataExt::dev);
        check_written_file(&target.root, dev, &file, &src)?;
        if let Some(expected) = expected {
            Self::verify_expected_held(
                &target.root,
                &src_relative,
                &file,
                expected,
                crate::hashing::reusable_buffer(&mut self.read_buffer, Some(held.declared)),
            )?;
        }

        #[cfg(target_os = "linux")]
        snapshots::dedupe(target, &file);
        match &created {
            Some(created) => {
                set_meta_written_file_for_publication(&file, meta, flags, created, replaced)
            }
            None => set_meta_file_for_publication(&file, meta, flags, replaced),
        }
        .with_context(|| format!("set metadata {}", src.display()))?;
        require_safe_rooted_named_partial(&target.root, &src_relative, &src, &file)?;
        // A directory at the target name fails the rename; looking the name
        // up first cost an NFS client a request for every file.
        let published = publish_partial_rooted(
            &target.root,
            &src_relative,
            &target.relative,
            None,
            &file,
            condition,
            (
                self.owned.as_deref(),
                self.skips_unmet_conditions,
                self.unchecked_keep,
            ),
        )
        .map_err(|error| {
            if error
                .downcast_ref::<io::Error>()
                .is_some_and(|error| error.raw_os_error() == Some(libc::EISDIR))
            {
                anyhow::anyhow!("destination {} is a directory", target.label.display())
            } else {
                error
            }
        })?;
        let post_mode = if cfg!(target_os = "macos")
            && meta
                .inode_metadata
                .as_deref()
                .is_some_and(|m| m.macos_acl.is_some())
        {
            with_kept_set_id(&file, meta.mode, replaced)?
        } else {
            meta.mode
        };
        crate::inode_metadata::finish_publication(
            &file,
            meta.inode_metadata.as_deref(),
            post_mode,
        )?;
        let identity = match &created {
            Some(created) => Ok(known_identity(created, flags)),
            None => published_identity(&file, flags),
        };
        drop(file);
        published.remove()?;
        identity
    }

    pub fn file_hash(&mut self, path: &[u8], source: Option<&RegisteredPath>) -> Result<Response> {
        self.file_hash_checked(path, source, &mut |_, _| Ok(()))
    }

    /// Check an approved source hash's size and lifetime before reading and
    /// after each bounded chunk. Ordinary hashing supplies a no-op check.
    pub(crate) fn file_hash_checked(
        &mut self,
        path: &[u8],
        source: Option<&RegisteredPath>,
        check: &mut impl FnMut(&File, u64) -> Result<()>,
    ) -> Result<Response> {
        self.whole_file_hash(path, source, check)
            .map(|(size, hash)| Response::FileHash { size, hash })
    }

    /// The size and comparison hash of one file, for `Request::FileHash` and
    /// for each file of a `Request::FileHashBatch`.
    pub(crate) fn whole_file_hash(
        &mut self,
        path: &[u8],
        source: Option<&RegisteredPath>,
        check: &mut impl FnMut(&File, u64) -> Result<()>,
    ) -> Result<(u64, ContentDigest)> {
        self.stop.check()?;
        let (f, metadata) = if source.is_some()
            || (self.destination_root.is_none() && !self.source_roots.is_empty())
        {
            if let Some((_, target)) = self.source_content_target(source)? {
                open_registered_source_known(&target, self.inode_preservation.open_noatime)?
            } else {
                // Explicit rsync --insecure-links compatibility path.
                open_existing_regular_with_metadata(&resolve(path), false)?
            }
        } else if let Some(root) = &self.destination_root {
            root.open_regular_read_known(&RelativePath::new(path)?)?
        } else {
            open_existing_regular_with_metadata(&resolve(path), false)?
        };
        check(&f, 0)?;
        crate::inode_metadata::prepare_read(&f, self.inode_preservation.open_noatime);
        let mut h = self.hash_policy.algorithm.hasher();
        let mut check = |file: &File, size| {
            self.stop.check()?;
            check(file, size)
        };
        let size = crate::hashing::sequential_file_hash(
            &f,
            metadata.len(),
            &mut h,
            &mut self.read_buffer,
            &mut check,
        )?;
        Ok((size, h.finalize()))
    }

    /// Hash a file a scan of `source` found with `size` bytes. It must have
    /// that size and stay unchanged while it is read. `check` runs before and
    /// after each read, as in `file_hash_checked`.
    pub(crate) fn scanned_file_hash(
        &self,
        source: &RegisteredPath,
        path: &[u8],
        size: u64,
        algorithm: crate::hashing::HashAlgorithm,
        scratch: &mut Option<Vec<u8>>,
        mut check: &mut dyn FnMut(&File, u64) -> Result<()>,
    ) -> Result<ContentDigest> {
        use std::os::unix::fs::MetadataExt;
        let target = if source.relative().is_empty() {
            // The scan's path is already relative to the registered root.
            // Check the selection and validate it directly.
            self.registered_source_target_at(source.root(), path)?
        } else {
            self.registered_source_target(&source.join(path)?)?
        };
        let (file, before) =
            open_registered_source_known(&target, self.inode_preservation.open_noatime)?;
        anyhow::ensure!(before.len() == size, "size changed since the scan");
        let blake3 = algorithm == crate::hashing::HashAlgorithm::Blake3;
        let (read, hash) = if size < 1 << 20 {
            // One more byte shows that the file ends where the scan said. A
            // file in /proc says that it is empty and is not.
            let need = size as usize + 1;
            let buffer = scratch.get_or_insert_with(|| vec![0; need]);
            if buffer.len() < need {
                // Grow geometrically for mixed sizes without exceeding a MiB.
                buffer.reserve_exact(need.next_power_of_two() - buffer.len());
                buffer.resize(need, 0);
            }
            let contents = &mut buffer[..need];
            let mut read = 0;
            check(&file, 0)?;
            while read < contents.len() {
                match file.read_at(&mut contents[read..], read as u64) {
                    Ok(0) => break,
                    Ok(count) => read += count,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error.into()),
                }
                // A read that stops at the size has found the end of the file.
                // Another would only confirm it.
                if read == size as usize {
                    break;
                }
            }
            check(&file, read as u64)?;
            (read as u64, algorithm.hash(&contents[..read]))
        } else if size >= 8 << 20 && blake3 {
            let hash = crate::hashing::parallel_file_hash(&file, size, scratch, &mut check)?;
            (size, hash)
        } else {
            let mut hasher = algorithm.hasher();
            let read = crate::hashing::sequential_file_hash(
                &file,
                size,
                &mut hasher,
                scratch,
                &mut check,
            )?;
            (read, hasher.finalize())
        };
        let after = file.metadata()?;
        anyhow::ensure!(
            read == after.len()
                && (before.len(), before.ctime(), before.ctime_nsec())
                    == (after.len(), after.ctime(), after.ctime_nsec()),
            "file changed while hashing"
        );
        Ok(hash)
    }

    // Borrowed test fixtures may be reused across calls. Production dispatch
    // always maps its already-owned request without cloning payload buffers.
    #[cfg(test)]
    pub fn handle(&mut self, req: &Request) -> Response {
        self.handle_in_place(&mut req.clone())
    }

    /// Dispatch a single-response request, rewriting its paths in place.
    /// The caller must not dispatch the mapped request again.
    pub fn handle_in_place(&mut self, req: &mut Request) -> Response {
        self.handle_with_copy_progress(req, &mut |_| Ok(()))
    }

    pub(crate) fn handle_with_copy_progress(
        &mut self,
        req: &mut Request,
        progress: &mut dyn FnMut(u64) -> Result<()>,
    ) -> Response {
        let _handling = self
            .operation
            .span(crate::transfer_observations::Stage::Handling);
        self.repeated.clear();
        if self.stream_ticket.is_some() {
            let result = match req {
                Request::BindStream(Some((ticket, settings))) => self
                    .initialize_stream(ticket, *settings)
                    .map(|()| Response::Ok),
                Request::BindStream(None) => {
                    self.stream_worker = None;
                    Ok(Response::Ok)
                }
                _ => self
                    .stream_worker
                    .as_ref()
                    .context("stream worker has no active entry")
                    .and_then(|worker| worker.handle(req)),
            };
            return result.unwrap_or_else(|e| Response::Err(format!("{e:#}")));
        }
        // A connection with a streamed patch open carries nothing else
        // until that patch ends.
        if self.patch_stream.is_some()
            && !matches!(req, Request::PatchData { .. } | Request::PatchEnd { .. })
        {
            return Response::Err(OPEN_PATCH_STREAM.into());
        }
        if let Err(error) = self.validate_destination_session_request(req) {
            return Response::Err(errstr(&error));
        }
        if let Err(error) = self.map_request(req) {
            return Response::EndpointError(wire_error(&error));
        }
        self.existence_only_where_numbers_mislead(req);
        // A failed or changed source can leave a donor unpublished. Release
        // it before any unrelated work or the first lookup of the next group.
        if !self.snapshot_links.is_empty()
            && !matches!(
                req,
                Request::TrySnapshots { first: false, .. } | Request::PublishSnapshots(_)
            )
        {
            self.snapshot_links.clear();
        }
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_FAIL_BLOCK_COMPARISON").is_some()
            && matches!(
                req,
                Request::HashBlocks { .. }
                    | Request::HashAndHold { .. }
                    | Request::SeedBasis { .. }
                    | Request::StageBasis { .. }
                    | Request::HashWindow { .. }
            )
        {
            return Response::Err("injected block-comparison failure".into());
        }
        // HashAndHold's next request must consume the retained descriptor.
        // Any other request means the controller abandoned that comparison
        // (for example because the source hash failed), so release it here.
        // A small-file batch is carried out with the receiver choosing its
        // modes, which it records in the batch's puts.
        let put_results = match req {
            Request::PutSmallBatch(puts) => Some(self.put_small_batch(puts)),
            _ => None,
        };
        let ahead = match req {
            Request::PrepareDestination { ahead, .. } => ahead.take(),
            _ => None,
        };
        // Nobody takes from there any more once this request is answered.
        let prepares = matches!(req, Request::PrepareDestination { .. });
        let arriving = self.arriving.clone().filter(|_| prepares);
        let _arriving = arriving.map(super::arriving::Taken);
        let r: Result<Response> = match &req {
            Request::DescriptorCopy(operation) => {
                if !self.source_roots.is_empty() || self.destination_root.is_some() {
                    Err(anyhow::anyhow!(
                        "descriptor copies require a separate unrestricted control session"
                    ))
                } else {
                    // The session creates its stages through this one.
                    let mut session = std::mem::take(&mut self.descriptor_copy);
                    let descriptors = self.descriptor_session.clone();
                    let handled = crate::descriptor_copy::Session::handle(
                        &mut session,
                        operation,
                        &descriptors,
                        self,
                    );
                    self.descriptor_copy = session;
                    handled
                }
            }
            Request::ConfigurePreservation {
                selection,
                sparse,
                destination,
                follows_rsync,
                own_links,
                skips_unmet_conditions,
                unchecked_keep,
                sets_groups,
            } => {
                let validation = if *destination {
                    selection.validate_destination()
                } else {
                    selection.validate()
                };
                validation.map(|()| {
                    self.inode_preservation = *selection;
                    self.sparse = *sparse;
                    self.narrow_new_directories = *follows_rsync;
                    self.fills_holes = *follows_rsync && !*sparse;
                    self.skips_unmet_conditions = *skips_unmet_conditions;
                    self.unchecked_keep = *unchecked_keep;
                    self.sets_groups = *sets_groups;
                    self.account = OnceLock::new();
                    if *own_links {
                        self.keep_links_to_own_files();
                    }
                    Response::Ok
                })
            }
            Request::ConfigureHashing(policy) | Request::ConfigureTransferHashing(policy) => {
                self.hash_policy = *policy;
                Ok(Response::Ok)
            }
            Request::ValidateDigest { path, expected } => self
                .validate_expected_path(path, expected)
                .map(|_| Response::Ok),
            Request::ValidateDigestBatch(files) => Ok(Response::DigestsValidated(
                files
                    .iter()
                    .map(|(path, expected)| {
                        self.validate_expected_path(path, expected)
                            .map_err(|error| wire_error(&error))
                    })
                    .collect(),
            )),
            Request::ListDir {
                directory,
                confined_root,
                prefix,
                limit,
                symlink_policy,
                detailed,
                follow_final_symlinks,
            } => Self::completion_entries(
                directory,
                confined_root.as_deref(),
                prefix,
                *limit,
                *symlink_policy,
                *detailed,
                *follow_final_symlinks,
            ),
            Request::StatMany {
                paths,
                sources,
                follow,
            } => self
                .stat_sources_request(paths, sources.as_deref(), *follow, false)
                .map(|lookups| Response::stats(lookups.found, lookups.unread)),
            Request::CheckOperatorDirectory {
                path,
                allow_missing,
                symlink_policy,
                require_search,
            } => self
                .check_operator_directory(path, *allow_missing, *symlink_policy, *require_search)
                .with_context(|| format!("resolve operator directory {}", resolve(path).display()))
                .map(Response::DirectorySelection),
            Request::CheckOperatorDirectoryAncestry {
                checks,
                shared_suffixes,
                access,
            } => self
                .check_operator_directory_ancestry(checks, shared_suffixes, *access)
                .map(Response::DirectoryRelations),
            Request::ReceiverUser => Ok(Response::ReceiverUser(crate::rooted::own_uid())),
            Request::NewFileOwner {
                path,
                probe,
                check_link_counts,
            } => {
                let mut parent_group = None;
                let mut untrusted_links_on = None;
                let owner = self
                    .rooted_destination_target(path)
                    .ok()
                    .flatten()
                    .and_then(|target| {
                        let directory = target.root.open_directory(&target.relative).ok()?;
                        let metadata = directory.metadata().ok()?;
                        parent_group = Some((metadata.gid(), metadata.mode()));
                        let dev = metadata.dev();
                        if *check_link_counts
                            && !target.root.link_counts_trusted_on(dev, &directory)
                        {
                            untrusted_links_on = Some(dev);
                        }
                        if *probe {
                            target.root.created_owner_in(&target.relative, dev)
                        } else {
                            target.root.created_owner_known_in(&target.relative, dev)
                        }
                    });
                Ok(Response::NewFileOwner(crate::proto::NewFileOwner {
                    owner,
                    group: unsafe { libc::getegid() },
                    directory_group: !cfg!(target_os = "linux"),
                    parent_group,
                    untrusted_links_on,
                }))
            }
            Request::PrepareDestinationPath {
                path,
                symlink_policy,
                create_missing,
            } => match self.destination_root.clone() {
                None => prepare_destination_path(
                    path,
                    *symlink_policy,
                    *create_missing,
                    &mut self.destination_path_access,
                ),
                // A restricted receiver walks only from its root down.
                Some(root) => (|| {
                    let relative = self.destination_relative(path)?;
                    let directory = root.open_directory(&RelativePath::new(b"")?)?;
                    prepare_destination_path_beneath(
                        &directory,
                        &relative,
                        *create_missing,
                        &mut self.destination_path_access,
                    )
                })(),
            }
            .map(|()| Response::Ok),
            Request::RestoreDestinationPath => self
                .destination_path_access
                .restore()
                .map(|()| Response::Ok),
            Request::RegisterSourceRoots {
                base,
                selections,
                symlink_policy,
                shared_workers,
                independent_handoff_workers,
            } => self
                .register_source_roots(
                    base,
                    selections,
                    *symlink_policy,
                    *shared_workers,
                    *independent_handoff_workers,
                )
                .map(Response::SourceRootsRegistered),
            Request::CreateOperatorDirectory {
                mode,
                require_absent,
            } => self
                .create_operator_directory(*mode, *require_absent)
                .map(|(anchor, created)| Response::OperatorDirectoryCreated { anchor, created }),
            Request::AnchorDestination {
                expected,
                request_prefix,
            } => self
                .anchor_destination(*expected, request_prefix)
                .map(Response::DestinationRegistered),
            Request::PrepareDestination {
                root,
                within,
                symlink_policy,
                require_search,
                create,
                names,
                ahead: _,
            } => (|| {
                #[cfg(debug_assertions)]
                record_test_event("SYQ_TEST_DESTINATION_LOOKUPS", format_args!("lookup 1"))?;
                let mut prepared = self.prepare_destination(
                    root,
                    within,
                    *symlink_policy,
                    *require_search,
                    *create,
                )?;
                // A directory that has to be new is refused if it is not.
                let selected = prepared.selected.as_mut().filter(|selected| {
                    let is_new = matches!(&selected.created, Some(Ok(it)) if it.created);
                    is_new || create.is_none_or(|create| !create.require_absent)
                });
                if let (Some(names), Some(selected)) = (names, selected) {
                    let mut names = std::borrow::Cow::Borrowed(names);
                    if names.or_root {
                        names.to_mut().settle(root, selected.is_root);
                    }
                    let found = prepared.entry.as_ref();
                    // Nothing can be beneath anything else, and the sender refuses that.
                    let may_go_on =
                        found.is_none_or(|it| it.kind == Kind::Dir) || names.is_only(root);
                    let goes_on = ahead.as_ref().is_none_or(|it| it.goes_on.with(found));
                    if may_go_on && goes_on {
                        selected.found = self.look_up_names(&names, found, selected);
                        if let Some(ahead) = ahead {
                            selected.ahead = self.do_ahead(&names, ahead, found, selected);
                        }
                    }
                }
                Ok(Response::DestinationPrepared(Box::new(prepared)))
            })(),
            Request::DestinationFilesystemInfo {
                check_empty,
                target,
            } => self
                .destination_filesystem_info(*check_empty, target.as_ref())
                .map(Response::DestinationFilesystemInfo),
            Request::PruneLookup { paths } => (|| {
                #[cfg(debug_assertions)]
                record_test_event(
                    "SYQ_TEST_DESTINATION_LOOKUPS",
                    format_args!("lookup {}", paths.len()),
                )?;
                self.prune_lookup(paths).map(Response::Stats)
            })(),
            Request::JudgeNames { paths, groups } => {
                self.judge_names(paths, groups).map(Response::NamesJudged)
            }
            Request::PlanBatch {
                directories,
                others,
                strict_metadata,
            } => self.plan_batch(directories, others, *strict_metadata),
            Request::CompareDirectories { groups, rule, most } => self
                .compare_directories(groups, *rule, *most)
                .map(Response::DirectoriesCompared),
            Request::WidenDirectories {
                directories,
                remember,
                access,
            } => {
                let minimum = self.destination_parallel_minimum(
                    directories.len(),
                    directories.iter().map(|(path, _)| path.as_slice()),
                );
                Ok(Response::WidenedDirectories(parallel_map_from(
                    minimum,
                    directories,
                    |(path, condition)| {
                        (|| {
                            let target = self.destination_mutation_target(path)?;
                            let widened = widen_directory(
                                &target.root,
                                &target.relative,
                                *condition,
                                *access,
                                &target.label,
                            )?;
                            if let Some(widened) = widened.as_ref().filter(|_| *remember) {
                                self.receiver_directories
                                    .widened((widened.dev, widened.ino), widened.mode);
                            }
                            Ok(widened)
                        })()
                        .map_err(|error| wire_error(&error))
                    },
                )))
            }
            Request::Apply { ops } => {
                #[cfg(debug_assertions)]
                if let Some(response) = apply::spoiled_for_test(ops) {
                    return response;
                }
                #[cfg(target_os = "macos")]
                match self.clone_staging.flush() {
                    Ok(()) => Ok(Response::Applied(self.apply(ops))),
                    Err(error) => Err(error),
                }
                #[cfg(not(target_os = "macos"))]
                Ok(Response::Applied(self.apply(ops)))
            }
            Request::Prepare {
                path,
                size,
                inplace,
                copy_id,
                mode,
                flags,
                acl,
                scanned,
                attempt,
                create_if_missing,
                group,
                update,
            } => self
                .creation_mode(path, *inplace, *mode, *flags, *acl, *scanned)
                .and_then(|mode| {
                    self.prepare(
                        PartialTarget { path, id: copy_id },
                        PrepareOptions {
                            size: *size,
                            inplace: *inplace,
                            mode,
                            attempt: *attempt,
                            create_if_missing: *create_if_missing,
                            group: *group,
                            update: update.as_deref(),
                        },
                    )
                })
                .map(Response::Prepared),
            Request::HashAndHold {
                off,
                path,
                copy_id,
                block,
                len,
                condition,
                update,
            } => (|| {
                let result = self.hash_and_hold_window(
                    path,
                    copy_id,
                    *off,
                    *block,
                    *len,
                    *condition,
                    update.as_deref(),
                );
                #[cfg(debug_assertions)]
                if result.is_ok() {
                    record_test_event("SYQ_TEST_DESTINATION_HASHES", format_args!("hold {len}"))?;
                }
                result
            })()
            .map(|(hashes, len, refused)| Response::HeldHashes {
                hashes,
                len,
                refused,
            }),
            Request::TrySnapshots { files, .. } => {
                let mut nearby = snapshots::Nearby::default();
                Ok(Response::Snapshots(per_file(files, |file| {
                    self.try_snapshot(file, &mut nearby)
                })))
            }
            Request::PublishSnapshots(links) => Ok(Response::Snapshots(per_file(links, |link| {
                self.publish_snapshot(&link.path, link.remove_partials)
            }))),
            Request::SnapshotNotices => Ok(Response::SnapshotNotices(snapshots::notices())),
            Request::FinishBasis {
                expected_hash,
                path,
                copy_id,
                meta,
                flags,
                condition,
            } => self
                .finish_basis_expected(
                    path,
                    copy_id,
                    meta,
                    *flags,
                    *condition,
                    expected_hash.as_ref(),
                )
                .map(Response::BasisKept),
            Request::StageBasis {
                path,
                copy_id,
                len,
                block,
                allow_final,
                attempt,
            } => self
                .seed_basis_impl(
                    PartialTarget { path, id: copy_id },
                    *len,
                    *block,
                    if *allow_final { None } else { Some(&[]) },
                    *attempt,
                    SeedHow {
                        stage_only: true,
                        clone_final: false,
                    },
                )
                .map(|(_, compare_final)| Response::BasisStaged { compare_final }),
            Request::HashWindow {
                final_basis,
                path,
                copy_id,
                off,
                len,
                block,
                attempt,
            } => (|| {
                #[cfg(debug_assertions)]
                record_test_event("SYQ_TEST_DESTINATION_HASHES", format_args!("window {len}"))?;
                self.hash_window(
                    PartialTarget { path, id: copy_id },
                    *off,
                    *len,
                    *block,
                    *attempt,
                    *final_basis,
                )
            })()
            .map(Response::Hashes),
            Request::ReuseComparedRange {
                path,
                copy_id,
                attempt,
                off,
                len,
            } => self
                .reuse_compared_range(PartialTarget { path, id: copy_id }, *attempt, *off, *len)
                .map(|_| Response::Ok),
            Request::ReadComparedRange {
                path,
                source,
                attempt,
                off,
                len,
                expected,
            } => (|| {
                #[cfg(debug_assertions)]
                record_test_event(
                    "SYQ_TEST_COMPARED_READ_EVENTS",
                    format_args!("compare {off} {len}"),
                )?;
                self.read_range(path, source.as_ref(), *attempt, *off, *len)
                    .map(|reply| match reply {
                        Response::Block { off, hash, data } => {
                            let comparison = if self.hash_policy.transfer_integrity
                                && self.hash_policy.payload_algorithm()
                                    == self.hash_policy.algorithm
                            {
                                hash
                            } else {
                                self.hash_policy.algorithm.hash(&data)
                            };
                            if comparison == *expected {
                                Response::RangeMatched { off, len: *len }
                            } else {
                                Response::Block { off, hash, data }
                            }
                        }
                        Response::SparseBlock {
                            off,
                            len,
                            hash,
                            extents,
                        } => {
                            let comparison = if self.hash_policy.transfer_integrity
                                && self.hash_policy.payload_algorithm()
                                    == self.hash_policy.algorithm
                            {
                                hash
                            } else {
                                self.hash_policy
                                    .algorithm
                                    .hash_sparse(u64::from(len), &extents)
                            };
                            if comparison == *expected {
                                Response::RangeMatched { off, len }
                            } else {
                                Response::SparseBlock {
                                    off,
                                    len,
                                    hash,
                                    extents,
                                }
                            }
                        }
                        other => other,
                    })
            })(),
            Request::SeedBasis {
                path,
                copy_id,
                len,
                block,
                final_ranges,
                attempt,
                clone_final,
            } => self
                .seed_basis_impl(
                    PartialTarget { path, id: copy_id },
                    *len,
                    *block,
                    final_ranges.as_deref(),
                    *attempt,
                    SeedHow {
                        stage_only: false,
                        clone_final: *clone_final,
                    },
                )
                .map(|(basis, _)| Response::SeededBasis(basis)),
            Request::CopyLocal {
                source,
                dst,
                inplace,
                replace_partial,
                allow_sequential_nfs_fallback,
                allow_sequential_local_fallback,
                copy_id,
                size,
                mode,
                group,
                update,
            } => {
                // Looked for before this copy has a partial of its own there. No
                // other copy looks for those of a smaller file either: only one
                // killed outright leaves them.
                let earlier_partials = !*inplace
                    && !*replace_partial
                    && *size >= RESUMABLE_PARTIAL_MIN
                    && self.destination_mutation_target(dst).is_ok_and(|target| {
                        self.descriptor_session.partials.contains(&target) == Some(true)
                    });
                self.copy_local(
                    source,
                    dst,
                    CopyLocalPolicy {
                        inplace: *inplace,
                        group: *group,
                        update: update.as_deref(),
                        replace_partial: *replace_partial,
                        allow_sequential_nfs_fallback: *allow_sequential_nfs_fallback,
                        allow_sequential_local_fallback: *allow_sequential_local_fallback,
                        progress,
                    },
                    copy_id,
                    *size,
                    *mode,
                )
                .map(|outcome| match outcome {
                    CopyLocalOutcome::Copied => Response::CopiedLocal { earlier_partials },
                    CopyLocalOutcome::Unsupported => Response::CopyLocalUnsupported,
                })
            }
            Request::HashExistingBatch {
                block,
                files,
                batch,
                check_only,
            } => Ok(Response::ExistingHashes(self.hash_existing_files(
                *block,
                files,
                *batch,
                *check_only,
            ))),
            Request::PatchSmallBatch(patches) => {
                self.patch_small_batch(patches).map(Response::PatchedBatch)
            }
            Request::PatchBegin {
                patch,
                data_len,
                compared_in,
            } => Ok(self.begin_patch_stream(patch, *data_len, *compared_in)),
            Request::PatchData { data, hash } => self.patch_stream_data(data, *hash),
            Request::PatchEnd { commit } => self.end_patch_stream(*commit),
            Request::PutSmallBatch(puts) => {
                let results = put_results.expect("a small-file batch was carried out");
                if puts.iter().any(|p| p.flags & flags::REPORT_IDENTITY != 0) {
                    Ok(Response::PublishedBatch(results))
                } else {
                    let results = results
                        .into_iter()
                        .map(|r| r.map(|_| Applied::Done))
                        .collect();
                    Ok(match self.directory_turns.take() {
                        Some(turns) => Response::AppliedInTurns(results, turns),
                        None => Response::Applied(results),
                    })
                }
            }
            Request::HashBlocks {
                off,
                path,
                source,
                which,
                copy_id,
                block,
                len,
                attempt,
                ..
            } => self
                .hash_blocks(
                    HashTarget {
                        path,
                        source: source.as_ref(),
                    },
                    HashOptions {
                        off: *off,
                        which: *which,
                        block: *block,
                        len: *len,
                        attempt: *attempt,
                    },
                    copy_id,
                )
                .map(Response::Hashes),
            Request::ReadRange {
                path,
                source,
                attempt,
                off,
                len,
                ..
            } => self.read_range(path, source.as_ref(), *attempt, *off, *len),
            Request::ReadSmallBatch(reads) => self.read_small_batch(reads),
            Request::ReadDifferingBatch { block, reads } => {
                self.read_differing_batch(*block, reads, MAX_DIFFERING_FILE_BYTES)
            }
            Request::ReadCompactDifferingBatch { block, reads } => {
                self.read_differing_batch(*block, reads, COMPACT_PATCH_BYTES)
            }
            Request::WriteRange {
                path,
                inplace,
                copy_id,
                attempt,
                off,
                hash,
                data,
            } => self
                .write_range(
                    PartialTarget { path, id: copy_id },
                    *inplace,
                    *attempt,
                    *off,
                    *hash,
                    data,
                )
                .map(|_| Response::Ok),
            Request::WriteSparseRange {
                path,
                inplace,
                copy_id,
                attempt,
                off,
                len,
                hash,
                extents,
            } => self
                .write_sparse_range(
                    PartialTarget { path, id: copy_id },
                    *inplace,
                    *attempt,
                    *off,
                    *len,
                    *hash,
                    extents,
                )
                .map(|_| Response::Ok),
            Request::Finalize {
                expected_hash,
                path,
                inplace,
                copy_id,
                meta,
                flags,
                scanned,
                condition,
                earlier_partials,
            } => self
                .finalize_expected(
                    expected_hash.as_ref(),
                    path,
                    *inplace,
                    copy_id,
                    meta,
                    *flags,
                    *scanned,
                    *condition,
                )
                .map(|identity| {
                    if *earlier_partials
                        && !*inplace
                        && self
                            .destination_mutation_target(path)
                            // Preparation already observed a partial here.
                            .is_ok_and(|target| {
                                self.remove_earlier_partials(&target).unwrap_or(true)
                            })
                    {
                        Response::PublishedBesideEarlierPartials(identity)
                    } else {
                        publication_response(identity)
                    }
                }),
            Request::FileHash { path, source } => self.file_hash(path, source.as_ref()),
            Request::FileHashBatch(files) if files.len() > MAX_HASHED_FILES => {
                Err(anyhow!("a batch names too many files to hash"))
            }
            Request::FileHashBatch(files) => Ok(Response::FileHashBatch(
                files
                    .iter()
                    .map(|file| {
                        self.whole_file_hash(&file.path, file.source.as_ref(), &mut |_, _| Ok(()))
                            .map_err(|error| wire_error(&error))
                    })
                    .collect(),
            )),
            Request::Canonicalize { path } => {
                if self.destination_root.is_some() {
                    Err(anyhow!(
                        "canonicalize is not valid after destination capability activation"
                    ))
                } else {
                    Ok(Response::Path(path_bytes(&normalize(&resolve(path)))))
                }
            }
            Request::BindStream(_)
            | Request::Hello { .. }
            | Request::Scan { .. }
            | Request::Scans { .. }
            | Request::ScanRegistered { .. }
            | Request::NativeMap(_)
            | Request::NativeFind(_)
            | Request::ReadTree(_)
            | Request::TreeWants(_)
            | Request::NativeRemove { .. }
            | Request::NativeRemoveListing(_)
            | Request::NativeRemoveListed { .. }
            | Request::TransportStats
            | Request::DestinationResults { .. }
            | Request::FinishDestinationResults
            | Request::Shutdown
            | Request::TcpListen { .. }
            | Request::UdpListen { .. }
            | Request::FilesAhead(_)
            | Request::ReadStream(_)
            | Request::WriteStreamFence
            | Request::GaveUp(_)
            | Request::IsFar
            | Request::ShrinkReadStream { .. }
            | Request::MappingChunk { .. }
            | Request::CreateSendBudget { .. }
            | Request::RegisterSnapshots(_)
            | Request::Pace { .. }
            | Request::ApplyAfterFiles { .. }
            | Request::Applies(_)
            | Request::StopReadStream => Err(anyhow!("unexpected request")),
        };
        let mut response = r.unwrap_or_else(|error| Response::EndpointError(wire_error(&error)));
        match (&*req, &mut response) {
            (Request::Apply { ops }, Response::Applied(results)) => {
                for (op, result) in ops.iter().zip(results) {
                    if let Err(error) = result {
                        let access =
                            if matches!(op, Op::SetMeta { .. } | Op::SetFileMetaIfSame { .. }) {
                                0o100
                            } else {
                                0o300
                            };
                        self.annotate_permission_failure(apply::op_path(op), access, error);
                    }
                }
            }
            (Request::Prepare { path, inplace, .. }, Response::EndpointError(error)) => {
                self.annotate_permission_failure(path, if *inplace { 0o100 } else { 0o300 }, error)
            }
            (
                Request::Finalize { path, .. }
                | Request::SeedBasis { path, .. }
                | Request::StageBasis { path, .. },
                Response::EndpointError(error),
            ) => self.annotate_permission_failure(path, 0o300, error),
            // A lookup beneath an installed root needs search permission on
            // the directories from the root down; before one, the operator's
            // path does.
            (
                Request::PruneLookup { paths } | Request::JudgeNames { paths, .. },
                Response::EndpointError(error),
            ) => {
                if self.destination_root.is_some() {
                    if let Some(path) = paths.first() {
                        self.annotate_permission_failure(path, 0o100, error);
                    }
                } else {
                    self.annotate_operator_failure(
                        Some(paths.first().map_or(&[][..], Vec::as_slice)),
                        error,
                    )
                }
            }
            // Only its lookup fails the whole request.
            (
                Request::CheckOperatorDirectory { path, .. }
                | Request::PrepareDestination { root: path, .. },
                Response::EndpointError(error),
            ) => self.annotate_operator_failure(Some(path), error),
            (Request::CreateOperatorDirectory { .. }, Response::EndpointError(error)) => {
                self.annotate_operator_failure(None, error)
            }
            (Request::CopyLocal { dst, inplace, .. }, Response::EndpointError(error)) => {
                self.annotate_permission_failure(dst, if *inplace { 0o100 } else { 0o300 }, error)
            }
            (
                Request::PutSmallBatch(puts),
                Response::Applied(results) | Response::AppliedInTurns(results, _),
            ) => {
                for (put, result) in puts.iter().zip(results) {
                    if let Err(error) = result {
                        self.annotate_permission_failure(&put.path, 0o300, error);
                    }
                }
            }
            (Request::PutSmallBatch(puts), Response::PublishedBatch(results)) => {
                for (put, result) in puts.iter().zip(results) {
                    if let Err(error) = result {
                        self.annotate_permission_failure(&put.path, 0o300, error);
                    }
                }
            }
            (Request::PatchSmallBatch(patches), Response::PatchedBatch(results)) => {
                for (patch, result) in patches.iter().zip(results) {
                    if let Err(error) = result {
                        self.annotate_permission_failure(&patch.path, 0o300, &mut error.error);
                    }
                }
            }
            _ => {}
        }
        response
    }
}

/// Reads `file` from `pos` with positioned reads, leaving the descriptor's
/// offset alone: duplicates of a held file on other connections share it.
pub(super) struct ReadAt<'a> {
    pub(super) file: &'a File,
    pub(super) pos: u64,
}

impl Read for ReadAt<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let count = self.file.read_at(bytes, self.pos)?;
        self.pos += count as u64;
        Ok(count)
    }
}

/// A published file's staged name, where a hard link published it, to
/// remove once the caller has closed the file (`Root::remove_staged_link`):
/// an NFS client only renames an open file's removed name. Dropped, it
/// removes the name anyway, ignoring a failure.
#[must_use = "remove the staged name once the file is closed"]
pub(super) struct PublishedStage(Option<(Arc<Root>, crate::rooted::StagedLink)>);

impl PublishedStage {
    /// Remove the staged name, if one is left, once the caller has closed
    /// the file.
    pub(super) fn remove(mut self) -> Result<()> {
        match self.0.take() {
            Some((root, link)) => root.remove_staged_link(link),
            None => Ok(()),
        }
    }
}

impl Drop for PublishedStage {
    fn drop(&mut self) {
        if let Some((root, link)) = self.0.take() {
            let _ = root.remove_staged_link(link);
        }
    }
}

/// Publish the private partial `staged` at `source` as `target`. With
/// `owned`, the published file, which this receiver wrote, is recorded as
/// its own. With `skips`, a file whose condition is unmet is skipped by the
/// copy, and its partial goes. The caller removes what is left of the
/// staged name once it has closed `staged`.
///
/// A new name (`TargetCondition::Absent`) is published without replacing
/// anything, by a no-replace rename or a hard link from `staged`, which
/// fail if something holds the name. A file the copy replaces as it found
/// it (`Matches`) is renamed over whatever the name holds, with no look
/// first: the sender's plan, or for a restricted receiver its authority,
/// already found it there, and a name another program changes in that
/// moment is replaced. A patch's own condition (`MatchesFingerprint`),
/// which the receiver set when it compared the file, is checked.
pub(super) fn publish_partial_rooted(
    root: &Arc<Root>,
    source: &RelativePath,
    target: &RelativePath,
    siblings: Option<&crate::rooted::SiblingDirectory<'_>>,
    staged: &File,
    condition: TargetCondition,
    (owned, skips, unchecked_keep): (Option<&owned::OwnedObjects>, bool, bool),
) -> Result<PublishedStage> {
    let metadata = staged.metadata()?;
    if !is_safe_partial(&metadata) {
        bail!("confined partial is not a private regular file");
    }
    let staged_dev = metadata.dev();
    let staged_ino = metadata.ino();
    let staged_identity = (staged_dev, staged_ino);
    let published = match condition {
        TargetCondition::Any | TargetCondition::Matches { .. } => root
            .rename_regular_in(source, target, staged_identity, siblings)
            .map(|()| None),
        // An ordinary copy that keeps existing files renames over a name
        // another program took in the moment before, rather than pay for a
        // link where the filesystem has no no-replace rename
        // (`FsOps::unchecked_keep`).
        TargetCondition::Absent
            if unchecked_keep && !root.renames_without_replacing_on(metadata.dev(), staged) =>
        {
            root.rename_regular_in(source, target, staged_identity, siblings)
                .map(|()| None)
        }
        TargetCondition::Absent => {
            root.publish_new_staged(source, target, staged_identity, Some(staged))
        }
        TargetCondition::MatchesFingerprint {
            dev,
            ino,
            ctime,
            ctime_nsec,
        } => root.replace_staged_if_same(
            source,
            target,
            staged_identity,
            (dev, ino, Some((ctime, ctime_nsec))),
        ),
    };
    let published = match published {
        Ok(link) => link,
        Err(error) => {
            // What could not be published goes as an interrupted receiver's
            // sweep would remove it; a partial worth resuming stays for a later
            // copy, unless the copy skips its file: under keep or
            // `--only-existing`, a name taken or a file gone. Only the staged
            // file itself is removed: a name that now holds another entry,
            // such as one a failed replacement kept, is left alone.
            let skipped = skips
                && matches!(
                    condition,
                    TargetCondition::Absent | TargetCondition::Matches { .. }
                )
                && is_condition_not_met(&error);
            if (skipped || sidecars::discard_unpublished(staged_identity, metadata.len()))
                && root.unlink_if_same_regular(source, staged_identity)
            {
                sidecars::forget(staged_identity);
            }
            return Err(error);
        }
    };
    sidecars::forget(staged_identity);
    if let Some(owned) = owned {
        owned.record(&metadata);
    }
    Ok(PublishedStage(published.map(|link| (root.clone(), link))))
}

/// Open an existing leaf without following a last-component symlink. Parent
/// component confinement is a separate, root-fd-based design problem.
pub(super) fn open_existing_regular(target: &Path, write: bool) -> Result<File> {
    open_existing_regular_with_metadata(target, write).map(|(file, _)| file)
}

pub(super) fn open_existing_regular_with_metadata(
    target: &Path,
    write: bool,
) -> Result<(File, fs::Metadata)> {
    let mut options = OpenOptions::new();
    options
        .read(!write)
        .write(write)
        // Validate the opened type below. O_NONBLOCK ensures a concurrent FIFO
        // or device replacement cannot hang us before that validation.
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = options
        .open(target)
        .with_context(|| format!("open {}", target.display()))?;
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file() {
        bail!("{} is not a regular file", target.display());
    }
    Ok((file, metadata))
}

/// Whether a file this process has created exclusively on `dev` showed
/// another owner than the account it runs as: sshfs without uid mapping,
/// squashed NFS, a CIFS mount with a forced uid. Ownership cannot show
/// there that a sidecar opened without exclusive creation is new, so
/// sidecars are created exclusively from the start instead of after that
/// check has failed.
pub(super) fn creates_foreign_owners(dev: u64) -> bool {
    crate::rooted::known_created_owner(dev).is_some_and(|uid| uid != crate::rooted::own_uid())
}

/// Remember the owner a file this process has just created exclusively
/// shows on its filesystem (`rooted::created_owner`).
fn note_created_owner(metadata: &fs::Metadata) {
    crate::rooted::note_created_owner(metadata.dev(), metadata.uid());
}

// Ownership is required when adopting a leftover, before chmod or writes.
// Publication checks deliberately allow metadata's requested final owner.
pub(super) fn is_owned_partial(metadata: &fs::Metadata) -> bool {
    is_safe_partial(metadata) && metadata.uid() == unsafe { libc::geteuid() }
}

pub(super) fn is_owned_rooted_partial(metadata: RootMetadata) -> bool {
    is_safe_rooted_partial(metadata) && metadata.uid == unsafe { libc::geteuid() }
}

/// Creation mode of a staging sidecar whose final mode is not yet known.
pub(super) const PRIVATE_PARTIAL_MODE: u32 = 0o600;

/// Creation mode for a whole-file sidecar: the final permission bits, so that
/// publication needs no separate chmod (on a network filesystem every setattr
/// is a round trip). Special bits are still applied by `set_meta_file` once the
/// content is written.
///
/// The sidecar stays private when no mode is requested, when group
/// preservation is requested, and when an ACL will be applied. The kernel
/// assigns the receiver's or a setgid parent's group at creation, and final
/// group bits would let that group read or write the content until the
/// chown. With an ACL the final group bits are the ACL mask, which can be
/// wider than what the file grants its owning group. Without either, the
/// group at creation is the final group, and the owner bits only widen
/// access for the receiver, which already holds the content.
pub(crate) fn staged_file_mode(meta: &Meta, flags: u8) -> u32 {
    staged_mode(meta.mode, flags, has_acl(meta.inode_metadata.as_deref()))
}

/// The same from the parts a sender has at hand, without cloning the
/// file's metadata.
pub(crate) fn staged_mode(mode: u32, flags: u8, acl: bool) -> u32 {
    if flags & flags::MODE != 0 && flags & flags::GROUP == 0 && !acl {
        mode & 0o777
    } else {
        PRIVATE_PARTIAL_MODE
    }
}

/// The mode a file the copy writes in place is created with, which its
/// directory's default ACL, or else the umask, then limits. Like a sidecar,
/// it stays private while an ACL is still to be set: the ACL mask its group
/// bits set would let others read what is written before finalize sets the
/// ACL. Otherwise it has the permission bits it will end with, so that
/// finalize needs no chmod; a proposal's special bits are never created.
/// The receiver also keeps it private when its group will change
/// (`FsOps::inplace_group_mode`).
pub(crate) fn inplace_creation_mode(mode: u32, flags: u8, acl: bool) -> u32 {
    if acl {
        PRIVATE_PARTIAL_MODE
    } else if flags & flags::RECEIVER_MODE != 0 {
        mode & 0o777
    } else {
        mode
    }
}

pub(crate) fn has_acl(metadata: Option<&crate::inode_metadata::InodeMetadata>) -> bool {
    metadata.is_some_and(|metadata| metadata.acls.is_some() || metadata.macos_acl.is_some())
}

pub(super) fn is_safe_partial(metadata: &fs::Metadata) -> bool {
    metadata.file_type().is_file() && metadata.nlink() == 1
}

/// Whether a sidecar opened without exclusive creation is what an exclusive
/// create with `mode` would have made: a new empty file of ours with no
/// permission beyond that mode and no set-id bit. Anything else at the name,
/// including an older sidecar with data or a wider mode, takes the checked
/// path, which repairs or replaces it before anything is written.
pub(super) fn is_fresh_partial(metadata: &fs::Metadata, mode: u32) -> bool {
    let reported = reported_mode(metadata.mode());
    is_owned_partial(metadata)
        && metadata.len() == 0
        && reported & 0o7000 == 0
        && reported & 0o777 & !(mode & 0o777) == 0
}

impl FsOps {
    /// Whether a sidecar's mode lets its group or others in beyond `widest`,
    /// so that someone may hold it open who could not open a new one. On
    /// Linux an ACL's mask is the group bits, so the mode also bounds what
    /// the ACL's named entries grant. Never on a device where this connection
    /// found that a new file cannot be narrowed: one there would be no less
    /// readable.
    pub(super) fn wider_than(&self, mode: u32, dev: u64, widest: Option<u32>) -> bool {
        widest.is_some_and(|widest| reported_mode(mode) & 0o077 & !widest != 0)
            && self.fixed_wide_modes(dev) != Some(true)
    }

    /// Whether a device this connection probed cannot narrow a new file:
    /// `Some(true)` for one that ignores a chmod, such as a Linux CIFS mount
    /// without POSIX extensions, which reports one fixed mode for every file.
    /// Mode bits restrict nobody there. Every file, new or reused, admits
    /// whoever that mode admits, so replacing a reused sidecar that looks
    /// wider than its attempt's mode could not make it any less readable; it
    /// would only cost the sidecar's resumable bytes and several requests.
    ///
    /// The answer is kept per connection, never per process: a persistent
    /// receiving service handles copies for days, and the number of an
    /// unmounted device is given to the next network, FUSE or tmpfs mount.
    /// A sidecar on another device keeps the check, and so does one on a
    /// device whose new file could be narrowed, or whose chmod was refused.
    pub(super) fn fixed_wide_modes(&self, dev: u64) -> Option<bool> {
        self.fixed_wide_mode_devices.get(&dev).copied()
    }

    /// Probe the device of a sidecar just created exclusively with
    /// `requested` when it came out wider: narrow it to `requested`, which
    /// only takes an empty file of ours to the mode it was created with. The
    /// device counts as unable to narrow a new file only when that succeeds
    /// and the mode stays wider, as a filesystem that ignores chmod leaves
    /// it. A refusal proves nothing about the device, since whether a file's
    /// mode may change can depend on that file's own ACL (NFSv4
    /// ACE4_WRITE_ACL), so the device keeps the check. Either way the device
    /// is probed once per connection. Returns the file's metadata as the
    /// probe left it, when it changed the mode: `created` no longer shows it.
    pub(super) fn note_created_mode(
        &mut self,
        file: &File,
        created: &fs::Metadata,
        requested: u32,
    ) -> Option<fs::Metadata> {
        let requested = requested & 0o777;
        let wider = |mode: u32| reported_mode(mode) & 0o777 & !requested != 0;
        if !wider(created.mode()) || self.fixed_wide_modes(created.dev()).is_some() {
            return None;
        }
        let now = probe_mode_change(file, requested)
            .ok()
            .and_then(|()| file.metadata().ok());
        let fixed = now.as_ref().is_some_and(|now| wider(now.mode()));
        self.fixed_wide_mode_devices.insert(created.dev(), fixed);
        now
    }
}

#[cfg(test)]
thread_local! {
    /// A mode this thread's sidecars report, as a device that reports one
    /// fixed mode does, like `SYQ_TEST_FORCED_MODE` for a whole process.
    pub(super) static FORCED_MODE: std::cell::Cell<Option<u32>> =
        const { std::cell::Cell::new(None) };
    /// Refuses the mode change that probes a device, as a file's own ACL can.
    pub(super) static REFUSE_MODE_PROBE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    /// A mode this thread's new stages are widened to once created, as a
    /// directory's inherited ACL can widen a new file.
    pub(super) static WIDEN_NEW_STAGES: std::cell::Cell<Option<u32>> =
        const { std::cell::Cell::new(None) };
}

/// Change the mode of a probed file, or refuse as a test asks.
fn probe_mode_change(file: &File, mode: u32) -> io::Result<()> {
    #[cfg(test)]
    if REFUSE_MODE_PROBE.get() {
        return Err(io::Error::from_raw_os_error(libc::EPERM));
    }
    file.set_permissions(fs::Permissions::from_mode(mode))
}

/// A sidecar's mode as reported. Debug builds simulate a device that
/// reports one fixed mode for every file with `SYQ_TEST_FORCED_MODE`, the
/// permission bits in octal.
fn reported_mode(mode: u32) -> u32 {
    #[cfg(any(test, debug_assertions))]
    if let Some(forced) = test_forced_mode() {
        return mode & !0o7777 | forced;
    }
    mode
}

#[cfg(any(test, debug_assertions))]
fn test_forced_mode() -> Option<u32> {
    #[cfg(test)]
    if let Some(mode) = FORCED_MODE.get() {
        return Some(mode & 0o777);
    }
    let value = std::env::var_os("SYQ_TEST_FORCED_MODE")?;
    u32::from_str_radix(value.to_str()?, 8)
        .ok()
        .map(|mode| mode & 0o777)
}

/// Whether a partial named `candidate`, found for `target`, may have had its
/// name shortened to fit (`paths::partial_path_with_name_max`), so that the
/// start of a longer name it was for reads as `target`'s. Such a name takes
/// all of the room the writer had for it, but for at most the 3 bytes kept
/// whole from a UTF-8 character. That room is the filesystem's limit for a
/// name, 255 bytes on every filesystem whose partials are removed
/// (`fs_caps::leases_show_writers`), or less when the destination's
/// spelling uses most of `PATH_MAX`: what `target`'s spelling leaves is
/// taken, and a partial named within 3 bytes of it may be shortened. A
/// partial shortened under a longer spelling of its directory than
/// `target`'s, one near `PATH_MAX` or since moved, is not recognized.
fn may_be_shortened_partial(target: &RootedTarget) -> impl Fn(&[u8]) -> bool {
    let parent = target
        .label
        .parent()
        .unwrap_or_else(|| Path::new(""))
        .to_path_buf();
    let room = super::paths::path_component_budget(&parent, 255);
    move |candidate: &[u8]| {
        let name = candidate
            .rsplit(|byte| *byte == b'/')
            .next()
            .unwrap_or(candidate);
        name.len() + 3 >= room
    }
}

/// Remove the partial at `relative` when no process has it open for writing,
/// as `FsOps::remove_earlier_partials` explains, and return whether its name
/// is now free. A partial that cannot be shown unwritten stays.
///
/// The lease is refused while anyone has the file open for writing, and is
/// held until the name is removed: an open for writing that begins first is
/// seen, as the lease's break, and the partial stays. One that begins after
/// that check, as the name is removed, opens the removed file. Only a
/// program that opens a partial by name to write it, which no current copy
/// does, can do that.
fn remove_unwritten_partial(root: &Root, relative: &RelativePath) -> bool {
    let file = match root.open_regular_read(relative) {
        Ok(file) => file,
        Err(error) => return error_is_kind(&error, io::ErrorKind::NotFound),
    };
    let Ok(metadata) = file.metadata() else {
        return false;
    };
    if !is_owned_partial(&metadata) {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        if !root.leases_show_writers_on(metadata.dev(), &file) {
            return false;
        }
        // Nothing releases this lease when it is broken: a writer's open
        // waits for the release below.
        let Ok(lease) = super::leases::ReadLease::take_unwatched(&file) else {
            return false;
        };
        #[cfg(debug_assertions)]
        if test_race_barrier(
            "SYQ_TEST_EARLIER_PARTIAL_LEASED_READY_FILE",
            "SYQ_TEST_EARLIER_PARTIAL_LEASED_CONTINUE_FILE",
            "earlier partial leased",
        )
        .is_err()
        {
            return false;
        }
        let removed = lease.intact()
            && root.unlink_if_same_regular(relative, (metadata.dev(), metadata.ino()));
        lease.release();
        removed
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = root;
        false
    }
}

/// Whether the open or create of the sidecar was refused because of what
/// the name already held: a symlink, a directory, a FIFO without a reader,
/// a file this account may not write, or an existing entry that a creation
/// without an OS error code refused (the macOS ACL sidecar). The checked
/// path then examines the name, and repeats the creation for an error that
/// was not about it.
pub(super) fn existing_leaf_refused(error: &anyhow::Error) -> bool {
    error_is_kind(error, io::ErrorKind::AlreadyExists)
        || error
            .downcast_ref::<io::Error>()
            .and_then(io::Error::raw_os_error)
            .is_some_and(|code| {
                matches!(
                    code,
                    libc::ELOOP
                        | libc::EISDIR
                        | libc::ENXIO
                        | libc::EACCES
                        | libc::EPERM
                        | libc::ETXTBSY
                )
            })
}

pub(super) fn is_safe_rooted_partial(metadata: RootMetadata) -> bool {
    metadata.is_file() && metadata.nlink == 1
}

pub(super) fn require_safe_rooted_named_partial(
    root: &Root,
    relative: &RelativePath,
    label: &Path,
    file: &File,
) -> Result<()> {
    let opened = file.metadata()?;
    let named = root.metadata(relative)?;
    if !is_safe_partial(&opened)
        || !is_safe_rooted_partial(named)
        || opened.dev() != named.dev
        || opened.ino() != named.ino
    {
        bail!(
            "partial {} is not the opened singly-linked regular file",
            label.display()
        );
    }
    Ok(())
}

/// Best-effort cleanup of a private job sidecar that still names the inspected
/// inode. POSIX has no identity-conditioned unlink, so a writer of this same
/// retained parent can replace the random sidecar between the observation and
/// `unlinkat`. The operation remains confined to the retained parent; callers
/// must not use this helper for a final destination name whose later writer
/// needs compare-and-swap semantics.
pub(super) fn discard_safe_rooted_partial_if_same(
    root: &Root,
    relative: &RelativePath,
    expected_dev: u64,
    expected_ino: u64,
    label: &Path,
) -> Result<()> {
    match root.metadata_optional(relative)? {
        Some(current)
            if is_safe_rooted_partial(current)
                && current.dev == expected_dev
                && current.ino == expected_ino =>
        {
            root.unlink(relative)
                .with_context(|| format!("replace {}", label.display()))?;
            sidecars::forget((expected_dev, expected_ino));
        }
        Some(_) | None => {}
    }
    Ok(())
}

/// Create a sidecar with `create`, which must create exclusively, removing
/// whatever the name holds first. A sidecar that will hold anything but the
/// new contents, such as bytes of the file it replaces or of an earlier
/// partial, must be a file no one else can have opened: permissions are
/// checked only at open, so whoever opened a leftover while its mode was
/// wider can read what is later written to it. Only an exclusive create shows
/// that a file is new, whatever mode the filesystem gives it; an empty file
/// of ours with a narrow mode may have been neither. Like the checked reuse,
/// this removes anything but a directory at the sidecar's name, which is
/// this copy's own.
pub(super) fn create_fresh_rooted_partial(
    root: &Root,
    relative: &RelativePath,
    label: &Path,
    create: impl Fn() -> Result<File>,
) -> Result<(File, fs::Metadata)> {
    for _ in 0..8 {
        match create() {
            Ok(file) => {
                let metadata = file.metadata()?;
                note_created_owner(&metadata);
                return Ok((file, metadata));
            }
            Err(error) if error_is_kind(&error, io::ErrorKind::AlreadyExists) => {
                match root.unlink(relative) {
                    Ok(()) => {}
                    Err(error) if error_is_kind(&error, io::ErrorKind::NotFound) => {}
                    Err(error) => return Err(error.context(format!("replace {}", label.display()))),
                }
            }
            Err(error) => return Err(error),
        }
    }
    bail!(
        "partial {} changed repeatedly while creating it",
        label.display()
    )
}

/// Which donors' bytes may be seeded into the sidecar `output`, which is
/// created owner-only so that they stay as private as each donor kept them.
/// On macOS a new file also takes its directory's inheritable ACL entries
/// whatever its mode, and those can let someone read the sidecar whom a
/// donor never let read it: a partial an earlier copy left with `-A`, or
/// from before the directory gained that policy. There a donor is used only
/// when the sidecar has no entries or exactly the donor's; otherwise the
/// copy does without it, as with any unsuitable donor. The sidecar's ACL is
/// read once, however many donors are weighed; each donor's is read only
/// when the sidecar has entries. Elsewhere the owner-only mode suffices: it
/// masks the named entries of a POSIX default ACL.
pub(crate) struct SeedAccess<'a> {
    output: &'a File,
    #[cfg(target_os = "macos")]
    acl: std::cell::OnceCell<Option<crate::inode_metadata::MacAcl>>,
}

impl<'a> SeedAccess<'a> {
    pub(crate) fn new(output: &'a File) -> Self {
        Self {
            output,
            #[cfg(target_os = "macos")]
            acl: std::cell::OnceCell::new(),
        }
    }

    pub(crate) fn admits(&self, donor: &File) -> bool {
        #[cfg(target_os = "macos")]
        {
            use crate::inode_metadata::read_macos_acl;
            match self.acl.get_or_init(|| read_macos_acl(self.output).ok()) {
                Some(stage) if stage.entries.is_empty() => true,
                Some(stage) => read_macos_acl(donor).is_ok_and(|donor| donor == *stage),
                None => false,
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (self.output, donor);
            true
        }
    }
}

/// Preallocate a new file on device `dev`, as `preallocate_new_file` does
/// on that device's filesystem.
#[cfg(target_os = "linux")]
pub(super) fn preallocate_new_file_on(file: &File, dev: u64, size: u64) -> Result<()> {
    let traits = file_system_traits(file, file_system_key(file, dev));
    preallocate_new_file(file, size, traits)
}

/// Reserve space for a new file whose parts arrive in any order.
pub(crate) fn preallocate_download(file: &File, size: u64) -> Result<()> {
    #[cfg(target_os = "linux")]
    return preallocate_new_file_on(file, file.metadata()?.dev(), size);
    #[cfg(not(target_os = "linux"))]
    preallocate_new_file(file, size)
}

#[cfg(target_os = "linux")]
pub(super) fn preallocate_new_file(f: &File, size: u64, traits: FileSystemTraits) -> Result<()> {
    preallocate(f, size, traits, false)
}

/// Reserve space before streaming a new file, but leave its logical length
/// at the verified prefix that a reconnect can inspect.
#[cfg(target_os = "linux")]
pub(super) fn reserve_stream_space(file: &File, traits: FileSystemTraits, size: u64) -> Result<()> {
    preallocate(file, size, traits, true)
}

/// Have the filesystem allocate this part of a file without writing it. Returns
/// whether it does that, so that what was not data there reads as zeros.
#[cfg(target_os = "linux")]
fn allocate(file: &File, mode: i32, offset: u64, len: u64) -> io::Result<bool> {
    if zero_range_file_system(file).is_none() {
        return Ok(false);
    }
    match fallocate_at(file, mode, offset as i64, len as i64) {
        Err(error) if crate::sparse::extent_unsupported(&error) => Ok(false),
        reserved => reserved.map(|()| true),
    }
}

#[cfg(target_os = "linux")]
fn preallocate(f: &File, size: u64, traits: FileSystemTraits, keep_size: bool) -> Result<()> {
    if size == 0 {
        return Ok(());
    }
    // NFS writes grow the sidecar naturally, avoiding separate ALLOCATE and
    // SETATTR operations. Unsupported local filesystems retain the portable
    // sparse-sizing fallback.
    if skip_nfs_preallocation(traits) {
        return Ok(());
    }
    // Btrfs fallocate disables compression, even when explicitly requested.
    // Keep the logical sizing without reserving uncompressed physical extents.
    if traits.uses_btrfs_compression(f) {
        if keep_size {
            return Ok(());
        }
        return f
            .set_len(size)
            .context("set compressed destination file length");
    }
    if traits.file_system_type == libc::TMPFS_MAGIC as u32
        && size >= RESERVED_ON_TMPFS
        && test_fallocate_errno().is_none()
        && free_room(f).is_some_and(|room| has_ample_room(size, room))
    {
        if !keep_size {
            f.set_len(size).context("set destination file length")?;
        }
        return Ok(());
    }
    let length = libc::off_t::try_from(size).context("file is too large to preallocate")?;
    let mode = if keep_size {
        libc::FALLOC_FL_KEEP_SIZE
    } else {
        0
    };
    match fallocate_at(f, mode, 0, length) {
        Ok(()) => Ok(()),
        Err(error) if crate::sparse::extent_unsupported(&error) => {
            if !keep_size {
                f.set_len(size)?;
            }
            Ok(())
        }
        Err(error) => Err(error).context("preallocate destination file"),
    }
}

/// Smaller files always get their room on tmpfs, as that takes well under a millisecond.
#[cfg(target_os = "linux")]
const RESERVED_ON_TMPFS: u64 = 1 << 20;

/// Whether a file of this size leaves at least half of the free room on a tmpfs.
///
/// Reserving room there takes about a third of a second per GiB, since the kernel gets and clears
/// the memory in one thread, and no byte can arrive before. So that is only done where room could be
/// short. Other files of the same copy may need room, too, so the file alone may not take it all.
/// Without a limit, the free room is 0, and the kernel decides.
#[cfg(target_os = "linux")]
pub(super) fn has_ample_room(size: u64, room: u64) -> bool {
    size <= room / 2
}

#[cfg(target_os = "linux")]
fn skip_nfs_preallocation(traits: FileSystemTraits) -> bool {
    #[cfg(debug_assertions)]
    if std::env::var_os("SYQ_TEST_DESTINATION_NFS").is_some() {
        return true;
    }
    traits.is_nfs
}

#[cfg(target_os = "linux")]
pub(crate) fn on_nfs(file: &File) -> bool {
    opened_file_system(file).is_ok_and(|(_, traits)| skip_nfs_preallocation(traits))
}

/// The bytes that still fit on the tmpfs that holds `file`, or 0 if it has no limit. `None` on
/// other filesystems.
#[cfg(target_os = "linux")]
pub(crate) fn tmpfs_room(file: &File) -> Option<u64> {
    let (_, traits) = opened_file_system(file).ok()?;
    if traits.file_system_type != libc::TMPFS_MAGIC as u32 {
        return None;
    }
    free_room(file)
}

/// The bytes that still fit on the filesystem that holds `file`, as far as it says.
#[cfg(target_os = "linux")]
fn free_room(file: &File) -> Option<u64> {
    let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: the descriptor is live, and `stats` is read only once the call has filled it.
    let stats = unsafe {
        if libc::fstatvfs(file.as_raw_fd(), stats.as_mut_ptr()) != 0 {
            return None;
        }
        stats.assume_init()
    };
    Some(stats.f_bavail.saturating_mul(stats.f_frsize))
}

#[cfg(target_os = "linux")]
pub(crate) fn zero_range_file_system(file: &File) -> Option<u32> {
    let (_, traits) = opened_file_system(file).ok()?;
    let supported = traits.file_system_type != 0
        && !is_ntfs(traits.file_system_type)
        && traits.file_system_type != 0x2fc1_2fc1 // ZFS_SUPER_MAGIC: ZERO_RANGE punches holes on OpenZFS
        && traits.file_system_type != 0x794c_7630 // OVERLAYFS_SUPER_MAGIC: backing FS may be ZFS/NTFS
        && !skip_nfs_preallocation(traits)
        && !traits.uses_btrfs_compression(file);
    supported.then_some(traits.file_system_type)
}

#[cfg(target_os = "linux")]
pub(crate) fn fallocate_at(file: &File, mode: i32, offset: i64, len: i64) -> io::Result<()> {
    if let Some(errno) = test_fallocate_errno() {
        return Err(io::Error::from_raw_os_error(errno));
    }
    // SAFETY: the descriptor is live and the caller checked the interval.
    crate::sys::retry_zero(|| unsafe { libc::fallocate(file.as_raw_fd(), mode, offset, len) })
}

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    /// Fails the preallocations this thread makes with this error, as
    /// `SYQ_TEST_FALLOCATE_ERRNO` does for a whole process.
    pub(crate) static FALLOCATE_ERRNO: std::cell::Cell<Option<i32>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(all(target_os = "linux", any(test, debug_assertions)))]
pub(crate) fn test_fallocate_errno() -> Option<i32> {
    #[cfg(test)]
    if let Some(errno) = FALLOCATE_ERRNO.get() {
        return Some(errno);
    }
    let value = std::env::var_os("SYQ_TEST_FALLOCATE_ERRNO")?;
    match value.to_string_lossy().as_ref() {
        "unsupported" => Some(libc::EOPNOTSUPP),
        "no_space" => Some(libc::ENOSPC),
        "quota" => Some(libc::EDQUOT),
        value => value.parse().ok(),
    }
}

#[cfg(all(target_os = "linux", not(any(test, debug_assertions))))]
pub(crate) fn test_fallocate_errno() -> Option<i32> {
    None
}

#[cfg(not(target_os = "linux"))]
pub(super) fn preallocate_new_file(f: &File, size: u64) -> Result<()> {
    if size > 0 {
        f.set_len(size)?;
    }
    Ok(())
}

pub(super) fn timespec(sec: i64, nsec: u32) -> libc::timespec {
    libc::timespec {
        tv_sec: sec as libc::time_t,
        tv_nsec: nsec as libc::c_long,
    }
}

/// `check_destination_writes` for a file this receiver wrote beneath `root`,
/// with what a write to it or closing any of its descriptors reported before.
/// On a local Linux filesystem whose close reports no write error, that is
/// all: the check would cost each file two system calls that take the lock
/// on the process's descriptor table, which the threads of a receiver
/// writing small files contend for. `dev` is the device `file` is
/// on when the caller already knows it, so that the decision needs no
/// system call; without it the check is made.
pub(super) fn check_written_file(
    root: &Root,
    dev: Option<u64>,
    file: &HeldFile,
    label: &Path,
) -> Result<()> {
    let known = || {
        file.writes()
            .map_or(Ok(()), |writes| writes.closed())
            .with_context(|| format!("check destination writes {}", label.display()))
    };
    if dev.is_some_and(|dev| !root.close_reports_writes_on(dev)) {
        return known();
    }
    #[cfg(target_os = "macos")]
    {
        let told = check_destination_writes(file, label);
        let error = told.as_ref().err().and_then(|error| error.downcast_ref());
        if let (Some(error), Some(writes)) = (error, file.writes()) {
            // It may be told only once, and this answer be lost.
            writes.failed(error);
        }
        told.and_then(|()| known())
    }
    #[cfg(not(target_os = "macos"))]
    close_writer(duplicate_writer(|| file.try_clone(), label)?, label)
}

/// Collect pending write errors before metadata changes and publication, while
/// keeping the original inode pinned. Linux NFS, SMB and FUSE flush on a
/// duplicate close. macOS closes duplicates without calling the filesystem,
/// so flush NFS/SMB explicitly there. This is not a general crash-durability
/// guarantee. A close elsewhere can already have been told of the error: where
/// several descriptors of the file were open, use `check_written_file`.
pub(crate) fn check_destination_writes(file: &File, label: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let check = || -> io::Result<()> {
            // Inspect this inode, not a root that might have a different
            // filesystem mounted underneath it.
            if matches!(super::file_system_of(file)?.kind(), b"nfs" | b"smbfs") {
                // Use ordinary fsync: Rust's sync_all/sync_data request the
                // stronger, expensive F_FULLFSYNC on macOS. Local filesystems
                // need neither this flush nor an ineffective duplicate close.
                // SAFETY: file keeps this descriptor alive through the call.
                crate::sys::retry_zero(|| unsafe { libc::fsync(file.as_raw_fd()) })?;
            }
            #[cfg(debug_assertions)]
            fail_writer_close_for_test(label)?;
            Ok(())
        };
        check().with_context(|| format!("check destination writes {}", label.display()))
    }
    #[cfg(not(target_os = "macos"))]
    close_writer(duplicate_writer(|| file.try_clone(), label)?.into(), label)
}

#[cfg(not(target_os = "macos"))]
fn duplicate_writer<F>(duplicate: impl FnOnce() -> io::Result<F>, label: &Path) -> Result<F> {
    duplicate().with_context(|| format!("duplicate destination writer {}", label.display()))
}

#[cfg(all(test, not(target_os = "macos")))]
thread_local! {
    /// How many descriptors this thread closed to check writes.
    pub(super) static WRITER_CLOSES: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Close a descriptor of a written file and fail with the first error that
/// closing one of them ever reported.
#[cfg(not(target_os = "macos"))]
fn close_writer(file: HeldFile, label: &Path) -> Result<()> {
    #[cfg(test)]
    WRITER_CLOSES.set(WRITER_CLOSES.get() + 1);
    let check = || -> io::Result<()> {
        file.close()?;
        #[cfg(debug_assertions)]
        fail_writer_close_for_test(label)?;
        Ok(())
    };
    check().with_context(|| format!("check destination writes {}", label.display()))
}

#[cfg(debug_assertions)]
fn fail_writer_close_for_test(label: &Path) -> io::Result<()> {
    if let Some(pattern) = std::env::var_os("SYQ_TEST_FAIL_WRITER_CLOSE") {
        if !pattern.is_empty()
            && label
                .as_os_str()
                .as_bytes()
                .windows(pattern.as_bytes().len())
                .any(|part| part == pattern.as_bytes())
        {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
    }
    Ok(())
}

pub(crate) fn set_meta_file(f: &File, meta: &Meta, flags: u8) -> Result<()> {
    set_replacement_meta_file(f, meta, flags, None)
}

/// The same for a file that takes the mode of `replaced`, the file it
/// replaces, and keeps those of its set-ID bits that the owner and group
/// it ends with allow (`with_kept_set_id`).
pub(crate) fn set_replacement_meta_file(
    f: &File,
    meta: &Meta,
    flags: u8,
    replaced: Option<Replaced>,
) -> Result<()> {
    if flags & (flags::MODE | flags::OWNER | flags::GROUP | flags::TIMES) == 0
        && meta.inode_metadata.is_none()
    {
        return Ok(());
    }
    let current = f.metadata()?;
    set_meta_file_inner(
        f,
        keep::Handle::Open,
        meta,
        flags,
        &current,
        (false, true),
        replaced,
    )
    .map(drop)
}

pub(super) fn set_meta_file_known(
    f: &File,
    meta: &Meta,
    flags: u8,
    current: &fs::Metadata,
) -> Result<()> {
    set_meta_file_inner(
        f,
        keep::Handle::Open,
        meta,
        flags,
        current,
        (false, true),
        None,
    )
    .map(drop)
}

/// Set a written file's metadata from the metadata read when it was created.
/// On NFS that read costs nothing, because the create's reply has just
/// primed the attribute cache, where one taken after the write is a request.
/// The write since then has changed the times, so those are always set.
pub(super) fn set_meta_written_file(
    f: &File,
    meta: &Meta,
    flags: u8,
    created: &fs::Metadata,
) -> Result<()> {
    set_meta_file_inner(
        f,
        keep::Handle::Open,
        meta,
        flags,
        created,
        (false, false),
        None,
    )
    .map(drop)
}

/// Give an existing file `--in-place=update` wrote its final metadata,
/// `meta` under `flags`. It keeps its mode unless the copy sets one, as one
/// it replaces does. The metadata goes through the checks for any metadata
/// change, on `current`, read through `file` after the writes: someone may
/// have given it another name since it was opened. Its contents are
/// written already, so the file fails rather than being replaced.
pub(super) fn finish_updated_metadata(
    target: &RootedTarget,
    file: &File,
    current: &fs::Metadata,
    meta: &Meta,
    flags: u8,
) -> Result<()> {
    let flags = flags & !flags::RECEIVER_MODE;
    if let Err(error) = vouch::require(target, file, current, meta, flags) {
        if vouch::is_replace_required(&error) {
            bail!(
                "{} changed while this copy updated it in place: {error:#}",
                target.label.display()
            );
        }
        return Err(error);
    }
    set_meta_written_file(file, meta, flags, current)
        .with_context(|| format!("set metadata {}", target.label.display()))
}

/// Set the metadata of a staged file about to be published, which takes
/// the mode of `replaced`, the file it replaces, with the set-ID bits its
/// final owner and group allow (`with_kept_set_id`).
pub(super) fn set_meta_file_for_publication(
    f: &File,
    meta: &Meta,
    flags: u8,
    replaced: Option<Replaced>,
) -> Result<()> {
    set_meta_file_inner(
        f,
        keep::Handle::Open,
        meta,
        flags,
        &f.metadata()?,
        (true, true),
        replaced,
    )
    .map(drop)
}

/// The same from the metadata read when it was created
/// (`set_meta_written_file`).
pub(super) fn set_meta_written_file_for_publication(
    f: &File,
    meta: &Meta,
    flags: u8,
    created: &fs::Metadata,
    replaced: Option<Replaced>,
) -> Result<()> {
    set_meta_file_inner(
        f,
        keep::Handle::Open,
        meta,
        flags,
        created,
        (true, false),
        replaced,
    )
    .map(drop)
}

/// Apply `meta` under `flags` to the file `f` refers to, whose metadata
/// `current` was read through it, through `f` alone, `before_publication`
/// of a staged file or not, with `times_current` when `current` was read
/// after the last write. A `Handle::Path` handle on Linux goes through the
/// calls that take a handle with an empty path, and cannot set times; an
/// open descriptor through the plain ones. A file that takes the mode of
/// `replaced` gets the set-ID bits its owner and group allow once they are
/// set (`with_kept_set_id`).
pub(super) fn set_meta_file_inner(
    f: &File,
    handle: keep::Handle,
    meta: &Meta,
    flags: u8,
    current: &fs::Metadata,
    (before_publication, times_current): (bool, bool),
    replaced: Option<Replaced>,
) -> Result<MetadataOutcome> {
    use std::os::unix::io::AsRawFd;
    // macOS mode and ACL must change together. Keep private staging
    // permissions until publication instead of opening a mode-only window.
    let atomic_acl_mode = cfg!(target_os = "macos")
        && meta
            .inode_metadata
            .as_ref()
            .is_some_and(|m| m.macos_acl.is_some());
    if before_publication
        && atomic_acl_mode
        && flags & flags::OWNER != 0
        && current.uid() != meta.uid
    {
        // The final owner may itself be denied read access by the source ACL.
        // Do not hand that account the staging inode's owner read permission.
        f.set_permissions(fs::Permissions::from_mode(0o000))?;
    }
    // A metadata-only handle cannot set times on Linux: refuse before
    // changing anything.
    let path_handle = cfg!(target_os = "linux") && handle == keep::Handle::Path;
    if path_handle && flags & flags::TIMES != 0 {
        bail!("metadata-only O_PATH repair does not support timestamp changes");
    }
    // Owner first: chown clears setuid/setgid, so final mode follows it.
    let mut outcome =
        apply_owner_if_changed(flags, meta, current.uid(), current.gid(), |uid, gid| {
            if path_handle {
                chown_path_handle(f, uid, gid)
            } else {
                std::os::unix::fs::fchown(f, uid, gid)
            }
        })?;
    let owner_changed = outcome.changed != 0;
    if owner_changed {
        super::access_changed(f);
    }
    let mode = with_kept_set_id(f, meta.mode, replaced)?;
    #[cfg(debug_assertions)]
    if before_publication && atomic_acl_mode && owner_changed {
        test_race_barrier(
            "SYQ_TEST_ACL_OWNER_READY_FILE",
            "SYQ_TEST_ACL_OWNER_CONTINUE_FILE",
            "ACL stage after ownership change",
        )?;
    }
    if flags & flags::TIMES != 0
        && (!times_current
            || current.mtime() != meta.mtime
            || current.mtime_nsec() as u32 != meta.mtime_nsec)
    {
        outcome.changed |= flags::TIMES;
        let ts = [
            timespec(0, libc::UTIME_OMIT as u32),
            timespec(meta.mtime, meta.mtime_nsec),
        ];
        let r = unsafe { libc::futimens(f.as_raw_fd(), ts.as_ptr()) };
        if r != 0 {
            return Err(io::Error::last_os_error().into());
        }
    }
    // Compare with the original permissions, before applying a Linux
    // ACL temporarily narrows them. Restoring set-ID bits after a chown
    // is not a separate mode change.
    if flags & flags::MODE != 0 && current.mode() & 0o7777 != mode & 0o7777 {
        outcome.changed |= flags::MODE;
    }
    // A Linux ACL before the mode (see `apply_acls`).
    let narrowed = crate::inode_metadata::apply_acls(
        f,
        meta.inode_metadata.as_deref(),
        mode,
        flags & flags::MODE != 0,
    )?;
    if flags & flags::MODE != 0 && !atomic_acl_mode {
        // On network filesystems every setattr is a round trip; skip it when
        // the mode is already right. Always run it for set-id bits after a
        // chown, which clears them, and when the metadata predates a write,
        // which clears them for an unprivileged writer.
        let cur = narrowed.unwrap_or(current.mode() & 0o7777);
        let want = mode & 0o7777;
        if cur != want || ((owner_changed || !times_current) && want & 0o6000 != 0) {
            if path_handle {
                set_mode_handle(f, want)?;
            } else {
                f.set_permissions(fs::Permissions::from_mode(want))?;
            }
            super::access_changed(f);
        }
    }
    if before_publication {
        crate::inode_metadata::apply_after_acls_before_publication(
            f,
            meta.inode_metadata.as_deref(),
            mode,
        )
    } else {
        crate::inode_metadata::apply_after_acls(f, meta.inode_metadata.as_deref(), mode)
    }?;
    Ok(outcome)
}

/// Change the owner and group of the file an `O_PATH` handle refers to.
fn chown_path_handle(f: &File, uid: Option<u32>, gid: Option<u32>) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let r = unsafe {
            libc::fchownat(
                f.as_raw_fd(),
                c"".as_ptr(),
                uid.unwrap_or(u32::MAX),
                gid.unwrap_or(u32::MAX),
                libc::AT_EMPTY_PATH,
            )
        };
        if r == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
    #[cfg(not(target_os = "linux"))]
    std::os::unix::fs::fchown(f, uid, gid)
}

/// Apply only ownership fields whose requested values differ from the
/// metadata already observed. A successful chown may clear set-ID bits
/// that a following chmod must restore. A denied best-effort group change
/// leaves the group alone, independently of any skipped owner.
pub(super) fn apply_owner_if_changed(
    flags: u8,
    meta: &Meta,
    current_uid: u32,
    current_gid: u32,
    chown: impl Fn(Option<u32>, Option<u32>) -> io::Result<()>,
) -> Result<MetadataOutcome> {
    let mut outcome = MetadataOutcome::default();
    let owner = flags & flags::OWNER != 0 && current_uid != meta.uid;
    let group = flags & flags::GROUP != 0 && current_gid != meta.gid;
    let uid = (owner && (is_superuser() || flags & flags::REQUIRE_OWNER != 0)).then_some(meta.uid);
    let gid = group.then_some(meta.gid);
    if owner && uid.is_none() {
        outcome.kept |= flags::OWNER;
    }
    if uid.is_none() && gid.is_none() {
        return Ok(outcome);
    }
    let chown = || match gid {
        #[cfg(debug_assertions)]
        Some(gid) if ahead::refused_group_for_test() == Some(gid) => {
            Err(io::Error::from_raw_os_error(libc::EPERM))
        }
        _ => chown(uid, gid),
    };
    match chown() {
        Ok(()) => {
            if uid.is_some() {
                outcome.changed |= flags::OWNER;
            }
            if group {
                outcome.changed |= flags::GROUP;
            }
        }
        Err(e)
            if e.kind() == io::ErrorKind::PermissionDenied
                && uid.is_none()
                && flags & flags::REQUIRE_GROUP == 0 =>
        {
            outcome.kept |= flags::GROUP;
        }
        Err(e) => return Err(e.into()),
    }
    Ok(outcome)
}

// Read from the completed descriptor, never from its mutable published name.
pub(super) fn published_identity(file: &File, flags: u8) -> Result<Option<(u64, u64)>> {
    if flags & flags::REPORT_IDENTITY == 0 {
        return Ok(None);
    }
    Ok(Some(identity_of(&file.metadata()?)))
}

/// The identity of a file from metadata read at any time since it was
/// opened: a rename does not change it.
pub(super) fn known_identity(metadata: &fs::Metadata, flags: u8) -> Option<(u64, u64)> {
    (flags & flags::REPORT_IDENTITY != 0).then(|| identity_of(metadata))
}

/// One file of a small source batch: what to read, and from where.
trait SmallSourceRead {
    fn path(&self) -> &PathBytes;
    fn source(&self) -> Option<&RegisteredPath>;
    fn attempt(&self) -> u32;
    /// The whole file's length, read from its start.
    fn len(&self) -> u32;
}

impl SmallSourceRead for SmallRead {
    fn path(&self) -> &PathBytes {
        &self.path
    }
    fn source(&self) -> Option<&RegisteredPath> {
        self.source.as_ref()
    }
    fn attempt(&self) -> u32 {
        self.attempt
    }
    fn len(&self) -> u32 {
        self.len
    }
}

impl SmallSourceRead for DifferingRead {
    fn path(&self) -> &PathBytes {
        &self.path
    }
    fn source(&self) -> Option<&RegisteredPath> {
        self.source.as_ref()
    }
    fn attempt(&self) -> u32 {
        self.attempt
    }
    fn len(&self) -> u32 {
        self.len
    }
}

/// `run` for each item. A failure is that item's alone.
fn per_file<I, T>(
    items: &[I],
    run: impl FnMut(&I) -> Result<T>,
) -> Vec<std::result::Result<T, WireError>> {
    items
        .iter()
        .map(run)
        .map(|result| result.map_err(|error| wire_error(&error)))
        .collect()
}

/// A small source read's result, which carries the source metadata
/// rechecked after every file in its batch was read.
trait SmallSourceResult {
    fn set_source(&mut self, source: Option<Entry>);
}

impl SmallSourceResult for SmallBlock {
    fn set_source(&mut self, source: Option<Entry>) {
        self.source = source;
    }
}

impl SmallSourceResult for DifferingBlocks {
    fn set_source(&mut self, source: Option<Entry>) {
        self.source = source;
    }
}

/// How `FsOps::open_stage` obtains a stage. `StagePolicy::new` gives the
/// strictest: a new file, created exclusively, owner-only and read-write,
/// replacing whatever the name holds. Each relaxation is asked for by name.
///
/// Exclusive creation is what shows that a file is new, whatever mode the
/// filesystem gives it, and so that no one else can have it open: whoever
/// opened a leftover while its mode was wider can read what is later
/// written to it. So a stage that will hold anything but the new contents,
/// such as bytes of the file it replaces or of another sidecar, is always
/// created exclusively; only `new_contents_only` allows anything else.
#[derive(Clone, Copy, Debug)]
pub(super) struct StagePolicy {
    mode: u32,
    write_only: bool,
    new_contents_only: bool,
    /// `Some(widest)` resumes a held stage (`FsOps::reuse_held_stage`).
    resume: Option<Option<u32>>,
    keeps_owner_access: bool,
    kind: Sidecar,
}

impl StagePolicy {
    pub(super) const fn new(kind: Sidecar) -> Self {
        Self {
            mode: PRIVATE_PARTIAL_MODE,
            write_only: false,
            new_contents_only: false,
            resume: None,
            keeps_owner_access: false,
            kind,
        }
    }

    /// Create it with these permission bits rather than owner-only.
    pub(super) const fn mode(self, mode: u32) -> Self {
        Self { mode, ..self }
    }

    /// Open it for writing only, which spares an NFS client a delegation,
    /// when nothing reads it back.
    pub(super) const fn write_only(self) -> Self {
        Self {
            write_only: true,
            ..self
        }
    }

    /// It will hold only the new contents, which this receiver writes:
    /// where the root's filesystem's link counts can be trusted, it may be
    /// opened without exclusive creation, and used when that lands on a
    /// new empty file of ours (`is_fresh_partial`).
    pub(super) const fn new_contents_only(self) -> Self {
        Self {
            new_contents_only: true,
            ..self
        }
    }

    /// Resume the stage this receiver holds at the name, unless its group
    /// or other bits exceed `widest` (`FsOps::reuse_held_stage`).
    pub(super) const fn resume(self, widest: Option<u32>) -> Self {
        Self {
            resume: Some(widest),
            ..self
        }
    }

    /// It must keep the owner's read and write access and be no wider than
    /// its mode, which then includes them: a new one that does not is
    /// created owner-only instead.
    pub(super) const fn keeps_owner_access(self) -> Self {
        Self {
            keeps_owner_access: true,
            ..self
        }
    }
}

/// What `FsOps::reuse_held_stage` found.
pub(super) enum HeldStage {
    /// The held stage, to resume, and its length.
    Reused(HeldFile, u64),
    /// A held stage it would not resume, let go and, if still at its name,
    /// removed.
    LetGo,
    NotHeld,
}

/// What `FsOps::open_inplace_output` settled on.
pub(super) enum InplaceOutput {
    /// The file this copy already holds for the request.
    Held(stages::Got),
    /// The existing file, updated where it is (`--in-place=update`).
    Updated(HeldFile),
    /// A new file at the target's name, or, when the name held a file, a
    /// new stage beside it at `stage`.
    Created {
        file: HeldFile,
        stage: Option<RelativePath>,
    },
}

/// A stage `FsOps::open_stage` obtained.
pub(super) struct Stage {
    /// Its name below the root.
    pub(super) relative: RelativePath,
    /// Its name as shown.
    pub(super) label: PathBuf,
    pub(super) file: HeldFile,
    pub(super) opened: OpenedPartial,
}

impl Stage {
    /// Its metadata: as read when it was created, or else read now.
    pub(super) fn metadata(&self) -> io::Result<fs::Metadata> {
        match &self.opened {
            OpenedPartial::Created(created) => Ok(created.clone()),
            OpenedPartial::Reused(_) => self.file.metadata(),
        }
    }
}

/// How `FsOps::open_stage` settled on its stage.
pub(super) enum OpenedPartial {
    /// It created the file, whose metadata was read as it was created.
    Created(fs::Metadata),
    /// It reopened a partial of this length.
    Reused(u64),
}

impl OpenedPartial {
    /// The length of the reopened partial, whose bytes may be resumed.
    pub(super) fn basis_size(&self) -> Option<u64> {
        match self {
            Self::Created(_) => None,
            Self::Reused(len) => Some(*len),
        }
    }

    /// The created file's device and inode.
    pub(super) fn identity(&self) -> Option<(u64, u64)> {
        match self {
            Self::Created(created) => Some(identity_of(created)),
            Self::Reused(_) => None,
        }
    }
}

fn identity_of(metadata: &fs::Metadata) -> (u64, u64) {
    (metadata.dev(), metadata.ino())
}

fn publication_response(identity: Option<(u64, u64)>) -> Response {
    match identity {
        Some((dev, ino)) => Response::Published { dev, ino },
        None => Response::Ok,
    }
}

/// Report the first partial write promptly, then at most every 100 ms. The
/// terminal response credits the remainder without a redundant progress frame.
#[cfg(target_os = "linux")]
struct CopyProgress<'a> {
    emit: &'a mut dyn FnMut(u64) -> Result<()>,
    reported: u64,
    size: u64,
    last: std::time::Instant,
}

#[cfg(target_os = "linux")]
impl<'a> CopyProgress<'a> {
    fn new(emit: &'a mut dyn FnMut(u64) -> Result<()>, size: u64) -> Self {
        Self {
            emit,
            reported: 0,
            size,
            last: std::time::Instant::now(),
        }
    }

    fn advance(&mut self, total: u64) -> Result<()> {
        if total < self.size
            && (self.reported == 0 || self.last.elapsed() >= std::time::Duration::from_millis(100))
        {
            (self.emit)(total)?;
            self.reported = total;
            self.last = std::time::Instant::now();
        }
        Ok(())
    }
}
