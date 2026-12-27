//! Entry-scoped pinned files and private staging, owned by a control session.
mod parents;
use super::{
    batch::{self, Action, Outcome},
    Operation, Settings, StreamPlacement,
};
use crate::{
    proto::{OperatorSymlinkPolicy, Response},
    rooted::{OperatorFinalComponent, OperatorResolver, PinnedPath, RelativePath, Root},
};
use anyhow::{bail, Context, Result};
use std::{
    fs::{File, Metadata, Permissions},
    os::unix::{
        ffi::OsStrExt,
        fs::{FileExt, MetadataExt, PermissionsExt},
    },
};

#[derive(Default)]
pub(crate) struct Session {
    entries: std::collections::HashMap<u64, FileSession>,
    parents: parents::Parents,
}
impl Session {
    fn abort(&mut self, entries: &[u64]) {
        for entry in entries {
            self.parents.cancel(*entry);
            self.entries.remove(entry);
        }
    }

    pub(crate) fn handle(
        slot: &mut Self,
        operation: &Operation,
        descriptors: &crate::descriptor_broker::DescriptorSessionSlot,
        ops: &mut crate::fsops::FsOps,
    ) -> Result<Response> {
        let check_cancelled = || {
            let is_cancelled = crate::process::signals::operation_is_cancelled();
            anyhow::ensure!(!is_cancelled, "stream cancelled");
            Ok(())
        };
        let entry = match operation {
            Operation::Batch { abort, items } => {
                anyhow::ensure!(
                    !items.is_empty() && items.len() <= batch::ITEMS,
                    "invalid callback batch length"
                );
                slot.abort(abort);
                let results = items
                    .iter()
                    .map(|item| {
                        FileSession::short(item, &mut slot.parents, ops, check_cancelled)
                            .map_err(|error| format!("{error:#}"))
                    })
                    .collect();
                return Ok(Response::DescriptorBatch(results));
            }
            Operation::Open { entry, .. } => {
                anyhow::ensure!(
                    !slot.entries.contains_key(entry),
                    "descriptor entry already open"
                );
                *entry
            }
            Operation::Finish { entry, .. } => *entry,
            Operation::Abort(entries) => {
                slot.abort(entries);
                return Ok(Response::Ok);
            }
        };
        let mut file = slot.entries.remove(&entry);
        let result = FileSession::handle(
            &mut file,
            operation,
            Some(descriptors),
            Some(&mut slot.parents),
            ops,
            check_cancelled,
            None,
        );
        if let Some(file) = file {
            slot.entries.insert(entry, file);
        }
        result
    }
}

struct Registration {
    slot: crate::descriptor_broker::DescriptorSessionSlot,
    ticket: crate::descriptor_broker::DescriptorTicket,
}
impl Drop for Registration {
    fn drop(&mut self) {
        self.slot.release_stream(&self.ticket);
    }
}

struct FileSession {
    file: File,
    original: Metadata,
    destination: Option<Destination>,
    registration: Option<Registration>,
}
struct Destination {
    root: std::sync::Arc<Root>,
    target: RelativePath,
    sparse: bool,
    /// The stage, at its partial name, and its device and inode.
    temporary: RelativePath,
    identity: (u64, u64),
    mode: u32,
    /// The file the stage replaces, read when the copy began, when the
    /// stage takes its mode.
    replaced: Option<crate::fsops::Replaced>,
    source_meta: Option<crate::proto::Meta>,
    metadata: super::metadata::Policy,
    existed: bool,
    /// The stage stays after a failure, for a later run to go on with.
    kept: bool,
}
impl Destination {
    /// The file whose mode the stage takes, keeping the set-ID bits its
    /// final owner and group allow (`fsops::with_kept_set_id`), unless a
    /// mapping entry gives it a mode of its own.
    fn replaced(&self) -> Option<crate::fsops::Replaced> {
        self.replaced
            .filter(|_| self.metadata.overrides.is_none_or(|o| o.mode.is_none()))
    }
}
impl Drop for Destination {
    fn drop(&mut self) {
        if !self.kept {
            let _ = self.root.unlink(&self.temporary);
        }
        crate::fsops::forget_sidecar(self.identity);
    }
}
pub(crate) fn resolve_source(path: &[u8], root: Option<&[u8]>, follow: bool) -> Result<PinnedPath> {
    let policy = if follow {
        OperatorSymlinkPolicy::FollowAll
    } else {
        OperatorSymlinkPolicy::Refuse
    };
    let final_component = OperatorFinalComponent::StreamSource {
        follow_symlink: follow,
    };
    let path = crate::fsops::resolve(path);
    if let Some(root) = root {
        let root = crate::fsops::resolve(root);
        let PinnedPath::Directory(directory) = OperatorResolver::resolve_process(
            root.as_os_str().as_bytes(),
            policy,
            OperatorFinalComponent::Directory,
            false,
            &mut Vec::new(),
        )?
        else {
            bail!("source root must be a directory");
        };
        OperatorResolver::beneath(&directory.into_parts().0, true, policy)?.resolve(
            path.as_os_str().as_bytes(),
            final_component,
            false,
            &mut Vec::new(),
        )
    } else {
        OperatorResolver::resolve_process(
            path.as_os_str().as_bytes(),
            policy,
            final_component,
            false,
            &mut Vec::new(),
        )
    }
}

fn resolve_destination(
    path: &[u8],
    follow: bool,
    placement: &StreamPlacement,
    create_container: bool,
) -> Result<PinnedPath> {
    let path = crate::fsops::resolve(path);
    let policy = if follow {
        OperatorSymlinkPolicy::FollowAll
    } else {
        OperatorSymlinkPolicy::Refuse
    };
    let selected = OperatorResolver::resolve_process(
        path.as_os_str().as_bytes(),
        policy,
        if placement.name.is_some() {
            OperatorFinalComponent::Directory
        } else {
            OperatorFinalComponent::UnpinnedEntry {
                follow_symlink: false,
            }
        },
        true,
        &mut Vec::new(),
    )?;
    let exists = !matches!(&selected, PinnedPath::Missing(_));
    use crate::cli::Existence;
    if (placement.existence == Existence::New && exists)
        || (placement.existence == Existence::Existing && !exists)
    {
        bail!(
            "destination existence condition failed for {}",
            path.display()
        );
    }
    let Some(name) = &placement.name else {
        return Ok(selected);
    };
    // The name is one source basename, not another operator path.
    anyhow::ensure!(
        !name.is_empty() && !name.contains(&b'/') && name != b"." && name != b"..",
        "invalid stream source basename"
    );
    let directory = match selected {
        PinnedPath::Directory(directory) => directory.into_parts().0,
        PinnedPath::Missing(missing) => {
            if !create_container {
                return Ok(PinnedPath::Missing(missing));
            }
            let (parent, components) = missing.into_parts();
            let root = Root::from_directory(parent)?;
            let path = RelativePath::new(&components.into_iter().collect::<Vec<_>>().join(&b'/'))?;
            root.create_open_directory(&path, 0o777)?
        }
        _ => bail!("--into destination must be a directory"),
    };
    OperatorResolver::beneath(&directory, true, policy)?.resolve(
        name,
        OperatorFinalComponent::UnpinnedEntry {
            follow_symlink: false,
        },
        true,
        &mut Vec::new(),
    )
}

impl FileSession {
    /// The same pinned open, private stage, source recheck, and conditional
    /// publication as for range workers. No descriptor escapes this call.
    fn short(
        item: &batch::Item,
        parents: &mut parents::Parents,
        ops: &mut crate::fsops::FsOps,
        check_cancelled: impl Fn() -> Result<()> + Copy,
    ) -> Result<Outcome> {
        check_cancelled()?;
        if let Action::Put { data, hash } = &item.action {
            anyhow::ensure!(
                data.len() <= item.limit() && item.hash(data) == *hash,
                "invalid data in stream write batch"
            );
        }
        let mut slot = None;
        if let Response::DescriptorInspected { skipped, .. } = Self::handle(
            &mut slot,
            &item.open(),
            None,
            Some(parents),
            ops,
            check_cancelled,
            None,
        )? {
            anyhow::ensure!(
                !matches!(item.action, Action::Put { .. }),
                "stream destination changed after producer admission"
            );
            if !skipped
                && item
                    .placement
                    .admission
                    .is_some_and(|id| !parents.contains(id))
            {
                return Ok(Outcome::Stream);
            }
            return Ok(Outcome::Inspected { skipped });
        }
        let stream = slot.as_ref().context("missing batch stream")?;
        let (size, outcome) = match &item.action {
            Action::Inspect => bail!("unexpected open stream during inspection"),
            Action::Read => {
                let size = stream.original.len();
                if size > item.limit() as u64 {
                    return Ok(Outcome::Stream);
                }
                let mut data = vec![0; size as usize];
                stream.file.read_exact_at(&mut data, 0)?;
                (
                    size,
                    Outcome::Read {
                        hash: item.hash(&data),
                        data,
                    },
                )
            }
            Action::Put { data, .. } => {
                stream.file.write_all_at(data, 0)?;
                crate::fsops::check_destination_writes(
                    &stream.file,
                    std::path::Path::new(std::ffi::OsStr::from_bytes(&item.path)),
                )?;
                (data.len() as u64, Outcome::Published)
            }
        };
        Self::handle(
            &mut slot,
            &Operation::Finish { entry: 0, size },
            None,
            None,
            ops,
            check_cancelled,
            None,
        )?;
        Ok(outcome)
    }

    fn open(
        selected: PinnedPath,
        write: bool,
        settings: Settings,
        metadata: super::metadata::Policy,
        source_meta: Option<crate::proto::Meta>,
        ops: &mut crate::fsops::FsOps,
    ) -> Result<Self> {
        let existed = !matches!(&selected, PinnedPath::Missing(_));
        let (file, destination, original) = if write {
            // An existing file keeps its mode, with its set-ID bits as its
            // owner and group allow (`Destination::replaced` and
            // `fsops::with_kept_set_id`); None gives a new one its source's
            // permissions, limited as creating it would limit them.
            let (root, target, replaced) = match selected {
                PinnedPath::Leaf(leaf) => {
                    if !leaf.metadata().is_file() && !leaf.metadata().is_symlink() {
                        bail!("stream destination must be a regular file or an absent path");
                    }
                    let (parent, name, meta, _) = leaf.into_parts();
                    (
                        Root::from_directory(parent)?,
                        RelativePath::new(name.to_bytes())?,
                        meta.is_file().then(|| crate::fsops::Replaced::from(&meta)),
                    )
                }
                PinnedPath::Missing(missing) => {
                    let (parent, components) = missing.into_parts();
                    let path = components.into_iter().collect::<Vec<_>>().join(&b'/');
                    let path = RelativePath::new(&path)?;
                    let root = Root::from_nearest_directory(parent, &path, false)?;
                    (root, path, None)
                }
                _ => bail!("stream destination must be a regular file or an absent path"),
            };
            root.create_missing_parents(&target, 0o777)?;
            let mode = match replaced {
                Some(replaced) => replaced.mode & 0o7777,
                None => {
                    source_meta.as_ref().map_or(0o666, |m| m.mode & 0o777)
                        & root.creation_permissions(&target)?
                }
            };
            // The stage is in the target's own directory, including when
            // that directory is a mount point beneath the selected root.
            let root = std::sync::Arc::new(root);
            let (temporary, file, created) = ops.open_descriptor_stage(&root, &target)?;
            let preserved = metadata.preserve & crate::proto::flags::MODE != 0;
            (
                file,
                Some(Destination {
                    root,
                    target,
                    sparse: settings.sparse,
                    temporary,
                    identity: (created.dev(), created.ino()),
                    mode: if preserved {
                        source_meta
                            .as_ref()
                            .context("missing source permissions")?
                            .mode
                    } else {
                        mode
                    },
                    replaced: replaced.filter(|_| !preserved),
                    source_meta,
                    metadata,
                    existed,
                    kept: false,
                }),
                created,
            )
        } else {
            let PinnedPath::Leaf(leaf) = selected else {
                bail!("stream source must be one regular file");
            };
            if !leaf.metadata().is_file() {
                bail!("stream source must be one regular file");
            }
            let file = leaf.open_read()?;
            crate::inode_metadata::prepare_read(&file, settings.open_noatime);
            let original = file.metadata()?;
            if original.len() == 0
                && crate::fsops::file_system_of(&file)
                    .map_or(true, |file_system| file_system.may_understate_sizes())
            {
                crate::fsops::refuse_understated_size(&file)?;
            }
            (file, None, original)
        };
        Ok(Self {
            original,
            file,
            destination,
            registration: None,
        })
    }
    fn unchanged(&self) -> Result<()> {
        let now = self.file.metadata()?;
        anyhow::ensure!(
            now.len() == self.original.len()
                && now.mtime() == self.original.mtime()
                && now.mtime_nsec() == self.original.mtime_nsec()
                && now.ctime() == self.original.ctime()
                && now.ctime_nsec() == self.original.ctime_nsec(),
            "source file changed during descriptor copy"
        );
        Ok(())
    }
    pub(crate) fn handle(
        slot: &mut Option<Self>,
        operation: &Operation,
        descriptors: Option<&crate::descriptor_broker::DescriptorSessionSlot>,
        mut parents: Option<&mut parents::Parents>,
        ops: &mut crate::fsops::FsOps,
        check_cancelled: impl Fn() -> Result<()>,
        local_outcome: Option<&mut StreamWrite>,
    ) -> Result<Response> {
        let result = (|| match operation {
            Operation::Batch { .. } | Operation::Abort(_) => {
                bail!("unexpected nested stream operation")
            }
            Operation::Open {
                entry: _,
                dry_run,
                only_new,
                only_existing,
                path,
                write,
                follow,
                root,
                placement,
                settings,
                metadata,
                source_meta,
            } => {
                anyhow::ensure!(slot.is_none(), "descriptor stream already open");
                anyhow::ensure!(
                    (512..=64 << 20).contains(&settings.request_size),
                    "invalid stream request size"
                );
                if *write {
                    metadata.source(source_meta.clone())?;
                }
                let check_only = *dry_run || *only_new || *only_existing || metadata.skip_newer;
                let mut selected = if *write {
                    anyhow::ensure!(
                        root.is_none(),
                        "source root does not apply to a destination"
                    );
                    if let Some(id) = placement.admission.filter(|_| !*dry_run) {
                        parents
                            .as_deref_mut()
                            .context("missing stream admissions")?
                            .take(id, ops, placement)?
                    } else if placement.in_mapping {
                        let Some(selected) = parents::Parents::mapped(
                            ops,
                            path,
                            placement,
                            *follow,
                            !*dry_run && !*only_existing,
                        )?
                        else {
                            if let Some(id) = placement.admission.filter(|_| !*only_existing) {
                                parents
                                    .context("missing stream admissions")?
                                    .save_in_mapping(id, path)?;
                            }
                            return Ok(Response::DescriptorInspected {
                                skipped: *only_existing,
                                size: None,
                                metadata: None,
                            });
                        };
                        selected
                    } else {
                        resolve_destination(path, *follow, placement, !check_only)?
                    }
                } else {
                    resolve_source(path, root.as_deref(), *follow)?
                };
                let exists = !matches!(selected, PinnedPath::Missing(_));
                if *write && ((*only_new && exists) || (*only_existing && !exists)) {
                    return Ok(Response::DescriptorInspected {
                        skipped: true,
                        size: None,
                        metadata: None,
                    });
                }
                if *write && exists && metadata.if_exists == Some(crate::cli::IfExists::Error) {
                    bail!("destination already exists (--if-exists=error)");
                }
                let size = match &selected {
                    PinnedPath::Leaf(leaf) if leaf.metadata().is_file() => {
                        (!*write).then_some(leaf.metadata().len)
                    }
                    PinnedPath::Leaf(leaf) if *write && leaf.metadata().is_symlink() => None,
                    PinnedPath::Missing(_) if *write => None,
                    _ => bail!(
                        "stream {} must be a regular file{}",
                        if *write { "destination" } else { "source" },
                        if *write { " or an absent path" } else { "" }
                    ),
                };
                let file_meta = match &selected {
                    PinnedPath::Leaf(leaf) if leaf.metadata().is_file() => {
                        let m = leaf.metadata();
                        Some(crate::proto::Meta {
                            inode_metadata: None,
                            mode: m.mode & 0o7777,
                            uid: m.uid,
                            gid: m.gid,
                            mtime: m.mtime,
                            mtime_nsec: m.mtime_nsec,
                        })
                    }
                    _ => None,
                };
                let skipped = if *write {
                    metadata.newer(source_meta.clone(), file_meta.clone())
                } else {
                    *only_new
                };
                if *dry_run || skipped {
                    if *write && !skipped {
                        if let Some(outcome) = local_outcome {
                            let reason = match &selected {
                                PinnedPath::Missing(_) => "destination_missing",
                                PinnedPath::Leaf(leaf) if leaf.metadata().is_symlink() => {
                                    "type_differs"
                                }
                                _ => "content_differs",
                            };
                            *outcome = StreamWrite::Preview { reason };
                        }
                        if let Some(id) = placement.admission {
                            parents
                                .context("missing stream admissions")?
                                .save(id, selected)?;
                        }
                    }
                    return Ok(Response::DescriptorInspected {
                        skipped,
                        size,
                        metadata: (!*write).then_some(file_meta).flatten(),
                    });
                }
                // A policy check must not create directories for a skipped copy.
                // An eligible --into copy can create its missing container now.
                if *write
                    && check_only
                    && placement.name.is_some()
                    && matches!(selected, PinnedPath::Missing(_))
                {
                    selected = resolve_destination(path, *follow, placement, true)?;
                }
                let mut policy = *metadata;
                if *write && *only_new {
                    // The file can appear between inspection and publication.
                    policy.if_exists = Some(crate::cli::IfExists::Error);
                }
                let mut stream = Self::open(
                    selected,
                    *write,
                    *settings,
                    policy,
                    source_meta.clone(),
                    ops,
                )?;
                let size = (!*write).then_some(stream.original.len());
                let Some(descriptors) = descriptors else {
                    // In-process readers write directly into the same private stage.
                    *slot = Some(stream);
                    return Ok(Response::Ok);
                };
                let ticket = descriptors.register_stream(stream.file.try_clone()?, *write)?;
                stream.registration = Some(Registration {
                    slot: descriptors.clone(),
                    ticket: ticket.clone(),
                });
                let metadata = (!*write).then(|| super::metadata::from_file(&stream.original));
                *slot = Some(stream);
                Ok(Response::DescriptorOpened {
                    size,
                    ticket,
                    metadata,
                })
            }
            Operation::Finish { size, .. } => {
                let stream = slot.as_ref().context("no descriptor stream is open")?;
                anyhow::ensure!(
                    stream.file.metadata()?.len() == *size,
                    "stream completion length mismatch"
                );
                if let Some(destination) = &stream.destination {
                    // All workers, including separate logins, have finished.
                    // Reclaim gaps before same_contents reads the stage. On
                    // XFS cached zeros can hide unwritten extents from SEEK_HOLE.
                    if destination.sparse {
                        crate::sparse::finish_stream(&stream.file, *size, &check_cancelled)?;
                    }
                    let protected = matches!(
                        destination.metadata.if_exists,
                        Some(crate::cli::IfExists::ErrorIfDifferent | crate::cli::IfExists::Error)
                    );
                    if protected && destination.existed {
                        let existing = destination.root.open_regular_read(&destination.target)?;
                        anyhow::ensure!(
                            same_contents(&stream.file, &existing)?,
                            "destination contents differ (--if-exists=error-if-different)"
                        );
                        let mut kept_existing = true;
                        let base = destination
                            .source_meta
                            .clone()
                            .map(|meta| (meta, destination.metadata.preserve));
                        if let Some((meta, flags)) =
                            with_overrides(&existing, base, destination.metadata.overrides)?
                        {
                            let current = existing.metadata()?;
                            let label = std::path::PathBuf::from(std::ffi::OsStr::from_bytes(
                                &destination.target.to_bytes(),
                            ));
                            let place = crate::fsops::vouch::Place {
                                root: &destination.root,
                                relative: &destination.target,
                                label: &label,
                                preview: false,
                            };
                            use crate::fsops::keep;
                            let keeping = keep::Keeping {
                                handle: keep::Handle::Open,
                                recheck_any: false,
                                setting: None,
                            };
                            check_cancelled()?;
                            let kept = keep::keep_existing(
                                place,
                                &existing,
                                &current,
                                (&meta, flags),
                                crate::proto::TargetCondition::Any,
                                keeping,
                            )?;
                            if let keep::Keep::Replace(_) = kept {
                                // The receiver changes no metadata in place
                                // on a file it cannot vouch for: the stage,
                                // which holds the same contents, replaces
                                // that file, and only that one. Taking that
                                // file's mode, it keeps the set-ID bits its
                                // owner and group allow.
                                stream.file.sync_all()?;
                                let replaced = (flags & crate::proto::flags::MODE == 0)
                                    .then(|| crate::fsops::Replaced::from(&current));
                                crate::fsops::set_replacement_meta_file(
                                    &stream.file,
                                    &overlaid(&current, &meta, flags),
                                    crate::proto::flags::MODE | crate::proto::flags::TIMES | flags,
                                    replaced,
                                )?;
                                check_cancelled()?;
                                destination.root.replace_regular_if_same(
                                    &destination.temporary,
                                    &destination.target,
                                    (stream.original.dev(), stream.original.ino()),
                                    current.dev(),
                                    current.ino(),
                                    Some((current.ctime(), current.ctime_nsec() as u32)),
                                )?;
                                kept_existing = false;
                            }
                        }
                        if let Some(outcome) = local_outcome.filter(|_| kept_existing) {
                            *outcome = StreamWrite::Unchanged(*size);
                        }
                        slot.take();
                        return Ok(Response::Ok);
                    }
                    let base = match destination.source_meta.clone() {
                        Some(mut meta) => {
                            meta.mode = destination.mode;
                            Some((
                                meta,
                                crate::proto::flags::MODE
                                    | crate::proto::flags::TIMES
                                    | destination.metadata.preserve,
                            ))
                        }
                        None if destination.metadata.overrides.is_some() => {
                            let mut meta = super::metadata::from_file(&stream.file.metadata()?);
                            meta.mode = destination.mode;
                            Some((meta, crate::proto::flags::MODE))
                        }
                        None => None,
                    };
                    match with_overrides(&stream.file, base, destination.metadata.overrides)? {
                        Some((meta, flags)) => crate::fsops::set_replacement_meta_file(
                            &stream.file,
                            &meta,
                            flags,
                            destination.replaced(),
                        )?,
                        None => {
                            let mode = crate::fsops::with_kept_set_id(
                                &stream.file,
                                destination.mode,
                                destination.replaced(),
                            )?;
                            stream.file.set_permissions(Permissions::from_mode(mode))?;
                            crate::fsops::access_changed(&stream.file);
                        }
                    }
                    stream.file.sync_all()?;
                    #[cfg(debug_assertions)]
                    crate::fsops::test_race_barrier(
                        "SYQ_TEST_STREAM_PUBLISH_READY_FILE",
                        "SYQ_TEST_STREAM_PUBLISH_CONTINUE_FILE",
                        "a stream's publication",
                    )?;
                    check_cancelled()?;
                    if protected {
                        destination.root.publish_new_regular(
                            &destination.temporary,
                            &destination.target,
                            (stream.original.dev(), stream.original.ino()),
                        )?;
                    } else {
                        destination.root.rename_regular_if_same(
                            &destination.temporary,
                            &destination.target,
                            (stream.original.dev(), stream.original.ino()),
                        )?;
                    }
                } else {
                    stream.unchanged()?;
                }
                slot.take();
                Ok(Response::Ok)
            }
        })();
        if result.is_err() {
            slot.take();
        }
        result
    }
}

#[derive(Debug)]
pub(crate) enum StreamWrite {
    Skipped,
    Preview { reason: &'static str },
    Unchanged(u64),
    Written(u64),
}

/// Where the stage of a download is.
pub(crate) struct StagePlace {
    pub root: std::sync::Arc<Root>,
    pub target: RelativePath,
    pub stage: RelativePath,
    /// The device and inode of the stage.
    pub identity: (u64, u64),
    /// If the download fails, the stage stays for a later run.
    pub keep: std::cell::Cell<bool>,
}

/// Stream directly into a local destination using the same placement checks,
/// private stage and publication path as descriptor downloads.
pub(crate) fn write_local_stream(
    args: &crate::cli::Args,
    path: &[u8],
    placement: &StreamPlacement,
    source_meta: Option<crate::proto::Meta>,
    check_cancelled: impl Fn() -> Result<()>,
    write: impl FnOnce(&mut File, &StagePlace) -> Result<u64>,
) -> Result<StreamWrite> {
    let mut slot = None;
    let mut ops = crate::fsops::FsOps::default();
    let mut metadata = super::metadata::Policy::new(args);
    // Keep and --as-new also protect against a file arriving during the GET.
    if args.ignore_existing
        || (placement.name.is_none() && placement.existence == crate::cli::Existence::New)
    {
        metadata.if_exists = Some(crate::cli::IfExists::Error);
    }
    let open = Operation::Open {
        entry: 0,
        dry_run: args.dry_run,
        only_new: args.ignore_existing,
        only_existing: args.existing,
        path: path.into(),
        write: true,
        follow: args.native.follow_dst,
        root: None,
        placement: placement.clone(),
        settings: Settings::default(),
        metadata,
        source_meta,
    };
    // Report the same entry the preview inspected, without a second path lookup.
    let mut outcome = StreamWrite::Skipped;
    if let Response::DescriptorInspected { .. } = FileSession::handle(
        &mut slot,
        &open,
        None,
        None,
        &mut ops,
        &check_cancelled,
        Some(&mut outcome),
    )? {
        return Ok(outcome);
    }
    let stage = slot.as_mut().context("missing local download stage")?;
    // The replacement is a new file owned by this process. An existing
    // file's set-ID bits would make a downloaded program run as its owner.
    if let Some(destination) = &mut stage.destination {
        destination.mode &= !0o6000;
        destination.replaced = None;
    }
    let destination = (stage.destination.as_mut()).context("missing download destination")?;
    let place = StagePlace {
        root: destination.root.clone(),
        target: destination.target.clone(),
        stage: destination.temporary.clone(),
        identity: destination.identity,
        keep: std::cell::Cell::new(false),
    };
    let written = write(&mut stage.file, &place);
    destination.kept = written.is_err() && place.keep.get();
    let size = written?;
    let label = std::path::Path::new(std::ffi::OsStr::from_bytes(path));
    crate::fsops::check_destination_writes(&stage.file, label)?;
    outcome = StreamWrite::Written(size);
    FileSession::handle(
        &mut slot,
        &Operation::Finish { entry: 0, size },
        None,
        None,
        &mut ops,
        check_cancelled,
        Some(&mut outcome),
    )?;
    Ok(outcome)
}

/// A destination's final metadata and the flags selecting it: `base`, with
/// what a mapping entry's metadata overrides replaced. Applying it in one
/// step means no other mode comes first, which would let anyone it admits
/// open the finished file and keep reading it once the override narrows it.
fn with_overrides(
    file: &File,
    base: Option<(crate::proto::Meta, u8)>,
    overrides: Option<crate::mapping::Metadata>,
) -> Result<Option<(crate::proto::Meta, u8)>> {
    let Some(attributes) = overrides else {
        return Ok(base);
    };
    let (mut meta, flags) = match base {
        Some(base) => base,
        None => (super::metadata::from_file(&file.metadata()?), 0),
    };
    attributes.apply(&mut meta);
    Ok(Some((meta, flags | attributes.apply_flags())))
}

/// `metadata` with the parts of `meta` that `flags` selects laid over it.
fn overlaid(metadata: &Metadata, meta: &crate::proto::Meta, flags: u8) -> crate::proto::Meta {
    use crate::proto::flags;
    let mut overlaid = super::metadata::from_file(metadata);
    if flags & flags::MODE != 0 {
        overlaid.mode = meta.mode;
    }
    if flags & flags::OWNER != 0 {
        overlaid.uid = meta.uid;
    }
    if flags & flags::GROUP != 0 {
        overlaid.gid = meta.gid;
    }
    if flags & flags::TIMES != 0 {
        (overlaid.mtime, overlaid.mtime_nsec) = (meta.mtime, meta.mtime_nsec);
    }
    overlaid.inode_metadata = meta.inode_metadata.clone();
    overlaid
}

fn same_contents(left: &File, right: &File) -> Result<bool> {
    let size = left.metadata()?.len();
    if right.metadata()?.len() != size {
        return Ok(false);
    }
    let mut left_bytes = vec![0u8; 64 * 1024];
    let mut right_bytes = vec![0u8; 64 * 1024];
    let mut offset = 0;
    while offset < size {
        let n = (size - offset).min(left_bytes.len() as u64) as usize;
        left.read_exact_at(&mut left_bytes[..n], offset)?;
        right.read_exact_at(&mut right_bytes[..n], offset)?;
        if left_bytes[..n] != right_bytes[..n] {
            return Ok(false);
        }
        offset += n as u64;
    }
    Ok(true)
}

/// `file` opened again, unless it is not on a FUSE filesystem. That can say only once
/// that a write failed, to whatever closes a descriptor of the same open file
/// next. It would be another worker, or the process that passed `file` on.
fn opened_apart(file: File) -> Result<File> {
    #[cfg(target_os = "linux")]
    {
        let (_, file_system) = crate::fsops::opened_file_system(&file)?;
        // 0 is one that could not be told.
        if [crate::fsops::FUSE_SUPER_MAGIC, 0].contains(&file_system.file_system_type) {
            let name = format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&file));
            return File::options()
                .write(true)
                .open(name)
                .context("open the stream's file for a worker of its own");
        }
    }
    Ok(file)
}

/// Uses the ordinary range frames and direct payload encoding, confined to
/// the already-open file. No worker can choose a different pathname or publish.
pub(crate) struct FileWorker {
    file: File,
    write: bool,
    settings: Settings,
    /// Only the producer knows the length, and only once all input has arrived.
    #[cfg(target_os = "linux")]
    trailing: std::sync::Mutex<std::ops::Range<u64>>,
    #[cfg(target_os = "macos")]
    growth: crate::sparse::Growth,
}
impl FileWorker {
    pub(crate) fn new(file: File, write: bool, settings: Settings) -> Result<Self> {
        anyhow::ensure!(
            file.metadata()?.is_file(),
            "stream worker needs a regular file"
        );
        anyhow::ensure!(
            (512..=64 << 20).contains(&settings.request_size),
            "invalid stream request size"
        );
        Ok(Self {
            file: if write { opened_apart(file)? } else { file },
            write,
            settings,
            #[cfg(target_os = "linux")]
            trailing: Default::default(),
            #[cfg(target_os = "macos")]
            growth: Default::default(),
        })
    }
    /// Fail if the filesystem did not keep what was written, as far as closing a
    /// descriptor says so (`fsops::check_destination_writes`).
    pub(crate) fn check_writes(&self) -> Result<()> {
        if !self.write {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        if self.settings.sparse {
            // A trailing hole must count towards the length checked at
            // Finish. Never truncate another worker's later range.
            let gap = self.trailing.lock().unwrap().clone();
            if !gap.is_empty() && self.file.metadata()?.len() < gap.end {
                self.file.write_all_at(&[0], gap.end - 1)?;
                // Release the marker's block where possible. Only this
                // worker's own skipped bytes are known to be zeros.
                crate::sparse::make_hole(&self.file, gap.start, gap.end, gap.end)?;
            }
        }
        crate::fsops::check_destination_writes(&self.file, std::path::Path::new("stream"))
    }
    pub(crate) fn handle(&self, request: &crate::proto::Request) -> Result<Response> {
        use crate::proto::Request;
        match request {
            Request::ReadRange {
                path,
                source: None,
                off,
                len,
                ..
            } if !self.write && path.is_empty() && *len as usize <= self.settings.request_size => {
                let mut data = vec![0; *len as usize];
                self.file
                    .read_exact_at(&mut data, *off)
                    .context("read complete stream range")?;
                Ok(Response::Block {
                    off: *off,
                    hash: self.settings.hash(&data),
                    data: data.into(),
                })
            }
            Request::WriteRange {
                path,
                off,
                data,
                hash,
                ..
            } if self.write
                && path.is_empty()
                && !data.is_empty()
                && data.len() <= self.settings.request_size =>
            {
                anyhow::ensure!(
                    self.settings.matches(data, *hash),
                    "stream range digest mismatch"
                );
                if self.settings.sparse {
                    self.write_sparse(data, *off)?;
                } else {
                    self.file.write_all_at(data, *off)?;
                }
                Ok(Response::Ok)
            }
            Request::Shutdown => Ok(Response::Ok),
            _ => bail!("request is not valid for this stream file capability"),
        }
    }

    fn write_sparse(&self, data: &[u8], offset: u64) -> std::io::Result<()> {
        // Each range belongs to one worker, once, in a fresh stage.
        let plan = crate::sparse::plan(&self.file, data, offset, false)?;
        #[cfg(target_os = "linux")]
        {
            plan.apply(&self.file)?;
            let gap = plan.trailing_gap();
            let mut last = self.trailing.lock().unwrap();
            if last.end == offset && gap.start == offset {
                last.end = gap.end;
            } else if last.end < gap.end {
                *last = gap;
            }
        }
        #[cfg(target_os = "macos")]
        {
            // APFS can allocate a preceding hole on growth. Grow first,
            // then punch, and reclaim earlier trailing holes as we go.
            let end = offset + data.len() as u64;
            let mut writer = crate::sparse::HoleWrite::Punch.writer(&self.file);
            self.growth.write(&mut writer, offset..end, |writer| {
                writer.reach(end)?;
                writer.write_plan(&plan)
            })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{descriptor_broker::DescriptorSessionSlot, proto::Request};

    #[test]
    fn sparse_stream_of_short_zero_pieces_keeps_length_without_allocating_the_tail() {
        let temp = crate::test_support::tempdir().unwrap();
        let path = temp.path().join("stage");
        let file = File::options()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let worker = FileWorker::new(
            file.try_clone().unwrap(),
            true,
            Settings {
                sparse: true,
                ..Settings::default()
            },
        )
        .unwrap();
        let size = 64 << 10;
        for offset in (0..size).step_by(512) {
            worker.write_sparse(&[0; 512], offset).unwrap();
        }
        worker.check_writes().unwrap();
        crate::sparse::finish_stream(&file, size, || Ok(())).unwrap();
        file.sync_all().unwrap();
        drop((worker, file));
        let file = File::open(path).unwrap();
        let metadata = file.metadata().unwrap();
        assert_eq!(metadata.len(), size);
        #[cfg(target_os = "linux")]
        {
            const EXT4: u32 = libc::EXT4_SUPER_MAGIC as u32;
            if matches!(
                crate::fsops::file_system_of(&file).unwrap().magic(),
                EXT4 | syq_rooted::fs_caps::XFS_SUPER_MAGIC
            ) {
                assert_eq!(
                    crate::sparse::seek_extent(&file, 0, libc::SEEK_DATA)
                        .unwrap_err()
                        .raw_os_error(),
                    Some(libc::ENXIO)
                );
            }
        }
        assert!(
            metadata.blocks() * 512 < size / 4,
            "{} blocks",
            metadata.blocks()
        );
    }

    #[test]
    fn sparse_stream_reclaims_another_workers_trailing_hole_and_short_pieces() {
        let temp = crate::test_support::tempdir().unwrap();
        let path = temp.path().join("stage");
        let file = File::options()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let worker = || {
            FileWorker::new(
                file.try_clone().unwrap(),
                true,
                Settings {
                    sparse: true,
                    ..Settings::default()
                },
            )
            .unwrap()
        };
        let (first, second) = (worker(), worker());
        let hole = 4 << 20;
        // Model an unwritten reservation entirely inside the final file.
        #[cfg(target_os = "linux")]
        if crate::fsops::file_system_of(&file).unwrap().magic()
            == syq_rooted::fs_caps::XFS_SUPER_MAGIC
        {
            use std::os::fd::AsRawFd;
            // SAFETY: the live temporary file is writable and the range fits off_t.
            assert_eq!(
                unsafe { libc::fallocate(file.as_raw_fd(), 0, 0, (hole + (1 << 20) + 3) as i64) },
                0
            );
        }
        first.write_sparse(&vec![0; hole], 0).unwrap();
        first.check_writes().unwrap();
        // The first worker is finished before another extends the file on APFS.
        second.write_sparse(b"end", hole as u64).unwrap();
        let mut size = hole as u64 + 3;
        for _ in 0..2048 {
            second.write_sparse(&[0; 512], size).unwrap();
            size += 512;
        }
        second.check_writes().unwrap();
        assert_eq!(file.metadata().unwrap().len(), size);
        crate::sparse::finish_stream(&file, size, || Ok(())).unwrap();
        file.sync_all().unwrap();
        drop((first, second, file));
        let file = File::open(path).unwrap();
        let allocated = file.metadata().unwrap().blocks() * 512;
        assert!(allocated < size / 8, "{allocated} bytes still allocated");
        let mut contents = vec![1; size as usize];
        file.read_exact_at(&mut contents, 0).unwrap();
        assert_eq!(&contents[hole..hole + 3], b"end");
        contents[hole..hole + 3].fill(0);
        assert!(contents.iter().all(|&b| b == 0));
    }

    #[test]
    fn parallel_workers_are_confined_and_publication_waits_for_finish() {
        let temporary = crate::test_support::tempdir().unwrap();
        let target = temporary.path().join("target");
        std::fs::write(&target, b"old").unwrap();
        let descriptors = DescriptorSessionSlot::default();
        let mut slot = Session::default();
        let mut ops = crate::fsops::FsOps::new();
        let open = Operation::Open {
            entry: 1,
            dry_run: false,
            only_new: false,
            only_existing: false,
            path: target.as_os_str().as_bytes().to_vec(),
            write: true,
            follow: false,
            root: None,
            placement: StreamPlacement::default(),
            metadata: Default::default(),
            source_meta: None,
            settings: Settings {
                verify: true,
                ..Settings::default()
            },
        };
        let Response::DescriptorOpened { ticket, .. } =
            Session::handle(&mut slot, &open, &descriptors, &mut ops).unwrap()
        else {
            panic!()
        };
        let first = FileWorker::new(
            descriptors.acquire(&ticket).unwrap(),
            ticket.stream_write().unwrap(),
            Settings {
                verify: true,
                ..Settings::default()
            },
        )
        .unwrap();
        let second = FileWorker::new(
            descriptors.acquire(&ticket).unwrap(),
            true,
            Settings {
                verify: true,
                ..Settings::default()
            },
        )
        .unwrap();
        let write = |off, data: &[u8]| Request::WriteRange {
            path: Vec::new(),
            inplace: true,
            copy_id: [0; 16],
            attempt: 0,
            off,
            hash: Settings::default().algorithm.hash(data),
            data: data.to_vec().into(),
        };
        second.handle(&write(3, b"two")).unwrap();
        first.handle(&write(0, b"one")).unwrap();
        let mut wrong_path = write(0, b"bad");
        if let Request::WriteRange { path, .. } = &mut wrong_path {
            *path = b"another-file".to_vec();
        }
        assert!(first.handle(&wrong_path).is_err());
        let mut corrupt = write(0, b"bad");
        if let Request::WriteRange { hash, .. } = &mut corrupt {
            *hash = [0; 32];
        }
        assert!(first.handle(&corrupt).is_err());
        assert!(first
            .handle(&Request::DescriptorCopy(Operation::Finish {
                entry: 1,
                size: 6
            }))
            .is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"old");
        Session::handle(
            &mut slot,
            &Operation::Finish { entry: 1, size: 6 },
            &descriptors,
            &mut ops,
        )
        .unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"onetwo");
        assert!(descriptors.acquire(&ticket).is_err());
        assert!(slot.entries.is_empty());
        // Bad lengths and abandoned sessions preserve the already-published file.
        Session::handle(&mut slot, &open, &descriptors, &mut ops).unwrap();
        assert!(Session::handle(
            &mut slot,
            &Operation::Finish { entry: 1, size: 1 },
            &descriptors,
            &mut ops,
        )
        .is_err());
        Session::handle(&mut slot, &open, &descriptors, &mut ops).unwrap();
        drop(slot);
        assert_eq!(std::fs::read_dir(temporary.path()).unwrap().count(), 1);
        assert_eq!(std::fs::read(&target).unwrap(), b"onetwo");
    }

    #[test]
    fn a_destination_stage_has_a_partial_name_and_goes_with_its_session() {
        // `clean-partials` and the interrupt sweep know a stage by its
        // partial name.
        let temporary = crate::test_support::tempdir().unwrap();
        let target = temporary.path().join("target");
        let descriptors = DescriptorSessionSlot::default();
        let mut ops = crate::fsops::FsOps::new();
        let mut slot = Session::default();
        let open = Operation::Open {
            entry: 1,
            dry_run: false,
            only_new: false,
            only_existing: false,
            path: target.as_os_str().as_bytes().to_vec(),
            write: true,
            follow: false,
            root: None,
            placement: StreamPlacement::default(),
            metadata: Default::default(),
            source_meta: None,
            settings: Settings::default(),
        };
        Session::handle(&mut slot, &open, &descriptors, &mut ops).unwrap();
        let names = || {
            std::fs::read_dir(temporary.path())
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect::<Vec<_>>()
        };
        let staged = names();
        assert_eq!(staged.len(), 1, "{staged:?}");
        assert!(crate::fsops::is_partial_name(&staged[0]), "{staged:?}");
        assert!(staged[0].as_bytes().starts_with(b".target.syq-tmp."));
        drop(slot);
        assert!(names().is_empty());
    }

    #[test]
    fn a_metadata_override_is_the_first_mode_the_finished_file_gets() {
        // A mapping entry's metadata replaces the mode the destination would
        // otherwise get. The finished file must take it at once: a default
        // or source mode on the way lets anyone it admits open the file and
        // keep reading it after the override narrows it.
        let mut exposed = Vec::new();
        for case in ["callback source", "file source", "existing destination"] {
            let temporary = crate::test_support::tempdir().unwrap();
            let target = temporary.path().join("target");
            let existing = case == "existing destination";
            if existing {
                std::fs::write(&target, b"private").unwrap();
                std::fs::set_permissions(&target, Permissions::from_mode(0o600)).unwrap();
            }
            let source_meta = (case != "callback source").then_some(crate::proto::Meta {
                inode_metadata: None,
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: 0,
                mtime_nsec: 0,
            });
            let metadata = super::super::metadata::Policy {
                preserve: if existing {
                    crate::proto::flags::MODE
                } else {
                    0
                },
                if_exists: existing.then_some(crate::cli::IfExists::ErrorIfDifferent),
                overrides: Some(crate::mapping::Metadata {
                    mode: Some(0o640),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let descriptors = DescriptorSessionSlot::default();
            let mut slot = Session::default();
            let mut ops = crate::fsops::FsOps::new();
            let Response::DescriptorOpened { ticket, .. } = Session::handle(
                &mut slot,
                &Operation::Open {
                    entry: 1,
                    dry_run: false,
                    only_new: false,
                    only_existing: false,
                    path: target.as_os_str().as_bytes().to_vec(),
                    write: true,
                    follow: false,
                    root: None,
                    placement: StreamPlacement::default(),
                    settings: Settings::default(),
                    metadata,
                    source_meta,
                },
                &descriptors,
                &mut ops,
            )
            .unwrap() else {
                panic!()
            };
            let worker = FileWorker::new(
                descriptors.acquire(&ticket).unwrap(),
                ticket.stream_write().unwrap(),
                Settings::default(),
            )
            .unwrap();
            worker
                .handle(&Request::WriteRange {
                    path: Vec::new(),
                    inplace: true,
                    copy_id: [0; 16],
                    attempt: 0,
                    off: 0,
                    hash: [0; 32],
                    data: b"private".to_vec().into(),
                })
                .unwrap();
            let modes = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
            let observed = modes.clone();
            crate::fsops::ACCESS_CHANGED.set(Some(Box::new(move |file: &File| {
                observed
                    .borrow_mut()
                    .push(file.metadata().unwrap().mode() & 0o7777);
            })));
            let finished = Session::handle(
                &mut slot,
                &Operation::Finish { entry: 1, size: 7 },
                &descriptors,
                &mut ops,
            );
            crate::fsops::ACCESS_CHANGED.set(None);
            finished.unwrap();
            assert_eq!(std::fs::read(&target).unwrap(), b"private", "{case}");
            assert_eq!(
                std::fs::metadata(&target).unwrap().mode() & 0o7777,
                0o640,
                "{case}"
            );
            let modes = modes.borrow();
            assert!(!modes.is_empty(), "{case}");
            if modes.iter().any(|&mode| mode != 0o640) {
                let modes = modes.iter().map(|mode| format!("{mode:o}"));
                exposed.push(format!("{case}: {:?}", modes.collect::<Vec<_>>()));
            }
        }
        assert!(
            exposed.is_empty(),
            "the file took other modes on the way: {exposed:?}"
        );
    }

    #[test]
    fn source_ticket_cannot_write_and_changed_source_fails_finish() {
        let temporary = crate::test_support::tempdir().unwrap();
        let target = temporary.path().join("source");
        std::fs::write(&target, b"old").unwrap();
        let descriptors = DescriptorSessionSlot::default();
        let mut slot = Session::default();
        let mut ops = crate::fsops::FsOps::new();
        let Response::DescriptorOpened { size, ticket, .. } = Session::handle(
            &mut slot,
            &Operation::Open {
                entry: 1,
                dry_run: false,
                only_new: false,
                only_existing: false,
                path: target.as_os_str().as_bytes().to_vec(),
                write: false,
                follow: false,
                root: None,
                placement: StreamPlacement::default(),
                settings: Settings::default(),
                metadata: Default::default(),
                source_meta: None,
            },
            &descriptors,
            &mut ops,
        )
        .unwrap() else {
            panic!()
        };
        assert_eq!(size, Some(3));
        let worker = FileWorker::new(
            descriptors.acquire(&ticket).unwrap(),
            ticket.stream_write().unwrap(),
            Settings::default(),
        )
        .unwrap();
        assert!(worker
            .handle(&Request::WriteRange {
                path: Vec::new(),
                inplace: true,
                copy_id: [0; 16],
                attempt: 0,
                off: 0,
                hash: [0; 32],
                data: b"bad".to_vec().into()
            })
            .is_err());
        std::fs::write(target, b"changed").unwrap();
        assert!(Session::handle(
            &mut slot,
            &Operation::Finish { entry: 1, size: 3 },
            &descriptors,
            &mut ops,
        )
        .is_err());
    }
}
