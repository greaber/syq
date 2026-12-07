//! Modes the receiver chooses. Without permission preservation a sender
//! proposes its source mode with `flags::RECEIVER_MODE`, and the receiver
//! applies the no-`-p` rule itself, as every receiver does: a file published
//! over a regular file takes that file's mode, a new object gets the
//! proposal's permission bits limited by the receiver's umask (or, for
//! `syq rsync`, by its directory's default ACL), and an existing object keeps
//! its mode.
//! A proposal is never applied as it stands: the metadata steps apply only
//! `flags::MODE`, so a `RECEIVER_MODE` left unresolved keeps the mode.
//! What the sender's scan found at a file's path (`ScannedDestination`)
//! spares the receiver a lookup; a command-restricted receiver's authority
//! discards it, and the receiver looks.
//! A file that takes the mode of the file it replaces keeps that file's
//! setuid bit only with its owner, and its setgid bit only with its group,
//! as changing a file's owner or group clears them (`Replaced`).

use super::*;
use crate::proto::ScannedDestination;
use crate::rooted::{HeldParent, RootMetadata};
use std::borrow::Cow;

/// The mode, owner and group of a regular file a copy replaces, read in one
/// stat, so that its set-ID bits are judged with the owner and group it had
/// while it had them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Replaced {
    pub(crate) mode: u32,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
}

impl From<&RootMetadata> for Replaced {
    fn from(metadata: &RootMetadata) -> Self {
        Self {
            mode: metadata.mode,
            uid: metadata.uid,
            gid: metadata.gid,
        }
    }
}

impl From<&fs::Metadata> for Replaced {
    fn from(metadata: &fs::Metadata) -> Self {
        Self {
            mode: metadata.mode(),
            uid: metadata.uid(),
            gid: metadata.gid(),
        }
    }
}

impl Replaced {
    /// The mode a replacement that ends with `owner` and `group` takes from
    /// this file when the receiver chooses its mode: this file's mode, with
    /// its setuid bit only if the replacement has its owner and its setgid
    /// bit only if it has its group. An owner or group not known (`None`)
    /// counts as another.
    pub(crate) fn inherited_mode(self, owner: Option<u32>, group: Option<u32>) -> u32 {
        let mut mode = self.mode & 0o7777;
        if owner != Some(self.uid) {
            mode &= !0o4000;
        }
        if group != Some(self.gid) {
            mode &= !0o2000;
        }
        mode
    }
}

/// The owner and group a file created with the owner and group `created`,
/// on a filesystem that reports owners faithfully, ends with once the
/// metadata step gives it `meta`'s under `flags` (`apply_owner_if_changed`),
/// where that is certain; `None` where it is not. Root, or a required
/// change, gives it `meta`'s owner or fails. A group change the filesystem
/// refuses leaves the file in the group it was created in without failing,
/// unless the change is required; there root's is not refused.
fn final_owner(
    created: (Option<u32>, Option<u32>),
    meta: &Meta,
    flags: u8,
    superuser: bool,
) -> (Option<u32>, Option<u32>) {
    let owner = if flags & flags::OWNER != 0 && (superuser || flags & flags::REQUIRE_OWNER != 0) {
        Some(meta.uid)
    } else {
        created.0
    };
    let group = if flags & flags::GROUP == 0 {
        created.1
    } else if created.1 == Some(meta.gid) || flags & flags::REQUIRE_GROUP != 0 || superuser {
        Some(meta.gid)
    } else {
        None
    };
    (owner, group)
}

/// The mode `stage`, a file this process created to replace `replaced`,
/// takes from it when the receiver chooses its mode and the metadata step
/// gives it `meta`'s owner and group under `flags`
/// (`Replaced::inherited_mode`). Only a filesystem that reports owners
/// faithfully shows whether the two have the same owner and group: NFS
/// that squashes users or cannot map their names shows other accounts'
/// files with one owner. Elsewhere the set-ID bits go.
pub(crate) fn staged_inherited_mode(
    stage: &File,
    replaced: Replaced,
    meta: &Meta,
    flags: u8,
) -> u32 {
    if replaced.mode & 0o6000 == 0 {
        return replaced.mode & 0o7777;
    }
    match stage.metadata() {
        Ok(created) if reports_owners_faithfully(stage) => {
            let created = (Some(created.uid()), Some(created.gid()));
            let (owner, group) = final_owner(created, meta, flags, is_superuser());
            replaced.inherited_mode(owner, group)
        }
        _ => replaced.mode & 0o1777,
    }
}

/// The owner and group a file this process creates in `parent` starts
/// with, where known; None for both on a filesystem that does not report
/// owners faithfully (see `staged_inherited_mode`). The owner is the
/// account it runs as. The group is a setgid `parent`'s, or else the
/// platform's: `parent`'s on macOS, and on Linux this process's group, or
/// `parent`'s on a filesystem mounted with BSD group semantics, so known
/// only where the two agree.
fn creation_owner(parent: &File) -> Option<(Option<u32>, Option<u32>)> {
    let metadata = parent.metadata().ok()?;
    if !reports_owners_faithfully(parent) {
        return None;
    }
    let owner = crate::rooted::created_owner(parent, metadata.dev());
    let group = if metadata.mode() & 0o2000 != 0 || cfg!(not(target_os = "linux")) {
        Some(metadata.gid())
    } else {
        let group = unsafe { libc::getegid() };
        (metadata.gid() == group).then_some(group)
    };
    Some((owner, group))
}

/// `mode`, taken from the regular file at `target`, with only the set-ID
/// bits a file published there with `meta`'s owner and group under `flags`
/// keeps (`Replaced::inherited_mode`), judged from `replaced`, that file as
/// the stat that gave `mode` found it, or else from a stat now. A bit that
/// stat does not show goes too, as do both where the file is no longer a
/// regular file or the new file's owner and group cannot be learned
/// (`creation_owner`).
fn kept_set_id(
    target: &RootedTarget,
    mode: u32,
    replaced: Option<RootMetadata>,
    meta: &Meta,
    flags: u8,
) -> u32 {
    if mode & 0o6000 == 0 {
        return mode;
    }
    let kept = (|| {
        let replaced = match replaced {
            Some(replaced) => replaced,
            None => target.root.metadata_optional(&target.relative).ok()??,
        };
        if !replaced.is_file() {
            return None;
        }
        let parent = target.root.parent_directory(&target.relative).ok()?;
        let created = creation_owner(&parent)?;
        let (owner, group) = final_owner(created, meta, flags, is_superuser());
        Some(Replaced::from(&replaced).inherited_mode(owner, group))
    })();
    mode & !(0o6000 & !kept.unwrap_or(0))
}

/// Directories this connection created with more access than their mode
/// (private, or with the owner access to fill them), with the modes they
/// were created with, which a later receiver-chosen mode gives the mode
/// creating them would have given them, and directories it widened, with
/// the modes to restore. Directory creation, widening and their final
/// metadata all travel on the connection that plans them.
#[derive(Default)]
pub(super) struct ReceiverDirectories {
    created: Mutex<HashMap<(u64, u64), u32>>,
    widened: Mutex<HashMap<(u64, u64), u32>>,
}

/// Directories created private that a connection remembers. A planner asks
/// for a mode only for the destination root, which it creates before
/// anything in it, so the first few cover it; one not remembered keeps its
/// mode, and a tree of private directories costs no memory per directory.
/// Directories to narrow are all remembered, until they are narrowed.
const REMEMBERED_PRIVATE_DIRECTORIES: usize = 1024;

impl ReceiverDirectories {
    /// Remember a directory this connection created: one to narrow once it
    /// is filled, or one created private.
    pub(super) fn created(&self, identity: (u64, u64), mode: u32, narrowing: bool) {
        let mut created = self.created.lock().unwrap();
        if narrowing || created.len() < REMEMBERED_PRIVATE_DIRECTORIES {
            created.insert(identity, mode);
        }
    }

    /// A directory widened twice, for more permission, keeps the mode it
    /// had before the first.
    pub(super) fn widened(&self, identity: (u64, u64), mode: u32) {
        self.widened.lock().unwrap().entry(identity).or_insert(mode);
    }

    pub(super) fn has_widened(&self) -> bool {
        !self.widened.lock().unwrap().is_empty()
    }

    /// A removed directory's identity can come back for a new directory, which
    /// must not take the mode saved when the old one was widened.
    pub(super) fn forget_widened(&self, identity: (u64, u64)) {
        self.widened.lock().unwrap().remove(&identity);
    }

    /// `op` with its receiver-chosen mode resolved. Only a directory this
    /// connection widened, or created private, takes a mode; anything else
    /// keeps its own.
    pub(super) fn resolve_op<'a>(
        &self,
        op: &'a Op,
        scope: apply::DestinationScope<'_>,
    ) -> Cow<'a, Op> {
        match op {
            Op::SetFileMetaIfSame { flags, .. } if flags & flags::RECEIVER_MODE != 0 => {
                let mut op = op.clone();
                if let Op::SetFileMetaIfSame { flags, .. } = &mut op {
                    *flags &= !flags::RECEIVER_MODE;
                }
                Cow::Owned(op)
            }
            Op::SetMeta {
                path,
                meta,
                flags,
                condition,
                directory,
            } if flags & flags::RECEIVER_MODE != 0 => {
                let mut meta = meta.clone();
                let mut flags = flags & !flags::RECEIVER_MODE;
                let mut condition = *condition;
                // A failed decision keeps the mode; the operation itself
                // reports what is wrong with its path.
                let target = scope.target(path);
                if let Ok(Some((mode, identity))) =
                    target.and_then(|target| self.directory_mode(&target, meta.mode))
                {
                    let matched = match condition {
                        TargetCondition::Any => true,
                        TargetCondition::Matches { dev, ino }
                        | TargetCondition::MatchesFingerprint { dev, ino, .. } => {
                            (dev, ino) == identity
                        }
                        TargetCondition::Absent => false,
                    };
                    if matched {
                        meta.mode = mode;
                        flags |= flags::MODE;
                        if condition == TargetCondition::Any {
                            condition = TargetCondition::Matches {
                                dev: identity.0,
                                ino: identity.1,
                            };
                        }
                    }
                }
                Cow::Owned(Op::SetMeta {
                    path: path.clone(),
                    meta,
                    flags,
                    condition,
                    directory: *directory,
                })
            }
            _ => Cow::Borrowed(op),
        }
    }

    /// The mode for the directory at `target` this connection widened (the
    /// mode it had) or created (the mode creating it with `proposed` would
    /// have given it), with its identity. A directory it created keeps a
    /// setgid bit while it has one, and gets back the one it inherited at
    /// creation when `proposed` has that bit, as its final metadata asks
    /// after a group change that cleared it. A proposal without owner access
    /// is a directory's last: it is forgotten then.
    fn directory_mode(
        &self,
        target: &RootedTarget,
        proposed: u32,
    ) -> Result<Option<(u32, (u64, u64))>> {
        let Some(metadata) = target.root.metadata_optional(&target.relative)? else {
            return Ok(None);
        };
        if !metadata.is_dir() {
            return Ok(None);
        }
        let identity = (metadata.dev, metadata.ino);
        if let Some(mode) = self.widened.lock().unwrap().remove(&identity) {
            return Ok(Some((mode, identity)));
        }
        let created = {
            let mut created = self.created.lock().unwrap();
            if proposed & 0o700 != 0o700 {
                created.remove(&identity)
            } else {
                created.get(&identity).copied()
            }
        };
        let Some(created) = created else {
            return Ok(None);
        };
        let directory = target.root.open_metadata(&target.relative)?;
        let opened = directory.metadata()?;
        if !opened.is_dir() || (opened.dev(), opened.ino()) != identity {
            return Ok(None);
        }
        let mode = apply::created_directory_mode(&directory, proposed, opened.mode())?;
        Ok(Some((mode | (proposed & created & 0o2000), identity)))
    }
}

impl FsOps {
    /// The mode creating a file at `target` from `proposed` gives it: the
    /// proposal's permission bits limited by its directory's default ACL if
    /// it has one, or else by the umask. Each directory's ACL is read once
    /// per connection.
    pub(super) fn new_file_mode(&self, target: &RootedTarget, proposed: u32) -> Result<u32> {
        let (parents, _) = target.relative.leaf()?;
        let identity = target.root.identity();
        let key = (identity.dev, identity.ino, parents.to_vec());
        let cached = self.creation_permissions.lock().unwrap().get(&key).copied();
        let permitted = match cached {
            Some(permitted) => permitted,
            None => {
                let permitted = target.root.creation_permissions(&target.relative)?;
                let mut cache = self.creation_permissions.lock().unwrap();
                if cache.len() >= CREATION_PERMISSION_DIRECTORIES {
                    cache.clear();
                }
                cache.insert(key, permitted);
                permitted
            }
        };
        Ok(proposed & permitted & 0o777)
    }

    /// Decide `flags` and `meta` for publishing a file at `target`, where
    /// the sender's scan found `scanned`: a new file gets the mode creating
    /// it gives, a replacement keeps the mode of the file it replaces, with
    /// its set-ID bits only where it keeps that file's owner and group
    /// (`kept_set_id`), and with nothing known the receiver looks (`held`
    /// keeps the last directory it looked in open for the next name).
    pub(super) fn resolve_publication(
        &self,
        target: &RootedTarget,
        meta: &mut Meta,
        flags: &mut u8,
        held: &mut Option<HeldParent>,
        scanned: ScannedDestination,
    ) -> Result<()> {
        if *flags & flags::RECEIVER_MODE == 0 {
            return Ok(());
        }
        let (mode, replaced) = match scanned {
            ScannedDestination::Unknown => {
                target
                    .root
                    .receiver_file_mode(&target.relative, meta.mode, held)?
            }
            ScannedDestination::Absent => (self.new_file_mode(target, meta.mode)?, None),
            ScannedDestination::File(mode) => (mode & 0o7777, None),
        };
        meta.mode = kept_set_id(target, mode, replaced, meta, *flags);
        *flags = (*flags & !flags::RECEIVER_MODE) | flags::MODE;
        Ok(())
    }

    /// The metadata and flags for finalizing a file written in place, when
    /// the receiver chooses its mode: the copy created it, so it gets the
    /// mode creating it would have given it, without the owner access its
    /// other writers needed. `None` leaves the metadata as it is.
    pub(super) fn inplace_final_mode(
        &self,
        target: &RootedTarget,
        meta: &Meta,
        flags: u8,
    ) -> Result<Option<(Meta, u8)>> {
        if flags & flags::RECEIVER_MODE == 0 {
            return Ok(None);
        }
        let mode = self.new_file_mode(target, meta.mode)?;
        Ok(Some((
            Meta {
                mode: mode & 0o7777,
                ..meta.clone()
            },
            (flags & !flags::RECEIVER_MODE) | flags::MODE,
        )))
    }

    /// The mode `Prepare` creates its file in: an `--inplace` file in the
    /// publication's mode, as creating it limits a receiver-chosen one, or
    /// owner-only while its ACL is to come; a sidecar in its staged mode,
    /// from the mode publication will give it, with `scanned` what the
    /// sender's scan found at `path`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn creation_mode(
        &mut self,
        path: &[u8],
        inplace: bool,
        mode: u32,
        mut flags: u8,
        acl: bool,
        scanned: ScannedDestination,
    ) -> Result<u32> {
        if inplace {
            // Whether a group change keeps a new file owner-only is decided
            // when Prepare creates one (`inplace_group_mode`).
            return Ok(inplace_creation_mode(mode, flags, acl));
        }
        if flags & flags::RECEIVER_MODE == 0 {
            return Ok(staged_mode(mode, flags, acl));
        }
        // What the scan found spares the lookup; a new file's mode depends
        // on its directory's default ACL, read once per directory.
        let final_mode = match scanned {
            ScannedDestination::File(found) => found & 0o7777,
            _ => {
                let target = self.destination_mutation_target(path)?;
                let mut meta = Meta {
                    mode,
                    uid: 0,
                    gid: 0,
                    mtime: 0,
                    mtime_nsec: 0,
                    inode_metadata: None,
                };
                self.resolve_publication(&target, &mut meta, &mut flags, &mut None, scanned)?;
                meta.mode
            }
        };
        flags = (flags & !flags::RECEIVER_MODE) | flags::MODE;
        Ok(staged_mode(final_mode, flags, acl))
    }
}

/// Directories whose default ACL a connection remembers before it starts
/// over.
pub(super) const CREATION_PERMISSION_DIRECTORIES: usize = 4096;

/// The permission bits each directory's default ACL lets new files have, by
/// root identity and directory.
pub(super) type CreationPermissions = HashMap<(u64, u64, Vec<u8>), u32>;

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: u32 = 1000;
    const GROUP: u32 = 100;

    fn replaced(mode: u32) -> Replaced {
        Replaced {
            mode,
            uid: OWNER,
            gid: GROUP,
        }
    }

    #[test]
    fn a_replacement_keeps_each_set_id_bit_only_with_its_owner_or_group() {
        for (owner, group, mode) in [
            (Some(OWNER), Some(GROUP), 0o6755),
            (Some(OWNER + 1), Some(GROUP), 0o2755),
            (Some(OWNER), Some(GROUP + 1), 0o4755),
            (Some(OWNER + 1), Some(GROUP + 1), 0o0755),
            // An owner or group that cannot be learned counts as another.
            (None, Some(GROUP), 0o2755),
            (Some(OWNER), None, 0o4755),
            (None, None, 0o0755),
        ] {
            assert_eq!(
                replaced(0o6755).inherited_mode(owner, group),
                mode,
                "{owner:?} {group:?}"
            );
        }
        // The sticky bit and the permission bits stay whoever owns the
        // replacement.
        assert_eq!(replaced(0o7755).inherited_mode(None, None), 0o1755);
        assert_eq!(replaced(0o1755).inherited_mode(None, None), 0o1755);
        assert_eq!(
            replaced(0o100640).inherited_mode(Some(OWNER), Some(GROUP)),
            0o640
        );
    }

    #[test]
    fn the_final_owner_is_known_only_where_a_change_cannot_fail_quietly() {
        let meta = Meta {
            uid: OWNER + 1,
            gid: GROUP + 1,
            ..Meta::default()
        };
        let created = (Some(OWNER), Some(GROUP));
        let changed_owner = (Some(OWNER + 1), Some(GROUP));
        let changed_group = (Some(OWNER), Some(GROUP + 1));
        for (flags, superuser, expected) in [
            // Nothing changes: the file keeps what it was created with.
            (0, false, created),
            (0, true, created),
            // Only root, or a required change, changes the owner; either
            // fails the file if it cannot.
            (flags::OWNER, false, created),
            (flags::OWNER, true, changed_owner),
            (flags::OWNER | flags::REQUIRE_OWNER, false, changed_owner),
            // A group change the filesystem refuses is quiet unless it is
            // required; root's is not refused.
            (flags::GROUP, false, (Some(OWNER), None)),
            (flags::GROUP | flags::REQUIRE_GROUP, false, changed_group),
            (flags::GROUP, true, changed_group),
        ] {
            assert_eq!(
                final_owner(created, &meta, flags, superuser),
                expected,
                "{flags:#b} {superuser}"
            );
        }
        // A file already in the group needs no change.
        assert_eq!(
            final_owner((Some(OWNER), Some(GROUP + 1)), &meta, flags::GROUP, false),
            changed_group
        );
        assert_eq!(final_owner((None, None), &meta, 0, true), (None, None));
    }

    #[test]
    fn a_stage_keeps_set_id_bits_only_where_its_filesystem_shows_its_owner() {
        let directory = crate::test_support::tempdir().unwrap();
        let stage = File::create(directory.path().join("stage")).unwrap();
        let created = stage.metadata().unwrap();
        let ours = Replaced {
            mode: 0o6755,
            uid: created.uid(),
            gid: created.gid(),
        };
        let unchanged = Meta::default();
        let inherited = |replaced| staged_inherited_mode(&stage, replaced, &unchanged, 0);
        if reports_owners_faithfully(&stage) {
            assert_eq!(inherited(ours), 0o6755);
            let others = Replaced {
                uid: ours.uid.wrapping_add(1),
                ..ours
            };
            assert_eq!(inherited(others), 0o2755);
            let other_group = Replaced {
                gid: ours.gid.wrapping_add(1),
                ..ours
            };
            assert_eq!(inherited(other_group), 0o4755);
        }
        // A file without set-ID bits keeps its mode without a lookup.
        assert_eq!(
            inherited(Replaced {
                mode: 0o1640,
                ..ours
            }),
            0o1640
        );
        let _distrusted = crate::fsops::distrust_owners_for_test();
        assert_eq!(inherited(ours), 0o755);
    }
}
