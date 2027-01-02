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
//! setuid bit only with its owner, and its setgid bit only with its group.
//! The mode the receiver resolves has neither; the metadata step adds back
//! those the new file's owner and group allow once they are final
//! (`with_kept_set_id`).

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

/// How a user namespace's unmapped-account overflow ID is known for one axis
/// (owner or group).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
enum UnmappedId {
    /// Outside a non-identity user namespace: no ID is synthetic.
    None,
    /// Inside a non-identity user namespace with a known kernel overflow ID
    /// (`/proc/sys/kernel/overflowuid` or `overflowgid`).
    Id(u32),
    /// Inside a non-identity user namespace, but the kernel overflow ID could
    /// not be read: fail closed and treat no owner/group as matching.
    Unknown,
}

impl UnmappedId {
    fn permits(self, actual: u32) -> bool {
        match self {
            Self::None => true,
            Self::Id(overflow) => actual != overflow,
            Self::Unknown => false,
        }
    }
}

impl Replaced {
    /// The set-ID bits of this file that a replacement owned by `owner` and
    /// `group` keeps: setuid only with this file's owner, and setgid only
    /// with its group. The owner and group a user namespace shows for every
    /// account it does not map (`unmapped`) match no one's, and an unreadable
    /// overflow ID fails closed.
    fn kept_set_id(self, owner: u32, group: u32, unmapped: (UnmappedId, UnmappedId)) -> u32 {
        let (unmapped_owner, unmapped_group) = unmapped;
        let mut kept = 0;
        if owner == self.uid && unmapped_owner.permits(owner) {
            kept |= self.mode & 0o4000;
        }
        if group == self.gid && unmapped_group.permits(group) {
            kept |= self.mode & 0o2000;
        }
        kept
    }
}

/// `mode` as it is for `file`, a file that takes the mode of `replaced`
/// (`FsOps::resolve_publication`) and whose owner and group are final:
/// with only the set-ID bits of `replaced` that the owner and group `file`
/// now shows allow (`Replaced::kept_set_id`). Only a filesystem that
/// reports owners reliably (`reports_owners_for_set_id`) shows whether the
/// two have the same owner and group: NFS that squashes users or cannot map
/// their names, or macOS volumes set to ignore ownership, show other
/// accounts' files with one owner. Elsewhere both bits go. Without set-ID
/// bits to keep, `mode` is returned as it is, without a lookup.
pub(crate) fn with_kept_set_id(
    file: &File,
    mode: u32,
    replaced: Option<Replaced>,
) -> io::Result<u32> {
    let Some(replaced) = replaced.filter(|replaced| replaced.mode & 0o6000 != 0) else {
        return Ok(mode);
    };
    let mode = mode & 0o1777;
    if !reports_owners_for_set_id(file) {
        return Ok(mode);
    }
    let now = file.metadata()?;
    Ok(mode | replaced.kept_set_id(now.uid(), now.gid(), unmapped_ids()))
}

/// Populate the cached user-namespace overflow-ID mapping before a Linux
/// Landlock sandbox blocks `/proc/self/{uid,gid}_map` and
/// `/proc/sys/kernel/overflow{uid,gid}`. Genuinely unreadable files still
/// cache `UnmappedId::Unknown` and fail closed.
#[cfg(target_os = "linux")]
pub(crate) fn warm_unmapped_ids() {
    let _ = unmapped_ids();
}

/// Whether every group is one of its own here (`unmapped_ids`).
pub(super) fn maps_all_groups() -> bool {
    unmapped_ids().1 == UnmappedId::None
}

/// Inside a Linux user namespace that does not map every account, the
/// owner and group `stat` shows for accounts it does not map
/// (`/proc/sys/kernel/overflowuid` and `overflowgid`); `UnmappedId::None`
/// elsewhere, where they are accounts of their own, and `UnmappedId::Unknown`
/// when the sysctl cannot be read (failing closed).
fn unmapped_ids() -> (UnmappedId, UnmappedId) {
    #[cfg(target_os = "linux")]
    {
        static IDS: std::sync::OnceLock<(UnmappedId, UnmappedId)> = std::sync::OnceLock::new();
        *IDS.get_or_init(|| {
            let read = |name: &str| fs::read_to_string(format!("/proc/{name}")).ok();
            let maps_all = |name| {
                read(name).is_some_and(|map| map.split_whitespace().eq(["0", "0", "4294967295"]))
            };
            let axis = |map_name, overflow_name| {
                if maps_all(map_name) {
                    return UnmappedId::None;
                }
                match read(overflow_name).and_then(|id| id.trim().parse().ok()) {
                    Some(id) => UnmappedId::Id(id),
                    None => UnmappedId::Unknown,
                }
            };
            (
                axis("self/uid_map", "sys/kernel/overflowuid"),
                axis("self/gid_map", "sys/kernel/overflowgid"),
            )
        })
    }
    #[cfg(not(target_os = "linux"))]
    (UnmappedId::None, UnmappedId::None)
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
    /// it gives, a replacement keeps the mode of the file it replaces, and
    /// with nothing known the receiver looks (`held` keeps the last
    /// directory it looked in open for the next name). The mode has no
    /// set-ID bits: a replaced file that had any is returned, for the
    /// metadata step to add back those the new file keeps
    /// (`with_kept_set_id`).
    pub(super) fn resolve_publication(
        &self,
        target: &RootedTarget,
        meta: &mut Meta,
        flags: &mut u8,
        held: &mut Option<HeldParent>,
        scanned: ScannedDestination,
    ) -> Result<Option<Replaced>> {
        if *flags & flags::RECEIVER_MODE == 0 {
            return Ok(None);
        }
        let (mode, replaced) = match scanned {
            ScannedDestination::Absent => (self.new_file_mode(target, meta.mode)?, None),
            ScannedDestination::File(mode) if mode & 0o6000 == 0 => (mode & 0o1777, None),
            ScannedDestination::Unknown | ScannedDestination::File(_) => {
                // When the destination is unknown, or the sender's scan
                // reported set-ID bits, look up the live entry in one
                // non-following stat: lookup errors propagate, a vanished or
                // non-regular entry falls back to `creation_mode` rather than
                // stale scanned permissions, and a live regular file gives
                // its fresh mode together with its owner and group.
                let (mode, replaced) =
                    target
                        .root
                        .receiver_file_mode(&target.relative, meta.mode, held)?;
                let kept_source = replaced
                    .filter(|r| r.mode & 0o6000 != 0)
                    .map(|r| Replaced::from(&r));
                (mode & 0o1777, kept_source)
            }
        };
        meta.mode = mode;
        *flags = (*flags & !flags::RECEIVER_MODE) | flags::MODE;
        Ok(replaced)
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

    #[test]
    fn a_replacement_keeps_each_set_id_bit_only_with_its_owner_or_group() {
        let replaced = |mode: u32| Replaced {
            mode,
            uid: OWNER,
            gid: GROUP,
        };
        let none = (UnmappedId::None, UnmappedId::None);
        for (owner, group, kept) in [
            (OWNER, GROUP, 0o6000),
            (OWNER + 1, GROUP, 0o2000),
            (OWNER, GROUP + 1, 0o4000),
            (OWNER + 1, GROUP + 1, 0),
        ] {
            assert_eq!(
                replaced(0o106755).kept_set_id(owner, group, none),
                kept,
                "{owner} {group}"
            );
        }
        // Only the bits the file has are kept.
        assert_eq!(replaced(0o4755).kept_set_id(OWNER, GROUP, none), 0o4000);
        assert_eq!(replaced(0o1755).kept_set_id(OWNER, GROUP, none), 0);
        // In a user namespace, the owner and group of every account it does
        // not map are no one's: two files showing them may have different
        // ones. An unreadable overflow ID fails closed for that axis.
        let unmapped = Replaced {
            mode: 0o6755,
            uid: 65534,
            gid: 65534,
        };
        assert_eq!(unmapped.kept_set_id(65534, 65534, none), 0o6000);
        assert_eq!(
            unmapped.kept_set_id(65534, 65534, (UnmappedId::Id(65534), UnmappedId::Id(1))),
            0o2000
        );
        assert_eq!(
            unmapped.kept_set_id(65534, 65534, (UnmappedId::Id(1), UnmappedId::Id(65534))),
            0o4000
        );
        assert_eq!(
            replaced(0o6755).kept_set_id(
                OWNER,
                GROUP,
                (UnmappedId::Id(65534), UnmappedId::Id(65534))
            ),
            0o6000
        );
        assert_eq!(
            replaced(0o6755).kept_set_id(OWNER, GROUP, (UnmappedId::Unknown, UnmappedId::None)),
            0o2000
        );
        assert_eq!(
            replaced(0o6755).kept_set_id(OWNER, GROUP, (UnmappedId::None, UnmappedId::Unknown)),
            0o4000
        );
        assert_eq!(
            replaced(0o6755).kept_set_id(OWNER, GROUP, (UnmappedId::Unknown, UnmappedId::Unknown)),
            0
        );
    }

    #[test]
    fn vanished_scanned_set_id_file_uses_creation_mode_not_stale_permissions() {
        let directory = crate::test_support::tempdir().unwrap();
        let ops = FsOps::new();
        let root = Arc::new(crate::rooted::Root::open(directory.path()).unwrap());
        let target = RootedTarget {
            root,
            relative: crate::rooted::RelativePath::new(b"vanished").unwrap(),
            label: directory.path().join("vanished"),
            create_missing_parents: false,
        };
        let mut meta = Meta {
            mode: 0o600,
            ..Meta::default()
        };
        let mut flags = flags::RECEIVER_MODE;
        let replaced = ops
            .resolve_publication(
                &target,
                &mut meta,
                &mut flags,
                &mut None,
                ScannedDestination::File(0o4755),
            )
            .unwrap();
        assert_eq!(replaced, None);
        assert_eq!(flags & flags::RECEIVER_MODE, 0);
        assert_ne!(flags & flags::MODE, 0);
        // Must not keep stale 0755 from the vanished 04755 scan.
        assert_eq!(meta.mode & !0o600, 0, "unexpected mode {:o}", meta.mode);
    }

    /// This process's groups.
    fn groups() -> Vec<u32> {
        let mut groups = vec![0 as libc::gid_t; 256];
        let count = unsafe { libc::getgroups(groups.len() as libc::c_int, groups.as_mut_ptr()) };
        groups.truncate(count.max(0) as usize);
        groups.push(unsafe { libc::getegid() });
        groups
    }

    /// The set-ID bits a file keeps from the file it replaces are judged
    /// with the owner and group it has once its own are set: one in another
    /// group than it was created in, as a stage reused from an earlier
    /// attempt may be, or whose group change failed quietly, keeps the
    /// setgid bit only for the group it ends in.
    #[test]
    fn a_stage_keeps_set_id_bits_for_the_owner_and_group_it_ends_with() {
        let directory = crate::test_support::tempdir().unwrap();
        let path = directory.path().join("stage");
        let stage = File::create(&path).unwrap();
        let created = stage.metadata().unwrap();
        let ours = Replaced {
            mode: 0o106755,
            uid: created.uid(),
            gid: created.gid(),
        };
        let unchanged = Meta::default();
        let publish = |replaced: Replaced, meta: &Meta, flags: u8| {
            let meta = Meta {
                mode: replaced.mode & 0o1777,
                ..meta.clone()
            };
            set_meta_file_for_publication(&stage, &meta, flags | flags::MODE, Some(replaced))
                .unwrap();
            fs::metadata(&path).unwrap().mode() & 0o7777
        };
        // A file without set-ID bits keeps its mode without a lookup.
        let plain = Replaced {
            mode: 0o1640,
            ..ours
        };
        assert_eq!(
            with_kept_set_id(&stage, 0o1640, Some(plain)).unwrap(),
            0o1640
        );
        if reports_owners_for_set_id(&stage) {
            assert_eq!(publish(ours, &unchanged, 0), 0o6755);
            let other_owner = Replaced {
                uid: ours.uid.wrapping_add(1),
                ..ours
            };
            assert_eq!(publish(other_owner, &unchanged, 0), 0o2755);
            let other_group = Replaced {
                gid: ours.gid.wrapping_add(1),
                ..ours
            };
            assert_eq!(publish(other_group, &unchanged, 0), 0o4755);
            let groups = groups();
            if !is_superuser() {
                // A group this process is not in, which it cannot give the
                // file: the change fails quietly.
                let foreign = (1..).find(|group| !groups.contains(group)).unwrap();
                let theirs = Replaced {
                    gid: foreign,
                    ..ours
                };
                let meta = Meta {
                    gid: foreign,
                    ..Meta::default()
                };
                assert_eq!(publish(theirs, &meta, flags::GROUP), 0o4755);
                assert_eq!(fs::metadata(&path).unwrap().gid(), ours.gid);
            }
            if let Some(&group) = groups.iter().find(|group| **group != ours.gid) {
                std::os::unix::fs::fchown(&stage, None, Some(group)).unwrap();
                assert_eq!(publish(ours, &unchanged, 0), 0o4755);
                let in_group = Replaced { gid: group, ..ours };
                assert_eq!(publish(in_group, &unchanged, 0), 0o6755);
            }
        }
        let _distrusted = crate::fsops::distrust_owners_for_test();
        assert_eq!(publish(ours, &unchanged, 0), 0o755);
    }
}
