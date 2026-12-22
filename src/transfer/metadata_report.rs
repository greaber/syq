//! Reports for existing entries whose contents the copy kept. A successful
//! request can leave ownership alone. Never use these counts to decide
//! whether to send the request or how to enforce a mapping.
use super::*;

#[derive(Clone, Copy, Default)]
pub(super) struct MetadataReport {
    updated: bool,
    owner_kept: bool,
    group_kept: bool,
    pub(super) unconfirmed: bool,
}

/// Differences from the destination scan. Inode metadata is compared
/// there, so reporting a repair needs no second ACL or xattr lookup.
#[derive(Clone, Copy)]
pub(super) struct MetadataChanges {
    pub(super) flags: u8,
    pub(super) other: bool,
}

impl Opts {
    pub(super) fn file_metadata_changes(
        &self,
        path: &[u8],
        source: &impl ScannedFile,
        destination: &impl ScannedFile,
    ) -> Option<MetadataChanges> {
        let flags = self.metadata_fix_flags(path, source, destination);
        let other = self.inode_metadata_differs(path, source, destination);
        (flags != 0 || other).then_some(MetadataChanges { flags, other })
    }
}

impl MetadataChanges {
    pub(super) fn preview(self, opts: &Opts) -> MetadataReport {
        let changed = self.flags;
        let optional_owner = changed & flags::OWNER != 0 && changed & flags::REQUIRE_OWNER == 0;
        let optional_group = changed & flags::GROUP != 0 && changed & flags::REQUIRE_GROUP == 0;
        let local_root = optional_owner && !opts.dst_remote && crate::fsops::is_superuser();
        MetadataReport {
            updated: self.other || changed & !(flags::OWNER | flags::GROUP) != 0 || local_root,
            owner_kept: optional_owner && !opts.dst_remote && !local_root,
            group_kept: false,
            // A chown that includes an owner must succeed as a whole.
            unconfirmed: (optional_owner && opts.dst_remote)
                || (optional_group && !local_root && changed & flags::REQUIRE_OWNER == 0),
        }
    }

    /// The copy can already have narrowed permissions or changed a group
    /// before filling a directory. Compare the final result with its
    /// original state, ignoring transient widening and restoration.
    pub(super) fn directory(self, outcome: MetadataOutcome) -> MetadataReport {
        let requested = self.flags & (flags::MODE | flags::TIMES | flags::OWNER | flags::GROUP);
        MetadataReport::confirmed(
            MetadataOutcome {
                changed: requested & !outcome.kept,
                kept: requested & outcome.kept,
            },
            self.other,
        )
    }
}

impl MetadataReport {
    /// A known ownership refusal is useful to explain, but is not a
    /// planned change unless the receiver could apply another field.
    pub(super) fn may_change(self) -> bool {
        self.updated || self.unconfirmed
    }

    pub(super) fn confirmed(outcome: MetadataOutcome, inode_changed: bool) -> Self {
        Self {
            updated: inode_changed || outcome.changed != 0,
            owner_kept: outcome.kept & flags::OWNER != 0,
            group_kept: outcome.kept & flags::GROUP != 0,
            unconfirmed: false,
        }
    }

    pub(super) fn count(self, progress: &Progress) {
        if self.updated {
            progress.metadata_updates.fetch_add(1, Relaxed);
        }
        if self.owner_kept {
            progress.owners_kept.fetch_add(1, Relaxed);
        }
        if self.group_kept {
            progress.groups_kept.fetch_add(1, Relaxed);
        }
        if self.unconfirmed {
            progress.ownership_unconfirmed.fetch_add(1, Relaxed);
        }
    }

    pub(super) fn line(self, target: &str, kind: &str, opts: &Opts) -> String {
        let kept = match (self.owner_kept, self.group_kept) {
            (true, true) => "owner and group",
            (true, false) => "owner",
            (false, true) => "group",
            (false, false) => "",
        };
        let mut line = if self.updated {
            let mut line = if opts.dry_run {
                format!("update metadata {target} (requested {kind} metadata differs)")
            } else {
                format!("updated metadata {target}")
            };
            if !kept.is_empty() {
                line.push_str(&format!(" ({kept} kept)"));
            }
            line
        } else if !kept.is_empty() {
            let action = if opts.dry_run { "keep" } else { "kept" };
            format!("{action} existing {kept} {target}")
        } else {
            return format!("{} for {target}", ownership_status(opts));
        };
        if self.unconfirmed {
            line.push_str(&format!(" ({})", ownership_status(opts)));
        }
        line
    }

    pub(super) fn settled(self, opts: &Opts, progress: &Progress, target: impl FnOnce() -> String) {
        if !(self.updated || self.owner_kept || self.group_kept || self.unconfirmed) {
            return;
        }
        self.count(progress);
        if opts.verbose > 0 && !opts.rsync_creation {
            progress.println(&self.line(&target(), "", opts));
        }
    }
}

/// A real permission or time change and a skipped owner can affect the same
/// entry. Only the former contributes to the number of metadata updates.
pub(super) fn ownership_notes(p: &Progress, opts: &Opts, parts: &mut Vec<String>) {
    let kept = p.owners_kept.load(Relaxed);
    if kept > 0 {
        parts.push(format!(
            "owner kept on {}",
            count_label(kept, "entry", "entries")
        ));
    }
    let groups = p.groups_kept.load(Relaxed);
    if groups > 0 {
        parts.push(format!(
            "group kept on {}",
            count_label(groups, "entry", "entries")
        ));
    }
    let unknown = p.ownership_unconfirmed.load(Relaxed);
    if unknown > 0 {
        let what = ownership_status(opts);
        parts.push(format!(
            "{what} on {}",
            count_label(unknown, "entry", "entries")
        ));
    }
}

fn ownership_status(opts: &Opts) -> &'static str {
    if opts.dst_remote {
        "ownership subject to permissions"
    } else {
        "group change subject to permissions"
    }
}
