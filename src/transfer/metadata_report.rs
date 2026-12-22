//! Reports for existing entries whose contents the copy kept. A successful
//! request can leave ownership alone. Never use these counts to decide
//! whether to send the request or how to enforce a mapping.
use super::*;

#[derive(Clone, Copy, Default)]
pub(super) struct MetadataReport {
    updated: bool,
    owner_kept: bool,
    group_kept: bool,
    unconfirmed: bool,
}

impl Opts {
    pub(super) fn file_metadata_report(
        &self,
        path: &[u8],
        source: &impl ScannedFile,
        destination: &impl ScannedFile,
    ) -> Option<(u8, MetadataReport)> {
        let changed = self.metadata_fix_flags(path, source, destination);
        let inode = (changed & !(flags::OWNER | flags::GROUP) == 0)
            && self.inode_metadata_differs(path, source, destination);
        (changed != 0 || inode).then(|| {
            (
                changed,
                MetadataReport::new(changed, inode, self.dst_remote),
            )
        })
    }
}

impl MetadataReport {
    pub(super) fn confirmed(outcome: MetadataOutcome, inode_changed: bool) -> Self {
        Self {
            updated: inode_changed || outcome.changed != 0,
            owner_kept: outcome.kept & flags::OWNER != 0,
            group_kept: outcome.kept & flags::GROUP != 0,
            unconfirmed: false,
        }
    }

    /// Only changed fields belong here, before the receiver's ownership
    /// checks add the other selected fields back to the request.
    pub(super) fn new(changed: u8, other: bool, remote: bool) -> Self {
        let optional_owner = changed & flags::OWNER != 0 && changed & flags::REQUIRE_OWNER == 0;
        let optional_group = changed & flags::GROUP != 0 && changed & flags::REQUIRE_GROUP == 0;
        // apply_owner_if_changed skips an optional owner as a non-root
        // receiver. An optional group can be denied even when the operation
        // succeeds. The remote reply does not report individual fields.
        let local_root = optional_owner && !remote && crate::fsops::is_superuser();
        Self {
            updated: other || changed & !(flags::OWNER | flags::GROUP) != 0 || local_root,
            owner_kept: optional_owner && !remote && !local_root,
            group_kept: false,
            // An owner change sent to chown makes denial of that whole
            // call fatal, including a group requested alongside it.
            unconfirmed: (optional_owner && remote)
                || (optional_group && !local_root && changed & flags::REQUIRE_OWNER == 0),
        }
    }

    /// Small uploads tell us that a repair was requested, without naming
    /// the differing fields. A quick check rules out a time repair.
    pub(super) fn small_upload(
        opts: &Opts,
        progress: &Progress,
        quick: bool,
        target: impl FnOnce() -> String,
    ) {
        let flags = opts.matching_flags;
        let ownership = flags & flags::OWNERSHIP != 0;
        let other = flags & flags::MODE != 0 || (!quick && flags & flags::TIMES != 0);
        if ownership && other {
            progress.metadata_unconfirmed.fetch_add(1, Relaxed);
            if opts.verbose > 0 {
                progress.println(&format!("metadata change unconfirmed {}", target()));
            }
        } else {
            Self {
                updated: !ownership,
                unconfirmed: ownership,
                ..Self::default()
            }
            .settled(opts, progress, target);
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
    let repairs = p.metadata_unconfirmed.load(Relaxed);
    if repairs > 0 {
        parts.push(format!(
            "metadata change unconfirmed on {}",
            count_label(repairs, "entry", "entries")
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
    match (opts.dry_run, opts.dst_remote) {
        (true, true) => "ownership subject to permissions",
        (true, false) => "group change subject to permissions",
        (false, true) => "ownership unconfirmed",
        (false, false) => "group change unconfirmed",
    }
}
