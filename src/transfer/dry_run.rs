use super::*;

pub(super) struct DryRunMapping {
    pub(super) target: PathBytes,
    pub(super) semantics: &'static str,
}

/// A typed summary of final-state mutations found during a dry run. Type
/// replacements overlap the primary categories; all others are disjoint.
#[derive(Default)]
pub(super) struct DryRunChanges {
    /// The destination directory itself is outside per-entry result counts.
    pub(super) new_root: Option<String>,
    pub(super) regular_files: u64,
    pub(super) directories: std::collections::HashSet<PathBytes>,
    /// Planned directory creations in plan order, traced only after the
    /// whole scan settles: a later explicit mapping entry can upgrade a
    /// synthesized ancestor, and an already-streamed trace could not gain
    /// its `src`.
    pub(super) directory_creates: Vec<(PathBytes, &'static str)>,
    pub(super) symlinks: u64,
    pub(super) specials: u64,
    pub(super) metadata_directories: std::collections::HashMap<PathBytes, MetadataReport>,
    pub(super) type_replacements: u64,
    /// Hard-link followers a dry run would link: counted as copied files,
    /// as a real copy counts them, but summarized as metadata-only entries
    /// rather than regular files.
    pub(super) linked_files: u64,
}

impl DryRunChanges {
    fn summary(&self, deletions: u64, progress: &Progress) -> String {
        let mut categories = Vec::new();
        for (n, singular, plural) in [
            (self.regular_files, "regular file", "regular files"),
            (self.directories.len() as u64, "directory", "directories"),
            (self.symlinks, "symlink", "symlinks"),
            (self.specials, "special file", "special files"),
            (deletions, "deletion", "deletions"),
            (
                self.linked_files + progress.metadata_updates.load(Relaxed),
                "metadata-only entry",
                "metadata-only entries",
            ),
        ] {
            if n > 0 {
                categories.push(count_label(n, singular, plural));
            }
        }
        if self.type_replacements > 0 {
            categories.push(format!(
                "{} among them",
                count_label(
                    self.type_replacements,
                    "type replacement",
                    "type replacements"
                )
            ));
        }
        if let Some(root) = &self.new_root {
            categories.push(format!("create destination directory {root}"));
        }
        categories.join("; ")
    }
}

#[derive(Clone, Copy)]
pub(super) enum DeletePlan {
    Disabled,
    Planned(u64),
    Skipped(&'static str),
}

pub(super) fn count_label(n: u64, singular: &str, plural: &str) -> String {
    format!("{} {}", commas(n), if n == 1 { singular } else { plural })
}

/// A deletion limit as the user knows it: their own --max-delete, or the
/// approving machine's (`from_approver`).
pub(super) fn deletion_limit_label(limit: u64, from_approver: bool) -> String {
    if from_approver {
        format!("the approving machine's limit of {limit}")
    } else {
        format!("--max-delete {limit}")
    }
}

pub(super) fn deletion_summary(
    plan: DeletePlan,
    deleted: u64,
    max: Option<u64>,
    from_approver: bool,
) -> String {
    match plan {
        DeletePlan::Disabled => String::new(),
        DeletePlan::Planned(n) => {
            if let Some(limit) = max.filter(|limit| n > *limit) {
                format!(
                    ", {} blocked by {}, nothing deleted",
                    count_label(n, "deletion", "deletions"),
                    deletion_limit_label(limit, from_approver)
                )
            } else {
                format!(", {} deleted", commas(deleted))
            }
        }
        DeletePlan::Skipped(reason) => format!(", deletions skipped ({reason})"),
    }
}

/// A quick match can coexist with a hash comparison when the error policy
/// checks same-size files whose timestamps differ. Count the checks made.
pub(super) fn match_basis(opts: &Opts, progress: &Progress, matched: u64) -> String {
    let quick_check = if opts.size_only {
        "size only"
    } else {
        "size and modification time"
    };
    let hashes = progress.hash_matches.load(Relaxed);
    let linked = progress.linked_matches.load(Relaxed);
    let mut checks = Vec::new();
    for (count, check) in [
        (matched - hashes - linked, quick_check),
        (hashes, "hash"),
        (linked, "hard link"),
    ] {
        if count == matched {
            return format!("by {check}");
        }
        if count > 0 {
            checks.push(format!("{} by {check}", commas(count)));
        }
    }
    format!("({})", checks.join(", "))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn print_dry_run_summary(
    srcs: &[Location],
    dst: &Location,
    mappings: &[DryRunMapping],
    src_ep: &Endpoint,
    dst_ep: &Endpoint,
    args: &Args,
    opts: &Opts,
    progress: &Progress,
    deletes: DeletePlan,
    changes: &DryRunChanges,
    capacity: Option<FreshCapacityAssessment>,
) {
    crate::output::human_stdout!("syq: dry-run summary");
    for (source, mapping) in srcs.iter().zip(mappings) {
        crate::output::human_stdout!(
            "  mapping: {} -> {} ({})",
            display_plan_source(source, args),
            display_plan_target(dst, &mapping.target, args),
            mapping.semantics
        );
    }
    let summary = changes.summary(progress.deletions_completed.load(Relaxed), progress);
    if !summary.is_empty() {
        crate::output::human_stdout!("  changes: {summary}");
    } else if progress.errors.load(Relaxed) == 0 && progress.deletions_blocked.load(Relaxed) == 0 {
        if progress.ownership_unconfirmed.load(Relaxed) > 0 {
            crate::output::human_stdout!("  changes: ownership may change");
        } else if opts.itemize && progress.owners_kept.load(Relaxed) > 0 {
            crate::output::human_stdout!("  changes: itemized owner differences will be skipped");
        } else {
            crate::output::human_stdout!("  changes: none");
        }
    }
    let mut notes = Vec::new();
    metadata_report::ownership_notes(progress, opts, &mut notes);
    for note in notes {
        crate::output::human_stdout!("  {note}");
    }

    match deletes {
        DeletePlan::Disabled => crate::output::human_stdout!("  destination pruning: disabled"),
        DeletePlan::Planned(n) => {
            if let Some(limit) = opts.max_delete.filter(|limit| n > *limit) {
                crate::output::human_stdout!(
                    "  destination deletions: {} planned; blocked by {}",
                    count_label(n, "entry", "entries"),
                    deletion_limit_label(limit, opts.max_delete_from_approver)
                );
            } else if args.copy_policy.prune_before {
                if n == 0 {
                    crate::output::human_stdout!(
                        "  destination deletions: none planned before copying"
                    );
                } else {
                    crate::output::human_stdout!(
                        "  destination deletions: Will delete {} before copying. A later failure will leave {} deleted.",
                        count_label(n, "entry", "entries"),
                        if n == 1 { "it" } else { "them" }
                    );
                }
            } else {
                crate::output::human_stdout!(
                    "  destination deletions: {} planned after a successful copy",
                    count_label(n, "entry", "entries")
                );
            }
        }
        DeletePlan::Skipped(reason) => {
            crate::output::human_stdout!("  destination deletions: skipped ({reason})")
        }
    }
    // Queued comparisons can fail or refuse a file. Only settled plans
    // count as work, as in the terminal record.
    let mut logical = format!(
        "{} in {} needing content work (upper bound)",
        human(progress.bytes_done.load(Relaxed)),
        count_label(changes.regular_files, "file", "files")
    );
    let matched = progress.files_unchanged.load(Relaxed);
    if matched > 0 {
        logical.push_str(&format!(
            "; {} in {} matched {}",
            human(progress.bytes_unchanged.load(Relaxed)),
            count_label(matched, "file", "files"),
            match_basis(opts, progress, matched)
        ));
    }
    crate::output::human_stdout!("  logical data: {logical}");
    if let Some(summary) = opts
        .inplace_update
        .then(|| in_place_refusal_summary(&progress.in_place_refusals.counts(), true))
        .flatten()
    {
        crate::output::human_stdout!("  in place: {summary}");
    }
    if let Some(capacity) = capacity {
        let objects = count_label(
            capacity.objects,
            "destination object",
            "destination objects",
        );
        let inode_detail = capacity.available_inodes.map_or_else(
            || format!("{objects}; free inode count unavailable"),
            |available| {
                format!(
                    "{objects}; {} available",
                    count_label(available, "inode", "inodes")
                )
            },
        );
        if !capacity.check_bytes {
            crate::output::human_stdout!(
                "  capacity: {} logical data; sparse allocation size unknown; {} available; {inode_detail} ({}; estimate only)",
                human(capacity.logical_bytes),
                human(capacity.available_bytes),
                if capacity.inode_shortage() { "insufficient inodes" } else { "byte capacity not preflighted" }
            );
        } else {
            crate::output::human_stdout!(
                "  capacity: {} logical data required; {} available; {inode_detail} ({}; estimate only)",
                human(capacity.logical_bytes),
                human(capacity.available_bytes),
                if capacity.sufficient() {
                    "appears sufficient"
                } else {
                    "insufficient"
                }
            );
        }
    }

    let ignored = progress.paths_ignored.load(Relaxed);
    let other = progress.files_excluded.load(Relaxed);
    let mut exclusions = Vec::new();
    if ignored > 0 {
        exclusions.push(format!(
            "{} skipped by ignore rules",
            count_label(ignored, "path/subtree", "paths/subtrees")
        ));
    }
    if other > 0 {
        exclusions.push(count_label(other, "other entry", "other entries"));
    }
    crate::output::human_stdout!(
        "  exclusions: {}",
        if exclusions.is_empty() {
            if opts.ignore.is_empty() {
                "none".to_string()
            } else {
                "none matched (ignore rules active)".to_string()
            }
        } else {
            exclusions.join("; ")
        }
    );

    crate::output::human_stdout!("  route: {}", selected_route(src_ep, dst_ep, args));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A blocked deletion names the limit that blocked it: the user's own
    /// --max-delete, or the approving machine's when that is the one in
    /// effect.
    #[test]
    fn blocked_deletions_name_the_limit_in_effect() {
        let plan = DeletePlan::Planned(5);
        assert_eq!(
            deletion_summary(plan, 0, Some(3), false),
            ", 5 deletions blocked by --max-delete 3, nothing deleted"
        );
        assert_eq!(
            deletion_summary(plan, 0, Some(3), true),
            ", 5 deletions blocked by the approving machine's limit of 3, nothing deleted"
        );
        assert_eq!(deletion_summary(plan, 5, Some(9), true), ", 5 deleted");
    }
}
