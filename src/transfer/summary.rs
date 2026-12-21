//! Present settled counters without changing the meanings in --results.

use super::*;
use crate::results::ResultRecord;
use std::io::IsTerminal;

/// Extra detail available to the process which planned the copy. A restricted
/// remote copy may instead have only the receiver's settled totals.
pub(crate) struct Details<'a> {
    pub(super) progress: &'a Progress,
    pub(super) target: String,
    pub(super) container: Option<String>,
    pub(super) opts: &'a Opts,
}

fn counted(parts: &mut Vec<String>, n: u64, one: &str, many: &str) {
    if n > 0 {
        parts.push(count_label(n, one, many));
    }
}

pub(super) fn describe(
    result: &ResultRecord,
    details: Option<&Details<'_>>,
    elapsed: f64,
    deletions: &str,
    destination: &str,
    compact: bool,
) -> String {
    let progress = details.map(|d| d.progress);
    let reused = progress.map(Progress::bytes_reused);
    let mut parts = Vec::new();
    if !compact {
        // Keep the transfer and directory counters in redirected output.
        parts.push(transfer_summary_counts(result, reused, destination));
        parts.push(format!(
            "{} created",
            count_label(result.directories_created, "dir", "dirs")
        ));
    } else {
        if result.files_transferred > 0 {
            let bytes = human(result.bytes_transferred);
            let reuse = match reused {
                Some(n) if n > 0 => format!(", {} reused", human(n)),
                _ => String::new(),
            };
            parts.push(format!(
                "copied {} ({bytes}{reuse})",
                count_label(result.files_transferred, "file", "files")
            ));
        }
        counted(
            &mut parts,
            result.directories_created,
            "directory created",
            "directories created",
        );
    }

    counted(
        &mut parts,
        result.symlinks_created,
        "symlink created",
        "symlinks created",
    );
    counted(
        &mut parts,
        result.specials_created,
        "special file created",
        "special files created",
    );
    if let Some(d) = details {
        if let Some(root) = &d.container {
            parts.push(if root == &d.target {
                "created destination directory".into()
            } else {
                format!("created {root}/")
            });
        }
        let p = d.progress;
        let metadata = p.metadata_updates.load(Relaxed);
        if metadata > 0 {
            parts.push(format!(
                "updated metadata on {}",
                count_label(metadata, "entry", "entries")
            ));
        }
    }

    if result.files_unchanged > 0 && details.is_some_and(|d| !d.opts.rsync_creation) {
        let basis = match details.map(|d| d.opts) {
            Some(o) if o.checksum => "hash",
            Some(o) if o.size_only => "size",
            Some(o) if o.hash_or_copy => "hash or copy policy",
            Some(o)
                if o.mapping_expected_hashes.is_empty()
                    && !o.hardlinks
                    && !progress.is_some_and(|p| p.compared_contents.load(Relaxed)) =>
            {
                "size and mtime"
            }
            _ => "comparison policy",
        };
        let matched = count_label(result.files_unchanged, "file", "files");
        let label = if parts.is_empty()
            && result.errors == 0
            && result.files_excluded == 0
            && result.deletions_planned.unwrap_or(0) == 0
            && deletions.is_empty()
        {
            "up to date · "
        } else {
            ""
        };
        if compact {
            parts.push(format!("{label}{matched} matched by {basis}"));
        } else {
            parts.push(format!("matched by {basis}"));
        }
    }

    let mut skipped = result.files_excluded;
    if let Some(p) = progress {
        let kept = p.kept_existing.load(Relaxed);
        let filtered = p.filtered.load(Relaxed);
        let ignored = p.paths_ignored.load(Relaxed);
        counted(
            &mut parts,
            kept,
            "existing entry kept",
            "existing entries kept",
        );
        counted(
            &mut parts,
            filtered,
            "entry filtered out",
            "entries filtered out",
        );
        counted(&mut parts, ignored, "path ignored", "paths ignored");
        skipped = skipped.saturating_sub(kept + filtered + ignored);
    }
    counted(&mut parts, skipped, "entry skipped", "entries skipped");
    if !deletions.is_empty() {
        parts.push(deletions.trim_start_matches(", ").to_owned());
    }
    counted(&mut parts, result.errors, "error", "errors");
    if parts.is_empty() {
        parts.push("nothing changed".into());
    }
    let mut line = parts.join(if compact { " · " } else { ", " });
    if !compact || elapsed >= 1.0 {
        line.push_str(&format!(", {}", crate::progress::hms(elapsed)));
        if result.bytes_transferred > 0 {
            line.push_str(&format!(
                " at {}/s",
                human((result.bytes_transferred as f64 / elapsed.max(0.001)) as u64)
            ));
        }
    }
    if let Some(d) =
        details.filter(|d| !d.opts.rsync_creation && (compact || destination.is_empty()))
    {
        line.push_str(" → ");
        line.push_str(&d.target);
    }
    line
}

pub(crate) fn print_transfer_summary(
    terminal: &ResultRecord,
    details: Option<Details<'_>>,
    elapsed: f64,
    deletions: &str,
    destination: &str,
) {
    let line = describe(
        terminal,
        details.as_ref(),
        elapsed,
        deletions,
        destination,
        std::io::stdout().is_terminal() && details.as_ref().is_some_and(|d| !d.opts.rsync_creation),
    );
    crate::output::human_stdout!("syq: {line}");
    if let Some(summary) = terminal
        .replaced_not_in_place
        .as_ref()
        .and_then(|counts| in_place_refusal_summary(&counts.counts(), false))
    {
        crate::output::human_stdout!("syq: {summary}");
    }
}
