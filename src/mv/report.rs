//! Only the invoking move writes the public stream. Its children have their
//! own envelopes and terminal records, and the copy also sends private keys
//! straight to the waiting removal. Results for the caller never authorize it.
use super::{Outcome, Rename};
use crate::cli::{Args, ResultsTarget};
use crate::results::{self, ResultsWriter, RunMode};
use anyhow::Result;
use serde_json::{json, Value};
use std::os::unix::ffi::OsStrExt;
use std::sync::Arc;
use std::time::Instant;

pub(super) struct Report {
    pub writer: Option<Arc<ResultsWriter>>,
    start: Instant,
    pub dry_run: bool,
    copy_status: &'static str,
    removal_status: &'static str,
    totals: serde_json::Map<String, Value>,
    planned: u64,
    renamed: u64,
    failed: u64,
    kept: u64,
}

impl Report {
    pub fn start(args: &Args) -> Result<Self> {
        crate::cli::check_standard_streams(args)?;
        if matches!(args.output.results, Some(ResultsTarget::Descriptor(1))) {
            crate::output::reserve_stdout_for_results();
        }
        Ok(Self {
            writer: results::start(args, RunMode::Mv)?,
            start: Instant::now(),
            dry_run: args.dry_run,
            copy_status: "not_started",
            removal_status: "not_started",
            totals: Default::default(),
            planned: 0,
            renamed: 0,
            failed: 0,
            kept: 0,
        })
    }

    pub fn error(&self, message: &str) {
        if let Some(writer) = &self.writer {
            writer.emit_value(json!({"type": "error", "message": message}));
        }
    }

    pub fn rename(&mut self, rename: &Rename, disposition: &str, replaces: Option<bool>) {
        let Some(writer) = &self.writer else { return };
        match disposition {
            "would_rename" => self.planned += 1,
            "renamed" => self.renamed += 1,
            "failed" => self.failed += 1,
            _ => {}
        }
        let kind = if rename.directory {
            "dir"
        } else if rename.source.is_file() {
            "file"
        } else if rename.source.is_symlink() {
            "symlink"
        } else {
            "special"
        };
        let mut record = json!({
            "type": "rename_result",
            "src": results::tagged(rename.label.as_os_str().as_bytes()),
            "dst": results::tagged(rename.target_label.as_os_str().as_bytes()),
            "kind": kind,
            "disposition": disposition,
        });
        if let Some(replaces) = replaces {
            record["replaces"] = replaces.into();
        }
        writer.emit_value(record);
    }

    pub fn skipped(&mut self, renames: &[Rename]) {
        if self.writer.is_some() {
            for rename in renames {
                self.rename(rename, "not_attempted", None);
            }
        }
    }

    pub fn copy(&mut self, outcome: &Outcome, code: i32) {
        self.copy_status = status(code);
        self.totals(
            outcome,
            &[
                "files_transferred",
                "files_unchanged",
                "files_excluded",
                "directories_created",
                "symlinks_created",
                "specials_created",
                "bytes_transferred",
                "bytes_unchanged",
                "metadata_updates",
            ],
        );
    }

    pub fn removal(&mut self, outcome: &Outcome, code: i32) {
        self.removal_status = status(code);
        self.kept = outcome.kept;
        self.totals(
            outcome,
            &[
                "entries_planned",
                "entries_removed",
                "entries_already_absent",
                "entries_failed",
            ],
        );
    }

    fn totals(&mut self, outcome: &Outcome, fields: &[&str]) {
        if self.writer.is_some() {
            for &field in fields {
                if let Some(count) = outcome.record[field].as_u64() {
                    self.totals.insert(field.into(), count.into());
                }
            }
        }
    }

    pub fn finish(self, result: &Result<i32>) {
        let Some(writer) = &self.writer else { return };
        let code = match result {
            Ok(code) => *code,
            Err(error) => {
                self.error(&format!("{error:#}"));
                1
            }
        };
        if code != 0 && writer.relayed_errors() == 0 {
            self.error("the move did not complete");
        }
        let mut record = json!({
            "type": "result", "mode": "mv", "dry_run": self.dry_run,
            "status": status(code), "exit_code": code, "errors": writer.relayed_errors(),
            "timings": { "total_ms": self.start.elapsed().as_millis() as u64 },
            "copy_status": self.copy_status, "removal_status": self.removal_status,
            "renames_planned": self.planned, "entries_renamed": self.renamed,
            "renames_failed": self.failed, "entries_kept": self.kept,
        });
        record.as_object_mut().unwrap().extend(self.totals);
        writer.emit_mv_result(record);
    }
}

fn status(code: i32) -> &'static str {
    match code {
        0 => "success",
        23 => "partial",
        25 => "refused",
        _ => "failed",
    }
}

/// A caller can also redirect an open descriptor into a tree being moved.
/// A pipe has no pathname, and an unlinked file may no longer have one.
#[cfg(target_os = "linux")]
fn descriptor_path(file: &std::fs::File) -> Option<std::path::PathBuf> {
    std::fs::read_link(crate::sys::proc_fd_path(file)).ok()
}

#[cfg(target_os = "macos")]
fn descriptor_path(file: &std::fs::File) -> Option<std::path::PathBuf> {
    use std::os::fd::AsRawFd;
    let mut path = [0u8; libc::PATH_MAX as usize];
    // SAFETY: F_GETPATH fills a PATH_MAX-byte buffer with a C string.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETPATH, path.as_mut_ptr()) } < 0 {
        return None;
    }
    let path = std::ffi::CStr::from_bytes_until_nul(&path).ok()?;
    Some(std::ffi::OsStr::from_bytes(path.to_bytes()).into())
}

/// Check the local roots before writing even the run record. In particular,
/// an in-place update could otherwise copy into the results file and then
/// remove the source while the move keeps writing to that same file.
pub(crate) fn check_results_file(args: &Args, file: &std::fs::File) -> Result<()> {
    use super::{
        ancestry, expand, expand_destination, id, policy, unless_exhausted, Local,
        OperatorFinalComponent, OperatorResolver, PinnedPath, Placement,
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Ok(());
    }
    let file_id = id(crate::rooted::root_metadata_from_std(&metadata)?);
    let path = match &args.output.results {
        Some(ResultsTarget::File(path)) => Some(crate::fsops::resolve(path)),
        _ => descriptor_path(file),
    };
    let entry = |follow_symlink| OperatorFinalComponent::UnpinnedEntry { follow_symlink };
    let selected = |path: &[u8], follow| {
        unless_exhausted(OperatorResolver::resolve_process(
            path,
            policy(follow),
            entry(follow),
            false,
            &mut Vec::new(),
        ))
    };
    let mut inside = vec![file_id];
    if let Some(path) = path {
        if let Some(PinnedPath::Leaf(leaf)) =
            selected(path.as_os_str().as_bytes(), args.native.follow)?
        {
            if id(leaf.metadata()) == file_id {
                inside.extend(ancestry(&leaf.into_parts().0)?);
            }
        }
    }
    let check = |found: Option<PinnedPath>| {
        let overlaps = match found {
            Some(PinnedPath::Leaf(leaf)) => id(leaf.metadata()) == file_id,
            Some(PinnedPath::Directory(directory)) => inside.contains(&id(directory.metadata())),
            _ => false,
        };
        anyhow::ensure!(
            !overlaps,
            "write move results outside the sources and destination"
        );
        Ok(())
    };
    let (destination, sources) = args.native.locations.split_last().expect("copy target");
    if !sources[0].is_remote() {
        if let Some(local) = Local::new(args)? {
            for source in sources {
                check(local.resolve(
                    &expand(&source.path),
                    entry(args.follows_native_source_paths()),
                )?)?;
            }
        }
    }
    if !destination.is_remote() {
        let target = expand_destination(&destination.path);
        let follow = args.follows_native_destination_paths();
        if args.native.placement == Placement::As
            || sources.iter().any(|source| source.copies_contents())
        {
            check(selected(&target, follow)?)?;
        } else {
            for source in sources {
                check(selected(
                    &crate::fsops::join(&target, &source.basename()),
                    follow,
                )?)?;
            }
        }
    }
    Ok(())
}
