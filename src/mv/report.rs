//! Only the invoking move writes the public stream. Its children have their
//! own envelopes and terminal records, and the copy also sends private keys
//! straight to the waiting removal. Results for the caller never authorize it.
use super::{signals, Outcome, Rename};
use crate::cli::{Args, ResultsTarget};
use crate::results::{self, ResultsWriter, RunMode};
use anyhow::Result;
use serde_json::{json, Value};
use std::cell::OnceCell;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

/// While forwarding signals, the main thread must be able to reap the
/// children even if the caller stops reading. The child streams already
/// have reader threads. Use one lazy writer for the parent's own records
/// (deferred renames and errors), waiting for each before sending the next.
struct ParentOutput {
    send: mpsc::Sender<Value>,
    written: mpsc::Receiver<()>,
}

impl ParentOutput {
    fn new(writer: Arc<ResultsWriter>) -> Self {
        let (send, records) = mpsc::channel();
        let (ack, written) = mpsc::channel();
        std::thread::spawn(move || {
            for record in records {
                writer.emit_value(record);
                if ack.send(()).is_err() {
                    break;
                }
            }
        });
        Self { send, written }
    }

    fn emit(&self, record: Value) {
        if signals::received().is_none() && self.send.send(record).is_ok() {
            while signals::received().is_none() {
                if !matches!(
                    self.written.recv_timeout(Duration::from_millis(100)),
                    Err(mpsc::RecvTimeoutError::Timeout)
                ) {
                    break;
                }
            }
        }
    }
}

pub(super) struct Report {
    pub writer: Option<Arc<ResultsWriter>>,
    pub forwarding: bool,
    parent: OnceCell<ParentOutput>,
    start: Instant,
    pub dry_run: bool,
    /// The copy has had the service rename sources.
    pub service_renamed: bool,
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
            forwarding: false,
            parent: OnceCell::new(),
            start: Instant::now(),
            dry_run: args.dry_run,
            service_renamed: false,
            copy_status: "not_started",
            removal_status: "not_started",
            totals: Default::default(),
            planned: 0,
            renamed: 0,
            failed: 0,
            kept: 0,
        })
    }

    fn emit(&self, writer: &Arc<ResultsWriter>, record: Value) {
        if self.forwarding {
            self.parent
                .get_or_init(|| ParentOutput::new(writer.clone()))
                .emit(record);
        } else {
            writer.emit_value(record);
        }
    }

    pub fn error(&self, message: &str, phase: Option<&str>) {
        if let Some(writer) = &self.writer {
            let mut record = json!({"type": "error", "message": message});
            if let Some(phase) = phase {
                record["phase"] = phase.into();
            }
            self.emit(writer, record);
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
        self.emit(writer, record);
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
        self.renamed += outcome.renamed;
        self.failed += outcome.renames_failed;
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
                self.error(&format!("{error:#}"), None);
                1
            }
        };
        if code != 0 && writer.relayed_errors() == 0 {
            self.error("the move did not complete", None);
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
    let (destination, sources) = args.native.locations.split_last().expect("copy target");
    // The descriptor reveals at most one name. Another hard link could be
    // inside a local source or destination, below the roots checked here.
    if metadata.nlink() > 1 && (!sources[0].is_remote() || !destination.is_remote()) {
        anyhow::bail!("the move results file has multiple hard links. Use a fresh file or a pipe");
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
    let mut created = None;
    if let Some(path) = path {
        if let Some(PinnedPath::Leaf(leaf)) =
            selected(path.as_os_str().as_bytes(), args.native.follow)?
        {
            if id(leaf.metadata()) == file_id {
                let (parent, name, _, _) = leaf.into_parts();
                inside.extend(ancestry(&parent)?);
                if matches!(args.output.results, Some(ResultsTarget::File(_))) {
                    created = Some((
                        crate::rooted::Root::from_directory(parent)?,
                        crate::rooted::RelativePath::new(name.to_bytes())?,
                    ));
                }
            }
        }
    }
    let check = |metadata| {
        if inside.contains(&id(metadata)) {
            // Only a new --results file is ours to clean up. A caller's
            // descriptor may point at data that predates the move.
            if let Some((parent, name)) = &created {
                parent.unlink_if_same_regular(name, file_id);
            }
            anyhow::bail!("write move results outside the sources and destination");
        }
        Ok(())
    };
    let check_path = |found: Option<PinnedPath>| match found {
        Some(PinnedPath::Leaf(leaf)) => check(leaf.metadata()),
        Some(PinnedPath::Directory(directory)) => check(directory.metadata()),
        _ => Ok(()),
    };
    let contents = sources.iter().any(|source| source.copies_contents());
    if !sources[0].is_remote() {
        if let Some(local) = Local::new(args)? {
            if contents || args.follows_native_source_paths() {
                for source in sources {
                    check_path(local.resolve(
                        &expand(&source.path),
                        entry(args.follows_native_source_paths()),
                    )?)?;
                }
            } else {
                // Share parent lookups among named sources. Never list
                // the contents of a directory just to check the output.
                for source in local.find_sources()?.into_iter().flatten() {
                    check(source.metadata)?;
                }
            }
        }
    }
    if !destination.is_remote() {
        let target = expand_destination(&destination.path);
        let follow = args.follows_native_destination_paths();
        if args.native.placement == Placement::As || contents {
            check_path(selected(&target, follow)?)?;
        } else if follow {
            for source in sources {
                check_path(selected(
                    &crate::fsops::join(&target, &source.basename()),
                    true,
                )?)?;
            }
        } else if let Some(directory) = super::resolve_directory(&target, policy(false))? {
            use std::os::fd::AsRawFd;
            let fd = directory.as_raw_fd();
            for source in sources {
                let name = std::ffi::CString::new(source.basename())?;
                if let Some(found) =
                    unless_exhausted(crate::rooted::metadata_at(fd, &name).map_err(Into::into))?
                {
                    check(found)?;
                }
            }
        }
    }
    Ok(())
}
