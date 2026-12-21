//! Human copy output. The results stream has separate, file-oriented counts.
use super::{client::ObjectKind, Options, Route};
use crate::{
    cli::{Args, CopyCompare, Placement, SourceSelection},
    output::display_name,
    progress::{bar_line, commas, hms, human, term_width, Progress},
};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    OnceLock,
};

/// An object can be checked without copying a byte. Keep the existing
/// per-operation byte value for the results stream even for metadata work.
#[derive(Clone, Copy)]
pub(super) enum Outcome {
    Copied(u64),
    Metadata(Option<u64>),
    Matched,
    ExistingDirectory,
    Skipped(&'static str),
}

impl Outcome {
    pub(super) fn existence_skip(args: &Args) -> Self {
        Self::Skipped(if args.ignore_existing {
            "destination already exists"
        } else {
            "destination missing"
        })
    }

    pub(super) fn record_bytes(self) -> Option<u64> {
        match self {
            Self::Copied(bytes) => Some(bytes),
            Self::Metadata(bytes) => bytes,
            Self::ExistingDirectory => Some(0),
            Self::Matched | Self::Skipped(_) => None,
        }
    }
}

#[derive(Default)]
pub(crate) struct CopyDisplay {
    preview: bool,
    copied: AtomicU64,
    delivered: AtomicU64,
    metadata: AtomicU64,
    matched: AtomicU64,
    skipped: AtomicU64,
    pub(super) directory: AtomicBool,
    /// The part of the local destination that is already in job paths.
    pub(super) local_prefix: OnceLock<String>,
}

fn count(n: u64, noun: &str) -> String {
    format!("{} {noun}{}", commas(n), if n == 1 { "" } else { "s" })
}

fn join_path(base: &[u8], name: &[u8]) -> Vec<u8> {
    let mut path = base.to_vec();
    if !name.is_empty() {
        if !path.is_empty() && !path.ends_with(b"/") {
            path.push(b'/');
        }
        path.extend_from_slice(name);
    }
    path
}

fn object_uri(options: &Options, path: &[u8], directory: bool) -> String {
    let mut uri = join_path(
        format!("{}://{}", options.prefix, options.bucket).as_bytes(),
        path,
    );
    if directory && !uri.ends_with(b"/") {
        uri.push(b'/');
    }
    display_name(&uri).into_owned()
}

fn comparison(args: &Args) -> &'static str {
    match args.copy_policy.compare {
        CopyCompare::Size => "size comparison",
        CopyCompare::Digest(_) => "hash comparison (may use stored digests)",
        CopyCompare::Metadata => "default metadata comparison",
    }
}

impl CopyDisplay {
    pub(super) fn new(preview: bool) -> Self {
        Self {
            preview,
            ..Self::default()
        }
    }

    /// The planner counts jobs, not just regular files. Bytes can arrive
    /// before an object finishes, or belong to an object that later fails.
    pub(crate) fn draw(&self, p: &Progress, status: Option<&str>, rate: f64) {
        let skipped = self.matched.load(Relaxed) + self.skipped.load(Relaxed);
        let checked = self.copied.load(Relaxed) + self.metadata.load(Relaxed) + skipped;
        let total = p.files_total.load(Relaxed);
        let bytes = p.bytes_done.load(Relaxed);
        let scanned = p.scan_done.load(Relaxed);
        let state = match status {
            Some("done") if self.preview => "planned",
            Some(status) => status,
            None if self.preview => "planning",
            None if !scanned => "scanning",
            None if checked == total => "finishing",
            None => "copying",
        };
        let units = if scanned && total > 0 {
            format!("objects {}/{}", commas(checked), commas(total))
        } else {
            count(checked, "object")
        };
        let mut details = vec![state.to_owned()];
        if skipped > 0 {
            details.push(format!("{} skipped", commas(skipped)));
        }
        if !self.preview && bytes > 0 {
            details.push(human(bytes));
            if status.is_none() && rate >= 1.0 {
                details.push(format!("{}/s", human(rate as u64)));
            }
        }
        details.push(format!(
            "elapsed {}",
            hms(p.display_elapsed().as_secs_f64())
        ));
        // Within a single large file keep the bar moving between ranges.
        let size = p
            .bytes_total
            .load(Relaxed)
            .saturating_sub(p.bytes_unchanged.load(Relaxed));
        let (position, end) = if total == 1 && checked == 0 && size > 0 && !self.preview {
            (bytes.min(size - 1), size)
        } else {
            (checked, total)
        };
        crate::output::draw_progress(bar_line(
            p.width.unwrap_or_else(term_width).saturating_sub(1),
            position,
            end,
            scanned,
            status == Some("done"),
            &units,
            &details,
        ));
    }

    pub(super) fn destination(&self, args: &Args, path: &[u8], directory: bool) -> String {
        let options = args.storage.options.as_ref().unwrap();
        if options.route != Route::Download {
            return object_uri(options, path, directory);
        }
        let base = &args.native.locations.last().unwrap().path;
        let prefix = self.local_prefix.get().map_or(&[][..], |s| s.as_bytes());
        let relative = super::prune::beneath(path, prefix).unwrap_or(path);
        display_name(&join_path(base, relative)).into_owned()
    }

    pub(super) fn settled(
        &self,
        args: &Args,
        p: &Progress,
        src: &[u8],
        dst: &str,
        kind: ObjectKind,
        outcome: Outcome,
    ) {
        let directory = kind == ObjectKind::Dir;
        if directory {
            self.directory.store(true, Relaxed);
        }
        match outcome {
            Outcome::Copied(bytes) => {
                self.delivered.fetch_add(bytes, Relaxed);
                self.copied.fetch_add(1, Relaxed);
            }
            Outcome::Metadata(_) => {
                self.metadata.fetch_add(1, Relaxed);
            }
            Outcome::ExistingDirectory | Outcome::Matched => {
                self.matched.fetch_add(1, Relaxed);
            }
            Outcome::Skipped(_) => {
                self.skipped.fetch_add(1, Relaxed);
            }
        }
        if args.verbose == 0 || args.quiet {
            return;
        }
        let to = self.destination(args, dst.as_bytes(), directory);
        let action = match outcome {
            Outcome::Copied(_) => {
                if self.preview {
                    "would copy"
                } else {
                    "copied"
                }
            }
            Outcome::Metadata(_) => {
                if self.preview {
                    "would update metadata"
                } else {
                    "updated metadata"
                }
            }
            Outcome::Matched | Outcome::ExistingDirectory | Outcome::Skipped(_) => {
                let reason = match outcome {
                    Outcome::Skipped(reason) => reason,
                    Outcome::ExistingDirectory => "directory exists",
                    _ => comparison(args),
                };
                p.println(&format!("skip {to} · {reason}"));
                return;
            }
        };
        let link = if kind == ObjectKind::Symlink {
            " · symlink"
        } else {
            ""
        };
        let options = args.storage.options.as_ref().unwrap();
        let source = if options.route == Route::Upload {
            let base = args
                .native
                .source_root
                .as_deref()
                .or(args.native.source_cwd.as_deref());
            match base {
                Some(base) if !src.starts_with(b"/") => {
                    display_name(&join_path(base, src)).into_owned()
                }
                _ => display_name(src).into_owned(),
            }
        } else {
            display_name(&join_path(source_host(options).as_bytes(), src)).into_owned()
        };
        p.println(&format!("{action} {source} → {to}{link}"));
    }

    fn target(&self, args: &Args, options: &Options) -> String {
        let (target, sources) = args.native.locations.split_last().unwrap();
        let single = args.mapping.path.is_none() && sources.len() == 1;
        let named = single && !sources[0].copies_contents();
        let base = if options.route != Route::Download && target.path == b"." {
            &[][..]
        } else {
            &target.path
        };
        let name = if named && args.native.placement == Placement::Into {
            crate::cli::native_basename(&sources[0].path).unwrap_or_default()
        } else {
            &[]
        };
        let path = join_path(base, name);
        if options.route == Route::Download {
            return display_name(&path).into_owned();
        }
        let directory = !named
            || self.directory.load(Relaxed)
            || sources[0].selection == SourceSelection::Directory;
        object_uri(options, &path, directory)
    }

    pub(super) fn summarize(&self, args: &Args, p: &Progress, code: i32) {
        let options = args.storage.options.as_ref().unwrap();
        let target = self.target(args, options);
        let copied = self.copied.load(Relaxed);
        let metadata = self.metadata.load(Relaxed);
        let matched = self.matched.load(Relaxed);
        let skipped = self.skipped.load(Relaxed);
        let errors = p.errors.load(Relaxed);
        let blocked = p.deletions_blocked.load(Relaxed);
        let removed = p.deletions_completed.load(Relaxed);
        let mut parts = Vec::new();
        if copied > 0 {
            let action = match (&options.route, self.preview) {
                (Route::Upload, true) => "Would upload",
                (Route::Upload, false) => "Uploaded",
                (Route::Download, true) => "Would download",
                (Route::Download, false) => "Downloaded",
                (_, true) => "Would copy",
                (_, false) => "Copied",
            };
            let size = self.delivered.load(Relaxed);
            parts.push(format!(
                "{action} {} ({}) → {target}",
                count(copied, "object"),
                human(size)
            ));
            if code == 0 && !self.preview && size > p.bytes_done.load(Relaxed) {
                parts.push(format!(
                    "{} reused",
                    human(size - p.bytes_done.load(Relaxed))
                ));
            }
        } else if metadata > 0 {
            let action = if self.preview {
                "Would update metadata"
            } else {
                "Updated metadata"
            };
            parts.push(format!(
                "{action} on {} → {target}",
                count(metadata, "object")
            ));
        } else if code == 0 && removed == 0 && blocked == 0 && matched > 0 && skipped == 0 {
            parts.push(format!("Up to date · {target}"));
        } else if code == 0 && removed == 0 && blocked == 0 && skipped == 0 {
            parts.push(format!("No objects selected · {target}"));
        } else {
            parts.push(target);
        }
        if metadata > 0 && copied > 0 {
            parts.push(count(metadata, "metadata update"));
        }
        if matched > 0 {
            parts.push(format!(
                "{} matched · {}",
                commas(matched),
                comparison(args)
            ));
        }
        if skipped > 0 {
            parts.push(format!("{} skipped by policy", commas(skipped)));
        }
        if p.excluded() > 0 {
            parts.push(format!("{} excluded", commas(p.excluded())));
        }
        if args.delete {
            let planned = p.deletions_planned.load(Relaxed);
            if blocked > 0 {
                parts.push(format!(
                    "{} blocked · nothing deleted",
                    count(blocked, "deletion")
                ));
            } else if self.preview && removed > 0 {
                let order = if !args.copy_policy.prune_before {
                    "after a successful copy"
                } else if removed == 1 {
                    "before copying. A later failure will leave it deleted."
                } else {
                    "before copying. A later failure will leave them deleted."
                };
                parts.push(format!("{} planned {order}", count(removed, "deletion")));
            } else if planned > 0 {
                parts.push(format!(
                    "{} planned, {} removed",
                    count(planned, "deletion"),
                    commas(removed)
                ));
            } else if code == 0 {
                parts.push("No deletions planned".into());
            } else {
                parts.push("No deletions completed".into());
            }
        }
        if self.preview && code == 0 && args.verbose > 0 && !self.directory.load(Relaxed) {
            if let Some(hint) = prefix_hint(args, options) {
                p.println(&hint);
            }
        }
        if self.preview && code == 0 && (copied + metadata + removed > 0) {
            let limit = if options.route == Route::Download {
                "Preview only · destination write access not tested"
            } else {
                "Preview only · bucket existence and write access not guaranteed"
            };
            p.println(limit);
        }
        if code != 0 {
            parts.push(
                if self.preview {
                    "Preview incomplete"
                } else {
                    "Copy incomplete"
                }
                .into(),
            );
            if errors > 0 {
                parts.push(count(errors, "error"));
            }
        }
        let mut summary = parts.join(" · ");
        let elapsed = p.display_elapsed().as_secs_f64();
        if !self.preview && (args.stats || elapsed >= 1.0) {
            summary.push_str(&format!(" in {elapsed:.2}s"));
            let rate = (p.bytes_done.load(Relaxed) as f64 / elapsed) as u64;
            if code == 0 && copied > 0 && rate > 0 {
                summary.push_str(&format!(" at {}/s", human(rate)));
            }
        }
        p.println(&summary);
    }
}

fn prefix_hint(args: &Args, options: &Options) -> Option<String> {
    let [source, target] = args.native.locations.as_slice() else {
        return None;
    };
    if options.route != Route::Upload
        || source.copies_contents()
        || args.native.placement != Placement::Into
        || args.mapping.path.is_some()
    {
        return None;
    }
    let key = std::str::from_utf8(&target.path).ok()?;
    if matches!(key, "" | ".")
        || key.starts_with('-')
        || key.chars().any(crate::output::terminal_control)
    {
        return None;
    }
    let host = format!("{}://{}", options.prefix, options.bucket);
    Some(format!(
        "--to {} uses a prefix. To name the object itself, use --to {host} --as {}",
        shell_words::quote(&format!("{host}/{key}")),
        shell_words::quote(key)
    ))
}

/// Keep the same error text in the results stream. Only the terminal
/// suggests how to name the object that the existing HEAD found.
#[derive(Debug)]
pub(super) struct ObjectAtPrefix(pub String);

impl std::fmt::Display for ObjectAtPrefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "S3 selector requires a prefix but an object exists at {:?}",
            self.0
        )
    }
}

impl std::error::Error for ObjectAtPrefix {}

fn source_host(options: &Options) -> String {
    let prefix = options
        .source_service
        .as_ref()
        .map_or(&options.prefix, |s| &s.prefix);
    let bucket = options.route.source_bucket().unwrap_or(&options.bucket);
    format!("{prefix}://{bucket}")
}

/// An endpoint and a separate operand select one object. Keep shell
/// metacharacters quoted and never suggest pasting a control character.
pub(super) fn separate_key(options: &Options, key: &str) -> Option<String> {
    if key.is_empty() || key.chars().any(crate::output::terminal_control) {
        return None;
    }
    let host = source_host(options);
    let (parent, name) = key.rsplit_once('/').unwrap_or(("", key));
    if name.starts_with('-') || name.is_empty() {
        return None;
    }
    let base = super::local::join(&host, parent);
    Some(format!(
        "{} {}",
        shell_words::quote(&base),
        shell_words::quote(name)
    ))
}

pub(super) fn explain_error(args: &Args, error: &anyhow::Error) {
    use aws_sdk_s3::{
        error::ProvideErrorMetadata,
        operation::{
            complete_multipart_upload::CompleteMultipartUploadError, copy_object::CopyObjectError,
            create_multipart_upload::CreateMultipartUploadError, get_object::GetObjectError,
            head_object::HeadObjectError, list_objects_v2::ListObjectsV2Error,
            put_object::PutObjectError, upload_part::UploadPartError,
            upload_part_copy::UploadPartCopyError,
        },
    };
    let options = args.storage.options.as_ref().unwrap();
    if let Some(ObjectAtPrefix(key)) = error.downcast_ref::<ObjectAtPrefix>() {
        if let Some(split) = separate_key(options, key) {
            crate::output::diagnostic!("syq: The path in --from selects a prefix. To select this object, use --from {split}");
        }
        return;
    }
    let destination = format!("{}://{}", options.prefix, options.bucket);
    let (operation, endpoint, code) = if let Some(e) = error.downcast_ref::<PutObjectError>() {
        ("upload to", destination, e.code())
    } else if let Some(e) = error.downcast_ref::<CreateMultipartUploadError>() {
        ("start multipart upload to", destination, e.code())
    } else if let Some(e) = error.downcast_ref::<UploadPartError>() {
        ("upload part to", destination, e.code())
    } else if let Some(e) = error.downcast_ref::<CompleteMultipartUploadError>() {
        ("finish multipart upload to", destination, e.code())
    } else if let Some(e) = error.downcast_ref::<GetObjectError>() {
        ("read from", source_host(options), e.code())
    } else {
        let (operation, code) = if let Some(e) = error.downcast_ref::<ListObjectsV2Error>() {
            ("list", e.code())
        } else if let Some(e) = error.downcast_ref::<HeadObjectError>() {
            ("inspect", e.code())
        } else if let Some(e) = error.downcast_ref::<CopyObjectError>() {
            ("copy", e.code())
        } else if let Some(e) = error.downcast_ref::<UploadPartCopyError>() {
            ("copy part", e.code())
        } else {
            return;
        };
        let endpoint = if options.route.between_buckets() {
            format!("{} → {destination}", source_host(options))
        } else {
            destination
        };
        (operation, endpoint, code)
    };
    let reason = match code {
        Some("NoSuchBucket") => "bucket does not exist",
        Some("NoSuchKey") => "object does not exist",
        Some("AccessDenied") => "access denied",
        Some("InvalidAccessKeyId" | "SignatureDoesNotMatch" | "ExpiredToken" | "InvalidToken") => {
            "credentials refused"
        }
        _ if error
            .downcast_ref::<super::client::RequestFailure>()
            .is_some_and(super::client::RequestFailure::denied) =>
        {
            "access denied"
        }
        _ => return,
    };
    crate::output::diagnostic!("syq: S3 {operation} {endpoint} failed · {reason}");
}
