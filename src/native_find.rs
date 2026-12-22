//! `syq find` and `syq ls`: list entries beneath search roots on a local, SSH,
//! or S3 endpoint.
//!
//! A filesystem walk is descriptor-relative, never follows a symlink found
//! inside a directory, and holds only the entries of the directories on the
//! current path and a bounded number read ahead of it. Output streams as
//! entries are found, in one of four forms: plain paths, `--long` lines,
//! `--json` objects, or `--null`-terminated raw paths.

mod order;
pub(crate) use order::{Matches, Sort};

use anyhow::{bail, Context, Result};
use std::io::{IsTerminal, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::fsops::{PinnedSource, SourceSelector};
use crate::proto::{Entry, Kind, OperatorSymlinkPolicy, PathBytes, SourceRootBase};
use crate::rooted::{RelativePath, Root, RootMetadata};
use crate::scan::ahead::{with_reader, Contents, Reader, Reading, Wide};

/// A field `--include` adds to `--json` output.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum, serde::Serialize, serde::Deserialize,
)]
#[value(rename_all = "snake_case")]
pub enum Field {
    Kind,
    Size,
    Mtime,
    S3LastModified,
    Etag,
    Mode,
    Uid,
    Gid,
    Ctime,
    LinkTarget,
}

impl Field {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Kind => "kind",
            Self::Size => "size",
            Self::Mtime => "mtime",
            Self::S3LastModified => "s3_last_modified",
            Self::Etag => "etag",
            Self::Mode => "mode",
            Self::Uid => "uid",
            Self::Gid => "gid",
            Self::Ctime => "ctime",
            Self::LinkTarget => "link_target",
        }
    }

    /// Whether S3 gives the field when `--include` names it only through a
    /// HEAD request per object: stored metadata, and the kind of an object,
    /// which may be a symlink.
    pub(crate) fn needs_s3_head(self) -> bool {
        matches!(
            self,
            Self::Kind | Self::Mtime | Self::Mode | Self::Uid | Self::Gid
        )
    }
}

/// The JSON fields without `--include`: what a listing or `stat` returns.
const FILESYSTEM_FIELDS: &[Field] = &[Field::Kind, Field::Size, Field::Mtime];
const S3_FIELDS: &[Field] = &[Field::Kind, Field::Size, Field::S3LastModified, Field::Etag];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Format {
    /// One path per line.
    #[default]
    Plain,
    /// Kind, size, time and path, one entry per line.
    Long,
    /// One JSON object per line.
    Json,
    /// Raw paths, each followed by NUL.
    Null,
    /// Escape names at the point where records are still separate, including
    /// in an SSH helper whose own stdout is always a pipe.
    TerminalPlain,
    TerminalLong,
}

impl Format {
    pub(crate) fn for_stdout(self) -> Self {
        match self {
            Self::Plain if std::io::stdout().is_terminal() => Self::TerminalPlain,
            Self::Long if std::io::stdout().is_terminal() => Self::TerminalLong,
            other => other,
        }
    }
}

/// Endpoint-local input to the walk. A filesystem walk on an SSH endpoint
/// receives it over the exactly pinned helper protocol.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Options {
    pub cwd: Option<Vec<u8>>,
    pub root: Option<Vec<u8>>,
    /// Search roots as given; none means the base directory.
    pub paths: Vec<Vec<u8>>,
    pub follow: bool,
    /// The deepest level listed beneath each root; direct children are 1.
    pub depth: Option<u32>,
    pub(crate) sort: Option<Sort>,
    pub limit: Option<usize>,
    /// Gitignore-style lines from `--ignore` and `--ignore-from`, in order.
    pub ignore: Vec<String>,
    pub where_expression: Option<String>,
    pub expression_now: i128,
    pub format: Format,
    /// Explicit `--include` fields; `None` selects the default JSON fields.
    pub include: Option<Vec<Field>>,
}

impl Options {
    /// Check fields against the endpoint: `s3_last_modified` and `etag` exist
    /// only on S3, and `ctime` and symlink targets only on filesystems.
    pub(crate) fn check_fields(&self, s3: bool) -> Result<()> {
        for field in self.include.iter().flatten() {
            match field {
                Field::S3LastModified | Field::Etag if !s3 => {
                    bail!("--include {} requires an S3 endpoint", field.name())
                }
                Field::Ctime | Field::LinkTarget if s3 => bail!(
                    "--include {} requires a filesystem endpoint; S3 does not record it",
                    field.name()
                ),
                _ => {}
            }
        }
        Ok(())
    }

    /// The JSON fields that output carries after `path`.
    pub(crate) fn fields(&self, s3: bool) -> Vec<Field> {
        match &self.include {
            Some(fields) => fields.clone(),
            None if s3 => S3_FIELDS.to_vec(),
            None => FILESYSTEM_FIELDS.to_vec(),
        }
    }
}

/// One listed entry, as output shows it. Each field is `None` when the
/// entry has no such value or the walk did not read it.
#[derive(Default)]
pub(crate) struct Record<'a> {
    pub path: &'a [u8],
    pub kind: &'static str,
    pub size: Option<u64>,
    pub mtime: Option<i64>,
    pub s3_last_modified: Option<i64>,
    pub etag: Option<&'a str>,
    pub mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub ctime: Option<i64>,
    pub link_target: Option<&'a [u8]>,
}

pub(crate) fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::File => "file",
        Kind::Dir => "dir",
        Kind::Symlink => "symlink",
        Kind::Fifo => "fifo",
        Kind::Socket => "socket",
        Kind::CharDev => "char",
        Kind::BlockDev => "block",
        Kind::Other => "other",
    }
}

/// Writes records in the chosen format.
pub(crate) struct Printer {
    format: Format,
    fields: Vec<Field>,
    s3: bool,
}

impl Printer {
    pub(crate) fn new(options: &Options, s3: bool) -> Self {
        Self {
            format: options.format,
            fields: options.fields(s3),
            s3,
        }
    }

    fn write_name(&self, out: &mut impl Write, name: &[u8]) -> std::io::Result<()> {
        if matches!(self.format, Format::TerminalPlain | Format::TerminalLong) {
            out.write_all(crate::output::display_name(name).as_bytes())
        } else {
            out.write_all(name)
        }
    }

    pub(crate) fn write(&self, out: &mut impl Write, record: &Record) -> Result<()> {
        match self.format {
            Format::Plain | Format::TerminalPlain => {
                self.write_name(out, record.path)?;
                out.write_all(b"\n")?;
            }
            Format::Null => {
                out.write_all(record.path)?;
                out.write_all(b"\0")?;
            }
            Format::Long | Format::TerminalLong => {
                let size = match record.size {
                    Some(size) if record.kind != "dir" => crate::progress::human(size),
                    _ => "-".into(),
                };
                let time = if self.s3 {
                    record.s3_last_modified
                } else {
                    record.mtime
                };
                let time = utc(time, self.format == Format::TerminalLong);
                write!(out, "{:<7} {size:>9} {time}  ", record.kind)?;
                self.write_name(out, record.path)?;
                if let Some(target) = record.link_target {
                    out.write_all(b" -> ")?;
                    self.write_name(out, target)?;
                }
                out.write_all(b"\n")?;
            }
            Format::Json => {
                let wants = |field| self.fields.contains(&field);
                let json = Json {
                    path: utf8(record.path, "path")?,
                    kind: wants(Field::Kind).then_some(record.kind),
                    size: record.size.filter(|_| wants(Field::Size)),
                    mtime: record.mtime.filter(|_| wants(Field::Mtime)),
                    s3_last_modified: record
                        .s3_last_modified
                        .filter(|_| wants(Field::S3LastModified)),
                    etag: record.etag.filter(|_| wants(Field::Etag)),
                    mode: record.mode.filter(|_| wants(Field::Mode)),
                    uid: record.uid.filter(|_| wants(Field::Uid)),
                    gid: record.gid.filter(|_| wants(Field::Gid)),
                    ctime: record.ctime.filter(|_| wants(Field::Ctime)),
                    link_target: record
                        .link_target
                        .filter(|_| wants(Field::LinkTarget))
                        .map(|target| utf8(target, "symlink target"))
                        .transpose()?,
                };
                serde_json::to_writer(&mut *out, &json)?;
                out.write_all(b"\n")?;
            }
        }
        Ok(())
    }
}

/// A `--json` line: `path`, then the selected fields the entry has.
#[derive(serde::Serialize)]
struct Json<'a> {
    path: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    kind: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mtime: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    s3_last_modified: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    etag: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mode: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ctime: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    link_target: Option<&'a str>,
}

fn utf8<'a>(bytes: &'a [u8], what: &str) -> Result<&'a str> {
    std::str::from_utf8(bytes).map_err(|_| {
        anyhow::anyhow!(
            "{what} {:?} is not valid UTF-8, which JSON cannot hold exactly; use --null to list raw names",
            String::from_utf8_lossy(bytes)
        )
    })
}

/// Label UTC on terminals, keeping the original column widths in pipes.
fn utc(seconds: Option<i64>, terminal: bool) -> String {
    seconds
        .and_then(|seconds| time::OffsetDateTime::from_unix_timestamp(seconds).ok())
        .map_or_else(
            || format!("{:<width$}", "-", width = if terminal { 23 } else { 19 }),
            |time| {
                format!(
                    "{:04}-{:02}-{:02} {:02}:{:02}:{:02}{}",
                    time.year(),
                    u8::from(time.month()),
                    time.day(),
                    time.hour(),
                    time.minute(),
                    time.second(),
                    if terminal { " UTC" } else { "" }
                )
            },
        )
}

/// The path output shows for `relative` beneath a root shown as `root`.
pub(crate) fn join(root: &[u8], relative: &[u8]) -> Vec<u8> {
    if root.is_empty() {
        return relative.to_vec();
    }
    if relative.is_empty() {
        return root.to_vec();
    }
    let mut joined = Vec::with_capacity(root.len() + 1 + relative.len());
    joined.extend_from_slice(root);
    if !root.ends_with(b"/") {
        joined.push(b'/');
    }
    joined.extend_from_slice(relative);
    joined
}

/// How output shows a root given as `path`: without trailing slashes,
/// except for `/` itself, and empty for the base directory.
pub(crate) fn root_display(path: &[u8]) -> &[u8] {
    let mut end = path.len();
    while end > 1 && path[end - 1] == b'/' {
        end -= 1;
    }
    let trimmed = &path[..end];
    if trimmed == b"." {
        b""
    } else {
        trimmed
    }
}

pub fn run(args: &crate::cli::Args) -> Result<i32> {
    let options = args
        .native
        .find
        .as_deref()
        .context("find options were not parsed")?;
    let mut out = std::io::BufWriter::new(crate::output::command_stdout());
    let unreadable = if args.storage.options.is_some() {
        crate::s3::find::run(args, options, &mut out)?;
        0
    } else if args
        .native
        .locations
        .first()
        .is_some_and(|location| location.is_remote())
    {
        let endpoint = crate::transfer::endpoint(&args.native.locations[0], args)?;
        let mut connection = crate::transfer::connect_ctl(&endpoint, args)?;
        connection.send(crate::proto::Request::NativeFind(options.clone()))?;
        let mut unreadable = 0;
        loop {
            match connection.recv()? {
                crate::proto::Response::NativeFindData(data) => {
                    out.write_all(&data)?;
                    out.flush()?;
                }
                crate::proto::Response::NativeFindUnreadable(message) => {
                    out.flush()?;
                    crate::output::diagnostic!("syq: {message}");
                    unreadable += 1;
                }
                crate::proto::Response::NativeFindDone => break,
                crate::proto::Response::Err(error) => {
                    bail!(
                        "{}: {error}",
                        crate::transfer::source_context(&args.native.locations[0], args)
                    )
                }
                other => bail!("unexpected remote find response: {other:?}"),
            }
        }
        unreadable
    } else {
        write_local(options, &mut Terminal(&mut out))?
    };
    out.flush().context("writing to stdout")?;
    if unreadable > 0 {
        bail!(
            "{unreadable} {} could not be read; the listing is incomplete",
            if unreadable == 1 { "entry" } else { "entries" }
        );
    }
    Ok(0)
}

/// Where a filesystem walk writes: output, and reports of entries it skips.
pub trait Sink: Write {
    /// Report an entry the walk could not read and skipped, after the
    /// output written before it.
    fn unreadable(&mut self, message: String) -> Result<()>;
}

/// Output to stdout, and reports to stderr.
struct Terminal<'a, W>(&'a mut W);

impl<W: Write> Write for Terminal<'_, W> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0.write(data)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

impl<W: Write> Sink for Terminal<'_, W> {
    fn unreadable(&mut self, message: String) -> Result<()> {
        self.0.flush()?;
        crate::output::diagnostic!("syq: {message}");
        Ok(())
    }
}

/// A pinned search root and how output shows it.
struct Selection {
    root: Arc<Root>,
    relative: Vec<u8>,
    expected_leaf: Option<crate::proto::SourceLeafIdentity>,
    _leaf_object: Option<std::fs::File>,
    display: Vec<u8>,
}

/// How long output may wait in a buffer while a walk goes on.
const FLUSH_INTERVAL: Duration = Duration::from_millis(100);
/// The fewest children inspected at a time under a streaming limit, so that
/// a selective filter still inspects names in batches.
const LIMIT_BATCH: usize = 32;
/// Directories partly inspected under a streaming limit that stay open;
/// the others are opened again, and verified, when the walk returns to them.
const RETAINED_DIRECTORIES: usize = 16;

struct Walk<'a, W> {
    out: &'a mut W,
    matches: Matches,
    policy: crate::expression::Policy,
    ignore: Option<Arc<ignore::gitignore::Gitignore>>,
    depth: Option<u32>,
    /// Whether anything needs more of an entry than its path and type.
    metadata: bool,
    read_link_targets: bool,
    skipped: usize,
    /// Pending `Children` that hold their directory open.
    retained: usize,
    /// Computed only when a batch first leaves more children to inspect.
    retain_limit: Option<usize>,
    /// When output was last flushed, and whether any was written since.
    flushed: Instant,
    unflushed: bool,
}

enum Work {
    Entry(Pending),
    /// A directory to read, and its metadata if the walk reads any.
    Directory(PathBytes, Option<Box<RootMetadata>>, u32),
    /// What is left of a wide directory, and its depth.
    Wide(Wide, u32),
    Children(Children),
    Unreadable(String),
}

/// Uninspected siblings left when a streaming limit may stop this directory.
struct Children {
    /// The directory, while it stays open (`RETAINED_DIRECTORIES`).
    directory: Option<std::fs::File>,
    metadata: Option<Box<RootMetadata>>,
    path: PathBytes,
    entries: std::vec::IntoIter<crate::rooted::RootDirectoryEntry>,
    depth: u32,
}

struct Pending {
    entry: Entry,
    metadata: Option<Box<RootMetadata>>,
    depth: u32,
}

/// The walk's order: a directory's contents follow it, and siblings are in
/// byte order. No name contains a NUL.
fn place(path: &[u8]) -> Vec<u8> {
    let separated = |byte: &u8| if *byte == b'/' { 0 } else { *byte };
    path.iter().map(separated).collect()
}

/// List every root on this machine. Output stops at the first error, except
/// that an entry that cannot be read is reported to `out` and skipped;
/// returns how many were.
pub fn write_local(options: &Options, out: &mut impl Sink) -> Result<usize> {
    options.check_fields(false)?;
    if options.depth == Some(0) {
        bail!("--depth must be at least 1");
    }
    let symlink_policy = if options.follow {
        OperatorSymlinkPolicy::FollowAll
    } else {
        OperatorSymlinkPolicy::Refuse
    };
    let paths: Vec<&[u8]> = if options.paths.is_empty() {
        vec![b"."]
    } else {
        options.paths.iter().map(Vec::as_slice).collect()
    };
    let selector = source_selector(options, &paths, symlink_policy)?;
    let mut policy =
        crate::expression::Policy::compile_listing(options.where_expression.as_deref())?;
    policy.now = options.expression_now;
    let read_link_targets = matches!(options.format, Format::Long | Format::TerminalLong)
        || policy.selection.is_some()
        || options
            .include
            .as_ref()
            .is_some_and(|fields| fields.contains(&Field::LinkTarget));
    let mut walk = Walk {
        out,
        matches: Matches::new(options, false),
        metadata: read_link_targets
            || options.format == Format::Json
            || options.sort.is_some_and(Sort::reads_metadata),
        read_link_targets,
        policy,
        ignore: crate::scan::build_ignore(&options.ignore)?.map(Arc::new),
        depth: options.depth,
        skipped: 0,
        retained: 0,
        retain_limit: None,
        flushed: Instant::now(),
        unflushed: false,
    };
    // Check every root before writing anything, so that a missing one
    // fails before any output. Each is pinned again to list it, so many
    // roots do not hold descriptors open.
    for path in &paths {
        select(&selector, path, options.follow)?;
    }
    for path in &paths {
        if walk.matches.full() {
            break;
        }
        let selection = select(&selector, path, options.follow)?;
        walk.root(selection)?;
    }
    walk.matches.finish(walk.out)?;
    Ok(walk.skipped)
}

fn source_selector(
    options: &Options,
    paths: &[&[u8]],
    symlink_policy: OperatorSymlinkPolicy,
) -> Result<SourceSelector> {
    if options.cwd.is_some() && options.root.is_some() {
        bail!("--cwd and --root are mutually exclusive");
    }
    let base = SourceRootBase {
        path: options.root.clone().or_else(|| options.cwd.clone()),
        confined: options.root.is_some(),
    };
    base.validate()?;
    for path in paths {
        crate::cli::validate_native_source_selector(path, base.confined)?;
    }
    let needs_base = paths
        .iter()
        .any(|path| !crate::fsops::resolve(path).is_absolute());
    SourceSelector::new(&base, None, symlink_policy, needs_base)
}

fn select(selector: &SourceSelector, path: &[u8], follow: bool) -> Result<Selection> {
    let resolved = crate::fsops::resolve(path);
    let pinned = selector.resolve(&resolved, follow, || {
        // A URL spelling can also be a valid filesystem path. Offer the
        // endpoint form only when looking up that literal path fails.
        if let Some(endpoint) = std::str::from_utf8(path)
            .ok()
            .and_then(|text| crate::s3::prefix::Endpoint::parse(text).ok())
        {
            let host = endpoint.host();
            let operand = endpoint.path.as_deref()
                .and_then(|key| crate::transfer::shell_word(key.as_bytes()))
                .map(|key| format!(" -- {key}"))
                .unwrap_or_default();
            return format!(
                "cannot list {} as a filesystem path. For object storage use syq ls --on {host}{operand}",
                display(path)
            );
        }
        format!("cannot list {}", display(path))
    })?;
    let source = PinnedSource::new(pinned, false)?;
    Ok(Selection {
        root: Arc::new(Root::from_directory(source.directory)?),
        relative: source.relative,
        expected_leaf: source.expected_leaf,
        _leaf_object: source.object,
        display: root_display(path).to_vec(),
    })
}

impl<W: Sink> Walk<'_, W> {
    fn root(&mut self, selection: Selection) -> Result<()> {
        let (metadata, mut entry) = crate::scan::read_selected_root(
            &selection.root,
            &selection.relative,
            selection.expected_leaf.as_ref(),
        )?;
        if entry.kind != Kind::Dir {
            // A named non-directory is listed by itself, at depth 1.
            if crate::scan::selected_file_is_ignored(self.ignore.as_deref(), &selection.display) {
                return Ok(());
            }
            if !self.read_link_targets {
                entry.link = None;
            }
            return self.emit(
                &selection.root,
                &selection.relative,
                &selection.display,
                &entry,
                1,
            );
        }
        let ignore = self.ignore.clone();
        let reading = Reading {
            root: &selection.root,
            base: &selection.relative,
            ignore: ignore.as_deref(),
            metadata: self.metadata,
            link_targets: self.read_link_targets,
            depth: self.depth,
            place,
        };
        // A walk that may stop early reads only what it comes to.
        if self.matches.streaming_limit().is_some() {
            self.walk(&selection, &reading, metadata, None)
        } else {
            with_reader(reading.clone(), |reader| {
                self.walk(&selection, &reading, metadata, Some(reader))
            })
        }
    }

    /// List what the selected directory holds. `metadata` is its own.
    fn walk(
        &mut self,
        selection: &Selection,
        reading: &Reading<'_>,
        metadata: RootMetadata,
        mut reader: Option<&mut Reader<'_, '_, '_>>,
    ) -> Result<()> {
        let mut pending = vec![Work::Directory(Vec::new(), Some(Box::new(metadata)), 0)];
        self.retained = 0;
        while let Some(work) = pending.pop() {
            let Pending {
                entry,
                metadata,
                depth,
            } = match work {
                Work::Entry(item) => item,
                Work::Unreadable(message) => {
                    self.report_unreadable(message)?;
                    continue;
                }
                Work::Directory(path, metadata, depth) => {
                    if let Some(reader) = reader.as_deref_mut() {
                        let contents = reader.take(&path, metadata.as_deref(), depth);
                        self.push_contents(selection, &path, contents, depth, &mut pending)?;
                    } else {
                        self.push_children(
                            selection,
                            reading,
                            (path, metadata, depth),
                            &mut pending,
                        )?;
                    }
                    continue;
                }
                Work::Wide(mut wide, depth) => {
                    let reader = reader.as_deref_mut().expect("a reader found it");
                    if let Some(contents) = reader.take_part(&mut wide) {
                        let path = wide.path().to_vec();
                        pending.push(Work::Wide(wide, depth));
                        self.push_contents(selection, &path, contents, depth, &mut pending)?;
                    }
                    continue;
                }
                Work::Children(mut children) => {
                    let directory = match children.directory.take() {
                        Some(directory) => {
                            self.retained -= 1;
                            directory
                        }
                        None => match reading.open(&children.path, children.metadata.as_deref()) {
                            Ok(directory) => directory,
                            Err(error) => {
                                self.report_unreadable(format!(
                                    "cannot read directory {}: {error:#}",
                                    display(&join(&selection.display, &children.path))
                                ))?;
                                continue;
                            }
                        },
                    };
                    self.inspect_children(selection, reading, directory, children, &mut pending)?;
                    continue;
                }
            };
            self.emit(
                &selection.root,
                &join(&selection.relative, &entry.path),
                &join(&selection.display, &entry.path),
                &entry,
                depth,
            )?;
            if self.matches.full() {
                break;
            }
            self.pace()?;
            if entry.kind == Kind::Dir && self.depth.is_none_or(|max| depth < max) {
                pending.push(Work::Directory(entry.path, metadata, depth));
            }
        }
        Ok(())
    }

    /// Queue what the directory `path` at `depth` holds, in byte order. A
    /// directory or child that cannot be read is reported and skipped.
    fn push_contents(
        &mut self,
        selection: &Selection,
        path: &[u8],
        contents: Contents,
        depth: u32,
        pending: &mut Vec<Work>,
    ) -> Result<()> {
        let entries = match contents {
            Contents::Listed { entries, .. } => entries,
            Contents::Wide(wide) => {
                pending.push(Work::Wide(wide, depth));
                return Ok(());
            }
            Contents::Failed(error) => {
                return self.skip_directory(selection, path, depth, error);
            }
        };
        let start = pending.len();
        pending.reserve(entries.iter().map(Vec::len).sum());
        for found in entries.into_iter().flatten() {
            match found {
                Ok((entry, metadata)) => pending.push(Work::Entry(Pending {
                    entry,
                    metadata,
                    depth: depth + 1,
                })),
                Err((path, error)) => self.report_unreadable(format!(
                    "cannot read {}: {error:#}",
                    display(&join(&selection.display, &path))
                ))?,
            }
        }
        pending[start..].reverse();
        Ok(())
    }

    /// Report the directory `path` at `depth`, which cannot be read. The walk
    /// goes on unless that is where it starts.
    fn skip_directory(
        &mut self,
        selection: &Selection,
        path: &[u8],
        depth: u32,
        error: anyhow::Error,
    ) -> Result<()> {
        let shown = match join(&selection.display, path) {
            path if path.is_empty() => ".".to_owned(),
            path => display(&path),
        };
        if depth == 0 {
            return Err(error.context(format!("cannot read directory {shown}")));
        }
        self.report_unreadable(format!("cannot read directory {shown}: {error:#}"))
    }

    /// `push_contents` for a directory read without a reader, under a
    /// streaming limit.
    fn push_children(
        &mut self,
        selection: &Selection,
        reading: &Reading<'_>,
        (path, metadata, depth): (PathBytes, Option<Box<RootMetadata>>, u32),
        pending: &mut Vec<Work>,
    ) -> Result<()> {
        let listed = reading
            .open(&path, metadata.as_deref())
            .and_then(|directory| {
                let entries = reading.root.read_open_directory_entries(&directory)?;
                Ok((directory, entries))
            });
        let (directory, mut entries) = match listed {
            Ok(listed) => listed,
            Err(error) => return self.skip_directory(selection, &path, depth, error),
        };
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        reading.drop_ignored(&path, &mut entries);
        let children = Children {
            directory: None,
            metadata,
            path,
            entries: entries.into_iter(),
            depth,
        };
        self.inspect_children(selection, reading, directory, children, pending)
    }

    /// Queue a batch of the children that `children` has left in `directory`,
    /// and then the rest.
    fn inspect_children(
        &mut self,
        selection: &Selection,
        reading: &Reading<'_>,
        directory: std::fs::File,
        mut children: Children,
        pending: &mut Vec<Work>,
    ) -> Result<()> {
        let start = pending.len();
        let count = self
            .matches
            .streaming_limit()
            .unwrap_or(usize::MAX)
            .max(LIMIT_BATCH)
            .min(children.entries.len());
        let entries = &children.entries.as_slice()[..count];
        pending.reserve(entries.len());
        // Inspect a bounded chunk at a time, so a wide directory holds one
        // chunk's results beside its pending entries rather than a second copy.
        for chunk in entries.chunks(crate::scan::FIRST_BATCH) {
            let inspected = reading.entries(&directory, &children.path, chunk, true);
            for (name, inspected) in chunk.iter().zip(inspected) {
                let (entry, metadata) = match inspected {
                    Ok(inspected) => inspected,
                    Err((path, error)) => {
                        // The walk may reach its last match before this name.
                        pending.push(Work::Unreadable(format!(
                            "cannot read {}: {error:#}",
                            display(&join(&selection.display, &path))
                        )));
                        continue;
                    }
                };
                if reading.ignores_found(name, &entry) {
                    continue;
                }
                pending.push(Work::Entry(Pending {
                    entry,
                    metadata,
                    depth: children.depth + 1,
                }));
            }
        }
        if count < children.entries.len() {
            children.entries.nth(count - 1);
            let limit = self.retain_limit.get_or_insert_with(|| {
                // Leave headroom for root-relative opens, readdir and attribute
                // reads, accounting for descriptors inherited by the process.
                crate::resources::Descriptors::current().map_or(0, |fds| {
                    fds.limit
                        .saturating_sub(fds.open)
                        .saturating_sub(8)
                        .min(RETAINED_DIRECTORIES as u64) as usize
                })
            });
            if self.retained < *limit {
                self.retained += 1;
                children.directory = Some(directory);
            }
            pending.push(Work::Children(children));
        }
        pending[start..].reverse();
        Ok(())
    }

    fn report_unreadable(&mut self, message: String) -> Result<()> {
        self.out.unreadable(message)?;
        self.skipped += 1;
        Ok(())
    }

    /// Flush what was written since the last flush if that was a while
    /// ago, so that output shows while a slow walk goes on.
    fn pace(&mut self) -> Result<()> {
        if self.unflushed && self.flushed.elapsed() >= FLUSH_INTERVAL {
            self.out.flush()?;
            self.flushed = Instant::now();
            self.unflushed = false;
        }
        Ok(())
    }

    /// Whether `--where` selects an entry whose filter reads extended
    /// attributes, or `None` when they could not be read; that is reported
    /// and the entry is skipped.
    fn match_xattrs(
        &mut self,
        root: &Root,
        relative: &[u8],
        path: &[u8],
        file: &crate::expression::File,
        entry: &Entry,
    ) -> Result<Option<bool>> {
        use crate::expression::{Facts, ListingFields, Need, Xattrs};
        use std::os::unix::fs::MetadataExt;
        let mut xattrs = Xattrs::default();
        let mut handle = None;
        loop {
            let error = match self.policy.listing_match(
                Facts::Complete(file),
                path,
                ListingFields::Local(&xattrs),
            ) {
                Ok(selected) => return Ok(Some(selected)),
                Err(error) => error,
            };
            let (name, presence) = match error.downcast::<Need>()? {
                Need::Xattr(name) => (name, false),
                Need::HasXattr(name) => (name, true),
                need => bail!("internal error: {need} for a filesystem entry"),
            };
            let read = (|| {
                // macOS cannot open a socket, so its attributes read as
                // absent there.
                let socket = cfg!(target_os = "macos") && entry.kind == Kind::Socket;
                if handle.is_none() && !socket {
                    let opened = root.open_metadata(&RelativePath::new(relative)?)?;
                    let stat = opened.metadata()?;
                    anyhow::ensure!(
                        (stat.dev(), stat.ino()) == (entry.dev, entry.ino),
                        "changed while listing"
                    );
                    handle = Some(opened);
                }
                let Some(file) = &handle else {
                    xattrs.values.insert(name, None);
                    return Ok(());
                };
                if presence {
                    let present = crate::inode_metadata::has_xattr(file, &name)?;
                    xattrs.present.insert(name, present);
                } else {
                    let value = crate::inode_metadata::read_xattr(file, &name)?;
                    xattrs.values.insert(name, value);
                }
                Ok::<_, anyhow::Error>(())
            })();
            if let Err(error) = read {
                self.report_unreadable(format!(
                    "cannot read extended attributes of {}: {error:#}",
                    display(path)
                ))?;
                return Ok(None);
            }
        }
    }

    fn emit(
        &mut self,
        root: &Root,
        relative: &[u8],
        path: &[u8],
        entry: &Entry,
        depth: u32,
    ) -> Result<()> {
        if self.policy.selection.is_some() {
            let file = crate::expression::file_from_entry(entry);
            let selected = if self.policy.requirements().needs_xattrs {
                self.match_xattrs(root, relative, path, &file, entry)?
            } else {
                Some(self.policy.selects_listing(&file, path)?)
            };
            if selected != Some(true) {
                return Ok(());
            }
        }
        self.unflushed = true;
        let size = (entry.kind == Kind::File).then_some(entry.size);
        self.matches.push(
            self.out,
            &Record {
                path,
                kind: kind_name(entry.kind),
                size,
                mtime: Some(entry.mtime),
                s3_last_modified: None,
                etag: None,
                mode: Some(entry.mode & 0o7777),
                uid: Some(entry.uid),
                gid: Some(entry.gid),
                ctime: Some(entry.ctime),
                link_target: entry.link.as_deref(),
            },
            || depth as usize,
            size,
            Some((entry.mtime, entry.mtime_nsec)),
        )
    }
}

fn display(path: &[u8]) -> String {
    crate::output::display_name(path).into_owned()
}

#[cfg(test)]
mod tests;
