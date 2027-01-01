//! `syq map`: print source selections as NDJSON mappings, one JSON object per line.
//!
//! Emission is read-only and destination-independent by design:
//! `dst` values are relative to the target container, so the same manifest
//! can be executed against any target with `syq cp --mapping`. Only `--as`
//! changes emitted values, by placing the single selected root at a chosen
//! container-relative path. Names must
//! be valid UTF-8; a non-UTF-8 name aborts emission with an error so that
//! text transforms downstream cannot silently corrupt a base64 value.

use anyhow::{anyhow, bail, Context, Result};
use serde::Serialize;
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs::File;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;

use crate::cli::{native_basename, Args, SourceSelection};
use crate::fsops::{joined, PinnedSource, SourceSelector};
use crate::proto::{Entry, Kind, OperatorSymlinkPolicy, SourceLeafIdentity, SourceRootBase};
use crate::rooted::{PinnedPath, Root, OPERATOR_SYMLINK_FOLLOW_ADVICE};
use crate::scan::ahead::{Directory, Order, Reader, Reading};

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum, serde::Serialize, serde::Deserialize,
)]
#[value(rename_all = "snake_case")]
pub enum Field {
    Kind,
    Size,
    Mtime,
    S3LastModified,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Source {
    pub path: Vec<u8>,
    pub selection: SourceSelection,
}

/// Endpoint-local input to the map walker. This travels only over the exactly
/// pinned helper protocol; manifests remain independent of helper versions.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Options {
    pub cwd: Option<Vec<u8>>,
    pub root: Option<Vec<u8>>,
    pub target: Option<Vec<u8>>,
    pub sources: Vec<Source>,
    pub follow: bool,
    pub include: Vec<Field>,
    pub where_expression: Option<String>,
    pub expression_now: i128,
}

impl Options {
    pub fn from_args(args: &Args) -> Self {
        Self {
            cwd: args.native.map_cwd.clone(),
            root: args.native.map_root.clone(),
            target: args.native.map_target.clone(),
            sources: args
                .native
                .locations
                .iter()
                .map(|location| Source {
                    path: location.path.clone(),
                    selection: location.selection,
                })
                .collect(),
            follow: args.follows_native_source_paths(),
            include: args.native.map_include.clone(),
            where_expression: args.selection.where_expression.clone(),
            expression_now: args.selection.expressions.now,
        }
    }

    pub fn destinations(&self) -> Result<Vec<Vec<u8>>> {
        let mut names = HashSet::new();
        self.sources
            .iter()
            .map(|source| {
                if source.selection == SourceSelection::Contents {
                    return Ok(Vec::new());
                }
                let destination = match &self.target {
                    Some(target) => target.clone(),
                    None => native_basename(&source.path)
                        .context("named source has no target basename")?
                        .to_vec(),
                };
                crate::mapping::validate_manifest_path(&destination, "dst")?;
                if !names.insert(destination.clone()) {
                    bail!(
                        "two selectors map to the same destination name {:?}",
                        String::from_utf8_lossy(&destination)
                    );
                }
                Ok(destination)
            })
            .collect()
    }
}

pub struct Emitter<'a, W> {
    pub out: &'a mut W,
    pub fields: &'a [Field],
    pub(crate) policy: crate::expression::Policy,
}

impl<W: Write> Emitter<'_, W> {
    pub fn entry(
        &mut self,
        src: &[u8],
        dst: &[u8],
        kind: Option<&str>,
        size: Option<u64>,
        mtime: Option<i64>,
        s3_last_modified: Option<i64>,
    ) -> Result<()> {
        crate::mapping::validate_manifest_path(src, "src")?;
        let (src, dst) = if src == dst {
            let path = utf8(src)?;
            (path, path)
        } else {
            crate::mapping::validate_manifest_path(dst, "dst")?;
            (utf8(src)?, utf8(dst)?)
        };
        let record = MapRecord {
            src: tagged(src),
            dst: tagged(dst),
            kind: kind.filter(|_| self.fields.contains(&Field::Kind)),
            size: size.filter(|_| self.fields.contains(&Field::Size)),
            mtime: mtime.filter(|_| self.fields.contains(&Field::Mtime)),
            s3_last_modified: s3_last_modified
                .filter(|_| self.fields.contains(&Field::S3LastModified)),
        };
        serde_json::to_writer(&mut *self.out, &record).context("writing mapping to stdout")?;
        self.out
            .write_all(b"\n")
            .context("writing mapping to stdout")?;
        Ok(())
    }
}

#[derive(Serialize)]
struct TaggedPath<'a> {
    encoding: &'static str,
    value: &'a str,
}

#[derive(Serialize)]
struct MapRecord<'a> {
    src: TaggedPath<'a>,
    dst: TaggedPath<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kind: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mtime: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    s3_last_modified: Option<i64>,
}

struct MapSelection {
    root: Arc<Root>,
    relative: Vec<u8>,
    expected_leaf: Option<SourceLeafIdentity>,
    _leaf_object: Option<File>,
    emitted_source: Vec<u8>,
}

/// What is left of a walk, the next last.
enum Work {
    /// An entry, with its directory if it is one.
    Entry(Row, Option<Arc<Directory>>),
    /// A filter failure, reported in its place in walk order.
    Failed(anyhow::Error),
    /// A directory to read.
    Directory(Arc<Directory>),
}

pub fn run(args: &Args) -> Result<i32> {
    let options = Options::from_args(args);
    let mut out = std::io::BufWriter::new(crate::output::command_stdout());
    if args.storage.options.is_some() {
        crate::s3::map::run(args, &options, &mut out)?;
    } else if args.native.locations[0].is_remote() {
        let endpoint = crate::transfer::endpoint(&args.native.locations[0], args)?;
        let mut connection = crate::transfer::connect_ctl(&endpoint, args)?;
        connection.send(crate::proto::Request::NativeMap(options))?;
        loop {
            match connection.recv()? {
                crate::proto::Response::NativeMapData(data) => out.write_all(&data)?,
                crate::proto::Response::NativeMapDone => break,
                crate::proto::Response::Err(error) => {
                    bail!(
                        "{}: {error}",
                        crate::transfer::source_context(&args.native.locations[0], args)
                    )
                }
                other => bail!("unexpected remote map response: {other:?}"),
            }
        }
    } else {
        write_local(&options, &mut out)?;
    }
    out.flush().context("writing mapping to stdout")?;
    Ok(0)
}

pub fn write_local(options: &Options, out: &mut impl Write) -> Result<()> {
    let follow_src = options.follow;
    let symlink_policy = if follow_src {
        OperatorSymlinkPolicy::FollowAll
    } else {
        OperatorSymlinkPolicy::Refuse
    };
    let selector = source_selector(options, symlink_policy)?;
    let destinations = options.destinations()?;
    let mut policy = crate::expression::Policy::compile(options.where_expression.as_deref(), None)?;
    policy.now = options.expression_now;
    let mut emitter = Emitter {
        out,
        fields: &options.include,
        policy,
    };
    // Check every selector before writing anything: a mapping cut short by a
    // later selector's error still reads as complete to `syq cp --mapping-fd 0`
    // when the shell ignores the producer's status. Each selection is pinned
    // again to emit it, so many selectors do not hold descriptors open.
    let mut links = Vec::new();
    for location in &options.sources {
        let selection = pin_selection(&selector, location, follow_src)?;
        let (_, root) = selected_root(&selection)?;
        if crate::transfer::refuses_named_symlink(location.selection, root.kind) {
            links.push(location.path.as_slice());
        } else {
            check_selected_root(location, root.kind)?;
        }
    }
    if !links.is_empty() {
        return Err(crate::transfer::named_symlink_sources_error(
            &links,
            options.sources.len(),
        ));
    }
    for (location, destination) in options.sources.iter().zip(destinations) {
        let selection = pin_selection(&selector, location, follow_src)?;
        hold_map_selection_for_test()?;
        emit_selection(location, selection, &destination, &mut emitter)?;
    }
    Ok(())
}

fn source_selector(
    args: &Options,
    symlink_policy: OperatorSymlinkPolicy,
) -> Result<SourceSelector> {
    if args.cwd.is_some() && args.root.is_some() {
        bail!("--cwd and --root are mutually exclusive");
    }
    let base = SourceRootBase {
        path: args.root.clone().or_else(|| args.cwd.clone()),
        confined: args.root.is_some(),
    };
    base.validate()?;
    for location in &args.sources {
        crate::cli::validate_native_source_selector(&location.path, base.confined)?;
    }
    let needs_base = args
        .sources
        .iter()
        .any(|location| !crate::fsops::resolve(&location.path).is_absolute());
    SourceSelector::new(&base, None, symlink_policy, needs_base)
}

fn pin_selection(
    selector: &SourceSelector,
    location: &Source,
    follow_src: bool,
) -> Result<MapSelection> {
    let path = crate::fsops::resolve(&location.path);
    let pinned = selector.resolve(&path, follow_src, || {
        format!("cannot map {}", crate::output::display_name(&location.path))
    })?;
    if location.selection == SourceSelection::Contents
        && matches!(&pinned, PinnedPath::Leaf(leaf) if leaf.metadata().is_symlink())
    {
        bail!(
            "--srcs-in {} is a symlink; {OPERATOR_SYMLINK_FOLLOW_ADVICE}",
            display(&location.path)
        );
    }
    let source = PinnedSource::new(pinned, true)?;
    let emitted_source = emitted_source(location, source.resolved_relative.as_deref())?;
    Ok(MapSelection {
        root: Arc::new(Root::from_directory(source.directory)?),
        relative: source.relative,
        expected_leaf: source.expected_leaf,
        _leaf_object: source.object,
        emitted_source,
    })
}

fn emitted_source(location: &Source, resolved_relative: Option<&[u8]>) -> Result<Vec<u8>> {
    if location.selection == SourceSelection::Contents {
        return Ok(Vec::new());
    }
    let resolved_relative = resolved_relative.with_context(|| {
        format!(
            "source {} resolves outside the mapping source base; choose a source base that contains it",
            display(&location.path)
        )
    })?;
    if resolved_relative.is_empty() {
        bail!(
            "source {} resolves to the source base itself; select its contents instead",
            display(&location.path)
        );
    }
    Ok(resolved_relative.to_vec())
}

fn selected_root(selection: &MapSelection) -> Result<(crate::rooted::RootMetadata, Entry)> {
    crate::scan::read_selected_root(
        &selection.root,
        &selection.relative,
        selection.expected_leaf.as_ref(),
    )
}

/// Check a selected root's type against its selector.
fn check_selected_root(location: &Source, kind: Kind) -> Result<()> {
    if location.selection == SourceSelection::Contents {
        if kind != Kind::Dir {
            bail!("--srcs-in {} is not a directory", display(&location.path));
        }
        return Ok(());
    }
    crate::transfer::validate_native_source_type(&location.path, location.selection, kind)
}

fn emit_selection(
    location: &Source,
    selection: MapSelection,
    destination_prefix: &[u8],
    out: &mut Emitter<'_, impl Write>,
) -> Result<()> {
    let (metadata, root_entry) = selected_root(&selection)?;
    check_selected_root(location, root_entry.kind)?;
    let directory = root_entry.kind == Kind::Dir;
    if location.selection != SourceSelection::Contents {
        let src = &selection.emitted_source;
        if let Some(row) = Row::selected(&out.policy, src, root_entry)? {
            row.write(out, src, destination_prefix)?;
        }
    }
    if !directory {
        return Ok(());
    }
    walk_directory(
        (selection.root, selection.relative),
        metadata,
        &selection.emitted_source,
        destination_prefix,
        out,
    )
}

/// Emit a descriptor-relative, byte-sorted depth-first walk of the directory at
/// a path beneath a root, whose directories are read ahead as `syq find` does.
/// Pending entries hold no descriptor, so deep trees do not consume one for
/// each component, and each directory must still be the one that was seen in
/// its parent when it is opened.
fn walk_directory(
    (root, relative): (Arc<Root>, Vec<u8>),
    metadata: crate::rooted::RootMetadata,
    source_prefix: &[u8],
    destination_prefix: &[u8],
    out: &mut Emitter<'_, impl Write>,
) -> Result<()> {
    let mut reader = Reader::new(Reading {
        bases: vec![(root, relative, Some(metadata.dev))],
        ignore: None,
        report_ignored: false,
        link_targets: out.policy.uses_source_link_target(),
        depth: None,
        selects: None,
        order: Order::Nested,
        hold: None,
    });
    // Both prefixes are empty with --srcs-in. A named source may also
    // have the same path on both sides.
    let same = source_prefix == destination_prefix;
    let (mut src, mut dst) = (Vec::new(), Vec::new());
    let mut pending = vec![Work::Directory(reader.start(b"", metadata))];
    while let Some(work) = pending.pop() {
        match work {
            Work::Failed(error) => return Err(error),
            Work::Entry(row, directory) => {
                let relative = &row.path;
                let source = joined(source_prefix, relative, &mut src);
                let destination = if same {
                    source
                } else {
                    joined(destination_prefix, relative, &mut dst)
                };
                row.write(out, source, destination)?;
                pending.extend(directory.map(Work::Directory));
            }
            Work::Directory(directory) => {
                // Take all that is in a directory before printing any of it,
                // also where that comes in parts, so that an entry that cannot
                // be read leaves out its siblings too.
                let start = pending.len();
                let mut failed = false;
                reader.take_whole(&directory, |found| {
                    let (entry, directory, ..) = found.map_err(|(_, error)| error)?;
                    // Finish inspection even after a filter error, but don't
                    // evaluate more conditions that the walk won't reach.
                    if failed {
                        return Ok(());
                    }
                    match Row::selected(&out.policy, source_prefix, entry) {
                        Ok(Some(row)) => pending.push(Work::Entry(row, directory)),
                        Ok(None) => {}
                        Err(error) => {
                            pending.push(Work::Failed(error));
                            failed = true;
                        }
                    }
                    Ok(())
                })?;
                pending[start..].reverse();
            }
        }
    }
    Ok(())
}

#[cfg(debug_assertions)]
fn hold_map_selection_for_test() -> Result<()> {
    crate::fsops::test_race_barrier(
        "SYQ_TEST_MAP_SELECTION_READY_FILE",
        "SYQ_TEST_MAP_SELECTION_CONTINUE_FILE",
        "map selection",
    )
}

#[cfg(not(debug_assertions))]
fn hold_map_selection_for_test() -> Result<()> {
    Ok(())
}

/// After selection the mapping needs neither the rest of the metadata
/// nor the target of a symlink.
struct Row {
    path: Vec<u8>,
    kind: Kind,
    size: u64,
    mtime: i64,
}

impl Row {
    fn selected(
        policy: &crate::expression::Policy,
        root: &[u8],
        entry: Entry,
    ) -> Result<Option<Self>> {
        if policy.selection.is_some()
            && !policy.selects(
                &crate::expression::file_from_entry(&entry),
                crate::expression::source_path(root, &entry.path),
            )?
        {
            return Ok(None);
        }
        Ok(Some(Self {
            path: entry.path,
            kind: entry.kind,
            size: entry.size,
            mtime: entry.mtime,
        }))
    }

    fn write(&self, out: &mut Emitter<'_, impl Write>, src: &[u8], dst: &[u8]) -> Result<()> {
        let kind = match self.kind {
            Kind::Dir => "dir",
            Kind::File => "file",
            Kind::Symlink => "symlink",
            _ => "special",
        };
        out.entry(
            src,
            dst,
            Some(kind),
            (self.kind == Kind::File).then_some(self.size),
            (self.kind == Kind::File).then_some(self.mtime),
            None,
        )
    }
}

fn tagged(value: &str) -> TaggedPath<'_> {
    TaggedPath {
        encoding: "utf-8",
        value,
    }
}

fn utf8(path: &[u8]) -> Result<&str> {
    std::str::from_utf8(path).map_err(|_| {
        anyhow!(
            "name {:?} is not valid UTF-8; syq map emits UTF-8 mappings only",
            String::from_utf8_lossy(path)
        )
    })
}

fn display(path: &[u8]) -> String {
    Path::new(OsStr::from_bytes(path)).display().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Everything in a directory has been read before any of it is printed, also
    /// in one that is read in parts, so an entry that goes missing meanwhile
    /// cannot leave a mapping with some of its siblings.
    #[test]
    fn a_wide_directory_is_read_whole_before_any_of_it_is_printed() {
        /// Removes a file once output starts.
        struct Removing(Vec<u8>, Option<std::path::PathBuf>);
        impl Write for Removing {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                if let Some(path) = self.1.take() {
                    std::fs::remove_file(path)?;
                }
                self.0.write(data)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let temp = crate::test_support::tempdir().unwrap();
        let names = (0..6000).map(|index| format!("f{index:04}"));
        let names: Vec<_> = names.collect();
        for name in &names {
            std::fs::write(temp.path().join(name), "").unwrap();
        }
        let options = Options {
            cwd: None,
            root: None,
            target: None,
            sources: vec![Source {
                path: temp.path().as_os_str().as_bytes().to_vec(),
                selection: SourceSelection::Contents,
            }],
            follow: false,
            include: Vec::new(),
            where_expression: None,
            expression_now: 0,
        };
        let last = temp.path().join(names.last().unwrap());
        let mut out = Removing(Vec::new(), Some(last.clone()));
        write_local(&options, &mut out).unwrap();
        assert!(!last.exists());
        let lines = out
            .0
            .split(|&byte| byte == b'\n')
            .filter(|line| !line.is_empty());
        let printed = lines.map(|line| {
            let line: serde_json::Value = serde_json::from_slice(line).unwrap();
            line["dst"]["value"].as_str().unwrap().to_owned()
        });
        assert_eq!(printed.collect::<Vec<_>>(), names);
    }

    /// A helper receives map options over the wire, so it checks selectors
    /// itself, as source registration does, instead of relying on the
    /// client's command-line checks.
    #[test]
    fn helper_refuses_empty_nul_and_absolute_confined_selectors() {
        let temp = crate::test_support::tempdir().unwrap();
        let base = temp.path().as_os_str().as_bytes().to_vec();
        let refused = |path: &[u8], root: Option<Vec<u8>>| {
            let options = Options {
                cwd: None,
                root,
                target: None,
                sources: vec![Source {
                    path: path.to_vec(),
                    selection: SourceSelection::Named,
                }],
                follow: false,
                include: Vec::new(),
                where_expression: None,
                expression_now: 0,
            };
            let mut out = Vec::new();
            let error = write_local(&options, &mut out).unwrap_err();
            assert!(out.is_empty());
            format!("{error:#}")
        };
        assert_eq!(refused(b"", None), "source selectors may not be empty");
        assert_eq!(refused(b"a\0b", None), "source selector contains NUL");
        assert!(refused(&base, Some(base.clone())).contains("beneath --root must be relative"));
    }
}
