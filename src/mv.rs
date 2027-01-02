//! `syq mv`: rename where one filesystem holds both ends, otherwise copy and
//! then remove.
//!
//! A local move first refuses a destination that overlaps a source: the same
//! entry, a destination inside a source, or a source inside the destination,
//! compared by device and inode, since the removal would delete the copy.
//!
//! Each source that can be is renamed: one on the destination's filesystem
//! whose name is free there, or, with `--if-exists=update`, taken by an
//! entry that a rename may replace. The others take the copy path, whose
//! `syq cp` reports problems as a copy would; so does everything when a
//! check fails, or when the first rename turns out not to be possible.
//!
//! The copy path first starts the `syq rm` that removes the sources, which
//! lists what they hold and waits. Then it runs `syq cp` with the same
//! arguments, comparing the contents of destination files that already
//! exist, and reads its result stream. There the copy tells which sources it
//! has copied, which goes on to the removal. Only when the copy's terminal
//! record says it succeeded with no errors, left nothing out, and was not a
//! preview does it let the removal begin, which then removes the entries that
//! were both listed and copied: every one of them is at the destination.
//! Entries created in the sources meanwhile, or away when the copy looked,
//! stay, and so do the directories that hold them. A failed or partial copy
//! removes nothing, and a preview only previews the removal.
//!
//! Where only some sources need the copy, the others are renamed between
//! that copy and its removal, if they are still what they were. Whether a
//! source can be renamed is settled before anything changes, as far as that
//! can be known. Once a part of the move has run, a rename that fails ends
//! it, removes nothing, and says which sources are left: no other copy
//! starts, because the paths given may lead elsewhere by then.
//!
//! SIGINT, SIGTERM and SIGHUP pass on to the `syq rm` and `syq cp` it runs;
//! once they have ended, so does `syq mv`, by the same signal.
mod report;
use crate::cli::mv::Request;
use crate::cli::{Args, Existence, IfExists, Location, Placement, SourceSelection, WidenDirs};
use crate::proto::OperatorSymlinkPolicy;
use crate::rooted::{OperatorFinalComponent, OperatorResolver, PinnedPath, RootMetadata};
use anyhow::{bail, Context, Result};
pub(crate) use report::check_results_file;
use report::Report;
use std::collections::{HashMap, HashSet};
use std::ffi::{CString, OsStr, OsString};
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// An invalid command line, reported with status 2 as other commands do.
#[derive(Debug)]
pub(crate) struct Usage(String);

impl std::fmt::Display for Usage {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for Usage {}

/// Mark a parsing failure as a usage error; clap's own errors keep their
/// formatting and status.
fn usage(error: anyhow::Error) -> anyhow::Error {
    if error.is::<clap::Error>() {
        error
    } else {
        Usage(format!("{error:#}")).into()
    }
}

/// A `syq` command of this build. `inherit` lists descriptors the child keeps
/// at the same numbers; the parent passes those numbers in its arguments.
fn child(arguments: Vec<OsString>, inherit: Vec<RawFd>) -> io::Result<Command> {
    use std::os::unix::process::CommandExt as _;
    let mut command = crate::process::self_command()?;
    command.args(arguments);
    if crate::output::results_on_stdout() {
        // The children use private result pipes. Their ordinary messages
        // must never reach the caller's NDJSON stream.
        command.stdout(io::stderr());
    }
    // The command that started this one shows any update reminder.
    command.env("SYQ_NO_UPDATE_CHECK", "1");
    // SAFETY: fcntl is async-signal-safe, and the closure does not allocate.
    unsafe {
        command.pre_exec(move || {
            for fd in &inherit {
                if libc::fcntl(*fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    Ok(command)
}

pub(crate) fn run(argv: &[OsString]) -> Result<i32> {
    // The SDK validates our pipe before writing the caller's file. Its
    // private prefix lends us that file on stdin for the same overlap check.
    // Restore the SDK's empty stdin before parsing or starting any helpers.
    let (argv, sink) = match argv.split_first() {
        Some((flag, args)) if flag == "--sdk-results-on-stdin" => {
            let file = crate::cli::InputFd(libc::STDIN_FILENO).reader()?;
            let null = File::open("/dev/null")?;
            // SAFETY: null stays open across dup2. Only the SDK uses this
            // prefix, before any consumer of stdin. The duplicate held in
            // file is close-on-exec and dropped after the check.
            if unsafe { libc::dup2(null.as_raw_fd(), libc::STDIN_FILENO) } < 0 {
                return Err(io::Error::last_os_error()).context("restore empty SDK input");
            }
            (args, Some(file))
        }
        _ => (argv, None),
    };
    let request = crate::cli::mv::parse(argv).map_err(usage)?;
    let copy = &request.copy;
    check_same_endpoint(copy).map_err(usage)?;
    if let Some(sink) = sink {
        if !matches!(
            copy.output.results,
            Some(crate::cli::ResultsTarget::Descriptor(_))
        ) {
            bail!("SDK results require a separate results pipe");
        }
        check_results_file(copy, &sink)?;
    }
    let mut report = Report::start(copy)?;
    let result = execute(argv, &request, &mut report);
    report.finish(&result);
    result
}

fn execute(argv: &[OsString], request: &Request, report: &mut Report) -> Result<i32> {
    let copy = &request.copy;
    let local = copy.storage.options.is_none()
        && copy
            .native
            .locations
            .iter()
            .all(|location| !location.is_remote());
    // A base directory that cannot be resolved is the copy's to report.
    let local = if local { Local::new(copy)? } else { None };
    if let Some(local) = local {
        let landing = local.landing()?;
        let sources = local.find_sources()?;
        let checked = local.check_overlap(landing, &sources)?;
        if let Some(plan) = local.plan_renames(sources, checked, request.asks_for_metadata()) {
            if plan.copied.is_empty() {
                if let Some(code) = rename(plan, copy, report)? {
                    return Ok(code);
                }
            } else {
                let argv = request.arguments_for(&plan.copied);
                let part = crate::cli::mv::parse(&argv)?;
                return copy_then_remove(&argv, &part, Some(plan), report);
            }
        }
    }
    copy_then_remove(argv, request, None, report)
}

/// A copy between two paths on one server, or overlapping keys in one
/// bucket, could write a source onto itself before removing it. A server is
/// the same whatever user or port reaches it, and its name ignores case.
fn check_same_endpoint(copy: &Args) -> Result<()> {
    let (target, sources) = copy.native.locations.split_last().expect("copy target");
    let Some(from) = sources.first().and_then(|source| source.host.as_deref()) else {
        return Ok(());
    };
    let Some(to) = target.host.as_deref() else {
        return Ok(());
    };
    match (
        crate::s3::prefix::host_bucket(from),
        crate::s3::prefix::host_bucket(to),
    ) {
        (Some(from), Some(to))
            if from == to
                || copy
                    .storage
                    .options
                    .as_ref()
                    .is_some_and(crate::s3::Options::source_may_share_bucket) => {}
        (None, None) if same_server(from, to) => {
            bail!("files cannot be moved within one server; run mv there, for example with syq ssh {from} mv ...");
        }
        _ => return Ok(()),
    }
    let base = copy
        .native
        .source_root
        .as_deref()
        .or(copy.native.source_cwd.as_deref())
        .unwrap_or(b"");
    let target = key(b"", &target.path);
    for source in sources {
        let source = key(base, &source.path);
        let inside = |outer: &str, inner: &str| {
            outer.is_empty() || inner == outer || inner.starts_with(&format!("{outer}/"))
        };
        if inside(&source, &target) || inside(&target, &source) {
            bail!("the destination {target:?} overlaps the source {source:?} in this bucket, so objects could be copied onto themselves");
        }
    }
    Ok(())
}

/// Whether two host names name one server: equal addresses however they are
/// written, such as `::1` and `0:0:0:0:0:0:0:1`, or `127.0.0.1` and its
/// IPv4-mapped `::ffff:127.0.0.1`, or equal names in any case. A link-local
/// address's zone (`fe80::1%eth0`) tells two servers apart only when both
/// name one and they differ.
fn same_server(a: &str, b: &str) -> bool {
    fn address(host: &str) -> Option<(std::net::IpAddr, Option<Zone>)> {
        let (address, zone) = match host.split_once('%') {
            Some((address, zone)) => (address, Some(Zone::new(zone))),
            None => (host, None),
        };
        let address = address.parse::<std::net::IpAddr>().ok()?.to_canonical();
        Some((address, zone))
    }
    match (address(a), address(b)) {
        (Some((a, a_zone)), Some((b, b_zone))) => {
            a == b
                && match (a_zone, b_zone) {
                    (Some(a_zone), Some(b_zone)) => a_zone == b_zone,
                    _ => true,
                }
        }
        _ => a.eq_ignore_ascii_case(b),
    }
}

/// A link-local address's zone: an interface of this machine, by index,
/// whether named or numbered, so that `%lo`, `%1` and `%01` are one zone
/// where `lo` is interface 1; otherwise a name, in any case.
#[derive(Debug, PartialEq)]
enum Zone {
    Index(u32),
    Name(String),
}

impl Zone {
    fn new(zone: &str) -> Self {
        // SAFETY: the name is a NUL-terminated string that outlives the call.
        let index =
            CString::new(zone).map_or(0, |name| unsafe { libc::if_nametoindex(name.as_ptr()) });
        if index != 0 {
            return Self::Index(index);
        }
        match zone.parse() {
            Ok(index) => Self::Index(index),
            Err(_) => Self::Name(zone.to_ascii_lowercase()),
        }
    }
}

/// A bucket key spelled as syq spells it: components joined by `/`, without
/// empty or `.` components.
fn key(base: &[u8], path: &[u8]) -> String {
    String::from_utf8_lossy(base)
        .split('/')
        .chain(String::from_utf8_lossy(path).split('/'))
        .filter(|component| !component.is_empty() && *component != ".")
        .collect::<Vec<_>>()
        .join("/")
}

/// A local path as the copy reads it: `~` and `~/...` name the home
/// directory.
fn expand(path: &[u8]) -> Vec<u8> {
    crate::fsops::resolve(path).into_os_string().into_vec()
}

/// The destination as the copy reads it: `.` components dropped, except a
/// leading one that keeps `./~` a directory called `~`, and then `~` and
/// `~/...` naming the home directory.
fn expand_destination(path: &[u8]) -> Vec<u8> {
    expand(&crate::transfer::clean_root(path))
}

/// Refuse a destination that climbs with `..` out of a directory that does
/// not exist yet: the copy creates that directory first and so lands
/// somewhere else than these checks can see, possibly on a source.
fn check_missing(target: &Path, missing: &std::collections::VecDeque<Vec<u8>>) -> Result<()> {
    if missing.iter().any(|component| component == b"..") {
        bail!(
            "the destination {} uses .. after a directory that does not exist yet; name it without ..",
            target.display()
        );
    }
    Ok(())
}

fn label(path: &[u8]) -> PathBuf {
    PathBuf::from(OsStr::from_bytes(path))
}

fn policy(follow: bool) -> OperatorSymlinkPolicy {
    if follow {
        OperatorSymlinkPolicy::FollowAll
    } else {
        OperatorSymlinkPolicy::Refuse
    }
}

/// A device and inode.
type Id = (u64, u64);

fn id(metadata: RootMetadata) -> Id {
    (metadata.dev, metadata.ino)
}

/// None for a path that does not resolve, which the copy reports, but an
/// error where this process may open no more files: the checks must not pass
/// over what they could not look at.
fn unless_exhausted<T>(found: Result<T>) -> Result<Option<T>> {
    let exhausted = |error: &anyhow::Error| {
        error.chain().any(|cause| {
            let cause = cause.downcast_ref::<io::Error>();
            matches!(
                cause.and_then(io::Error::raw_os_error),
                Some(libc::EMFILE | libc::ENFILE)
            )
        })
    };
    match found {
        Ok(found) => Ok(Some(found)),
        Err(error) if exhausted(&error) => {
            Err(error).context("nothing was moved, because its paths cannot be checked")
        }
        Err(_) => Ok(None),
    }
}

/// Look up each of `items`, overlapping where that is slow. Lookups that
/// found no descriptor left while others ran are repeated one at a time.
fn look_up<T: Sync, R: Send>(
    items: &[T],
    find: impl Fn(&T) -> Result<Option<R>> + Sync,
) -> Result<Vec<Option<R>>> {
    crate::fsops::look_up_scoped(items, &find)
        .into_iter()
        .zip(items)
        .map(|(found, item)| found.or_else(|_| find(item)))
        .collect()
}

/// The directories from `directory` up to `/`, by identity; the first is
/// `directory` itself. Climbing stops early where a parent cannot be opened.
fn ancestry(directory: &File) -> Result<Vec<Id>> {
    let mut ids = Vec::new();
    let Some(mut current) = unless_exhausted(directory.try_clone().map_err(Into::into))? else {
        return Ok(ids);
    };
    loop {
        let Ok(metadata) = crate::rooted::metadata_at(current.as_raw_fd(), c".") else {
            break;
        };
        // `/` is its own parent.
        if ids.last() == Some(&id(metadata)) || ids.len() >= 4096 {
            break;
        }
        ids.push(id(metadata));
        let parent = crate::rooted::open_operator_directory_at(&current, b"..");
        match unless_exhausted(parent)? {
            Some(parent) => current = parent,
            None => break,
        }
    }
    Ok(ids)
}

/// A directory that holds sources, opened once for all of them.
struct Parent {
    directory: File,
    mount: Option<u64>,
}

impl Parent {
    fn new(directory: File) -> Arc<Self> {
        let mount = mount(&directory);
        Arc::new(Self { directory, mount })
    }
}

/// A source's final component, not followed, as `syq rm` selects it.
struct Source {
    metadata: RootMetadata,
    /// Its name in the directory that holds it, empty when the path ended at
    /// its base, such as `.`.
    name: CString,
    /// The directories above it, nearest first.
    above: Arc<Vec<Id>>,
    /// The directory holding it, unless its contents are selected.
    parent: Option<Arc<Parent>>,
    /// With `--srcs-in`, what it holds, or None where it cannot be read.
    contents: Option<Contents>,
}

/// What a `--srcs-in` directory holds.
struct Contents {
    /// The directory itself. An empty one need not stay open.
    directory: Option<Arc<Parent>>,
    names: Vec<Vec<u8>>,
}

/// What the checks before a move found out, for planning it.
#[derive(Default)]
struct Checked {
    /// Whether one source holds another.
    nested: bool,
    /// The existing destination directory, and the entries there that have
    /// the sources' names.
    destination: Option<(Id, HashMap<Vec<u8>, RootMetadata>)>,
}

/// The mount a directory was opened through, where the kernel tells: a
/// rename cannot cross from one mount of a filesystem to another.
fn mount(directory: &File) -> Option<u64> {
    #[cfg(target_os = "linux")]
    return syq_rooted::fs_traits::mount_id(directory);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = directory;
        None
    }
}

/// Whether a directory is on an overlay filesystem, as in containers.
fn on_overlay(directory: &File) -> bool {
    #[cfg(target_os = "linux")]
    return crate::fsops::file_system_of(directory)
        .is_ok_and(|file_system| file_system.facts().kind == "overlay");
    #[cfg(not(target_os = "linux"))]
    {
        let _ = directory;
        false
    }
}

/// A local move's paths, resolved as the copy and the removal resolve them.
struct Local<'a> {
    copy: &'a Args,
    source_policy: OperatorSymlinkPolicy,
    destination_policy: OperatorSymlinkPolicy,
    /// Where relative sources start (`-C` or `--root`), and whether it
    /// confines them (`--root`); None for the working directory.
    base: Option<(File, bool)>,
}

/// What a removal could delete: a named source, or the directory whose
/// contents `--srcs-in` selects, everything inside it included.
struct Root {
    id: Id,
    label: PathBuf,
    /// The directory holding it, or None when the path ended at its base.
    parent: Option<Id>,
    /// The name it has there.
    name: Vec<u8>,
    /// Whether the removal takes what it holds (`--srcs-in`), not the
    /// entry itself.
    contents: bool,
}

/// An entry at the destination that has a source's name: what it is, the
/// directory holding it, its name there, and its path for messages.
type Existing = (Id, Option<Id>, Vec<u8>, PathBuf);

/// Where the sources land: one exact entry (`--as`), or names inside a
/// directory (`--into`).
enum Landing {
    Exact {
        /// The entry there now, if any.
        entry: Option<(Id, Option<Id>, Vec<u8>)>,
        /// The directory holding it, if it has a name there.
        directory: Option<File>,
        /// The directories above it, nearest first.
        above: Vec<Id>,
    },
    Inside {
        /// The directory, if it exists, else None.
        directory: Option<File>,
        /// That directory, or the nearest existing one above it, and all
        /// the directories above that, nearest first.
        above: Vec<Id>,
    },
}

impl<'a> Local<'a> {
    fn new(copy: &'a Args) -> Result<Option<Self>> {
        let source_policy = policy(copy.follows_native_source_paths());
        let destination_policy = policy(copy.follows_native_destination_paths());
        // Absolute sources ignore -C, as the copy and the removal do, so an
        // unused -C that does not resolve skips no check.
        let relative = copy.native.locations[..copy.native.locations.len() - 1]
            .iter()
            .any(|source| !expand(&source.path).starts_with(b"/"));
        let base = match (&copy.native.source_root, &copy.native.source_cwd) {
            (Some(root), _) => Some((root, true)),
            (None, Some(cwd)) if relative => Some((cwd, false)),
            _ => None,
        };
        let base = match base {
            Some((path, confined)) => match resolve_directory(&expand(path), source_policy)? {
                Some(directory) => Some((directory, confined)),
                None => return Ok(None),
            },
            None => None,
        };
        Ok(Some(Self {
            copy,
            source_policy,
            destination_policy,
            base,
        }))
    }

    fn sources(&self) -> &'a [Location] {
        &self.copy.native.locations[..self.copy.native.locations.len() - 1]
    }

    fn target(&self) -> Vec<u8> {
        expand_destination(&self.copy.native.locations.last().expect("copy target").path)
    }

    fn target_label(&self) -> PathBuf {
        label(&self.copy.native.locations.last().expect("copy target").path)
    }

    /// Resolve a source path as the copy and the removal do. None where the
    /// copy decides what the path means or reports it.
    fn resolve(&self, path: &[u8], last: OperatorFinalComponent) -> Result<Option<PinnedPath>> {
        let hops = &mut Vec::new();
        unless_exhausted(match &self.base {
            Some((directory, confined)) if !path.starts_with(b"/") => {
                OperatorResolver::beneath(directory, *confined, self.source_policy)
                    .and_then(|resolver| resolver.resolve(path, last, false, hops))
            }
            Some((_, true)) => return Ok(None),
            _ => OperatorResolver::resolve_process(path, self.source_policy, last, false, hops),
        })
    }

    /// Find every source, in order. Named sources in one directory share its
    /// resolution, which costs several calls for every component of a path,
    /// and its descriptor. None where the copy decides what the path means
    /// or reports it.
    fn find_sources(&self) -> Result<Vec<Option<Source>>> {
        let paths: Vec<_> = self
            .sources()
            .iter()
            .map(|source| (expand(&source.path), source.copies_contents()))
            .collect();
        // The directory part of a named source's path, and its last name.
        let split = |path: &[u8]| {
            let name = crate::cli::native_basename(path)?.len();
            let (parent, name) = path.split_at(path.len() - name);
            let parent = if parent.is_empty() { b"." } else { parent };
            Some((parent.to_vec(), CString::new(name).ok()?))
        };
        let mut known = HashSet::new();
        let parents: Vec<_> = paths
            .iter()
            .filter(|(_, contents)| !contents)
            .filter_map(|(path, _)| split(path))
            .filter(|(parent, _)| known.insert(parent.clone()))
            .map(|(parent, _)| parent)
            .collect();
        // Each is climbed by itself: a directory that is mounted in two
        // places has one identity and different directories above it.
        let resolved = look_up(&parents, |path| {
            let last = OperatorFinalComponent::Directory;
            let Some(PinnedPath::Directory(found)) = self.resolve(path, last)? else {
                return Ok(None);
            };
            let (directory, _) = found.into_parts();
            let above = Arc::new(ancestry(&directory)?);
            Ok(Some((Parent::new(directory), above)))
        })?;
        let parents: HashMap<_, _> = parents.into_iter().zip(resolved).collect();
        look_up(&paths, |(path, contents)| {
            let named = if *contents { None } else { split(path) };
            let Some((parent, name)) = named else {
                return self.find_whole(path, *contents);
            };
            let Some(Some((parent, above))) = parents.get(&parent).cloned() else {
                return Ok(None);
            };
            let metadata = crate::rooted::metadata_at(parent.directory.as_raw_fd(), &name);
            Ok(metadata.ok().map(|metadata| Source {
                metadata,
                name,
                above,
                parent: Some(parent),
                contents: None,
            }))
        })
    }

    /// Find a source whose contents are selected, or whose path does not end
    /// in a name.
    fn find_whole(&self, path: &[u8], contents: bool) -> Result<Option<Source>> {
        let last = OperatorFinalComponent::UnpinnedEntry {
            follow_symlink: false,
        };
        let (metadata, entry, directory) = match self.resolve(path, last)? {
            Some(PinnedPath::Leaf(leaf)) => (leaf.metadata(), Some(leaf), None),
            Some(PinnedPath::Directory(found)) => {
                let metadata = found.metadata();
                let (directory, entry) = found.into_parts();
                (metadata, entry, Some(directory))
            }
            _ => return Ok(None),
        };
        let (above, name, parent) = match (entry, &directory) {
            (Some(entry), _) => {
                let (parent, name, _, _) = entry.into_parts();
                let above = ancestry(&parent)?;
                // Only what the directory holds is renamed.
                (above, name, (!contents).then(|| Parent::new(parent)))
            }
            (None, Some(directory)) => {
                let above = ancestry(directory)?.into_iter().skip(1).collect();
                (above, CString::default(), None)
            }
            (None, None) => return Ok(None),
        };
        let contents = match directory.filter(|_| contents) {
            Some(directory) => unless_exhausted(list_directory(&directory).map_err(Into::into))?
                .map(|names| Contents {
                    directory: (!names.is_empty()).then(|| Parent::new(directory)),
                    names,
                }),
            None => None,
        };
        Ok(Some(Source {
            metadata,
            name,
            above: Arc::new(above),
            parent,
            contents,
        }))
    }

    fn landing(&self) -> Result<Option<Landing>> {
        let target = self.target();
        if self.copy.native.placement == Placement::As {
            let entry = OperatorFinalComponent::UnpinnedEntry {
                follow_symlink: false,
            };
            let Some(resolved) = unless_exhausted(OperatorResolver::resolve_process(
                &target,
                self.destination_policy,
                entry,
                true,
                &mut Vec::new(),
            ))?
            else {
                return Ok(None);
            };
            let held_entry = |parent: File, metadata, name: &CString| {
                let above = ancestry(&parent)?;
                let entry = (
                    id(metadata),
                    above.first().copied(),
                    name.to_bytes().to_vec(),
                );
                anyhow::Ok((above, Some(entry), Some(parent)))
            };
            let (above, entry, directory) = match resolved {
                PinnedPath::Missing(missing) => {
                    let (parent, components) = missing.into_parts();
                    check_missing(&self.target_label(), &components)?;
                    (ancestry(&parent)?, None, None)
                }
                PinnedPath::Leaf(leaf) => {
                    let metadata = leaf.metadata();
                    let (parent, name, _, _) = leaf.into_parts();
                    held_entry(parent, metadata, &name)?
                }
                PinnedPath::Directory(directory) => {
                    let metadata = directory.metadata();
                    let (directory, entry) = directory.into_parts();
                    match entry {
                        Some(entry) => {
                            let (parent, name, _, _) = entry.into_parts();
                            held_entry(parent, metadata, &name)?
                        }
                        None => {
                            let above = ancestry(&directory)?.into_iter().skip(1).collect();
                            (above, Some((id(metadata), None, Vec::new())), None)
                        }
                    }
                }
                PinnedPath::OpenFile(_) => return Ok(None),
            };
            return Ok(Some(Landing::Exact {
                entry,
                directory,
                above,
            }));
        }
        let Some(resolved) = unless_exhausted(OperatorResolver::resolve_process(
            &target,
            self.destination_policy,
            OperatorFinalComponent::Directory,
            true,
            &mut Vec::new(),
        ))?
        else {
            return Ok(None);
        };
        Ok(match resolved {
            PinnedPath::Directory(directory) => {
                let (directory, _) = directory.into_parts();
                Some(Landing::Inside {
                    above: ancestry(&directory)?,
                    directory: Some(directory),
                })
            }
            PinnedPath::Missing(missing) => {
                let (parent, components) = missing.into_parts();
                check_missing(&self.target_label(), &components)?;
                Some(Landing::Inside {
                    above: ancestry(&parent)?,
                    directory: None,
                })
            }
            _ => None,
        })
    }

    /// Refuse a move whose copy could land where its removal then deletes,
    /// before anything changes. Paths that do not resolve are left to the
    /// copy, which reports them and so removes nothing.
    fn check_overlap(
        &self,
        landing: Option<Landing>,
        sources: &[Option<Source>],
    ) -> Result<Checked> {
        let follow = self.copy.follows_native_source_paths();
        let mut roots = Vec::new();
        let mut names = Vec::new();
        // The directories above the sources, each with the first source
        // beneath it, to find a destination that contains one.
        let mut containing: HashMap<Id, usize> = HashMap::new();
        for (source, found) in self.sources().iter().zip(sources) {
            let Some(found) = found else {
                continue;
            };
            let path = label(&source.path);
            let index = roots.len();
            let directory_selector = matches!(
                source.selection,
                SourceSelection::Directory | SourceSelection::Contents
            );
            if follow && directory_selector && found.metadata.is_symlink() {
                bail!(
                    "{} is a symlink: syq mv would copy the directory it names and then could not remove the link; name the directory itself, or move the link with --src-non-dir",
                    path.display()
                );
            }
            if let Some(inside) = &found.contents {
                names.extend(inside.names.iter().cloned());
            }
            if !source.copies_contents() {
                if let Some(name) = crate::cli::native_basename(&source.path) {
                    names.push(name.to_vec());
                }
            }
            for ancestor in found.above.iter() {
                containing.entry(*ancestor).or_insert(index);
            }
            roots.push(Root {
                id: id(found.metadata),
                label: path,
                parent: found.above.first().copied(),
                name: found.name.to_bytes().to_vec(),
                contents: source.copies_contents(),
            });
        }
        // `--srcs-in DIR` also shares what it takes with DIR itself.
        let emptied: HashSet<Id> = roots
            .iter()
            .filter(|root| root.contents)
            .map(|root| root.id)
            .collect();
        let nested = roots.iter().any(|root| {
            containing.contains_key(&root.id) || (!root.contents && emptied.contains(&root.id))
        });
        let mut checked = Checked {
            nested,
            destination: None,
        };
        let Some(landing) = landing.filter(|_| !roots.is_empty()) else {
            return Ok(checked);
        };
        let target = label(&self.copy.native.locations.last().expect("copy target").path);
        let by_id: HashMap<Id, usize> = roots
            .iter()
            .enumerate()
            .map(|(index, root)| (root.id, index))
            .collect();

        let (above, entries, directory): (_, Vec<Existing>, _) = match landing {
            Landing::Exact {
                entry,
                directory,
                above,
            } => (
                above,
                entry
                    .map(|(entry, parent, name)| vec![(entry, parent, name, target.clone())])
                    .unwrap_or_default(),
                directory,
            ),
            Landing::Inside { directory, above } => {
                let mut entries = Vec::new();
                if let Some(directory) = &directory {
                    let parent = above.first().copied();
                    let there = crate::fsops::look_up_scoped(&names, |name| {
                        let name = CString::new(name.as_slice()).ok()?;
                        crate::rooted::metadata_at(directory.as_raw_fd(), &name).ok()
                    });
                    let there = || {
                        let found = names.iter().zip(&there);
                        found.filter_map(|(name, there)| Some((name, (*there)?)))
                    };
                    for (name, metadata) in there() {
                        entries.push((
                            id(metadata),
                            parent,
                            name.clone(),
                            target.join(OsStr::from_bytes(name)),
                        ));
                    }
                    checked.destination = parent.map(|directory| {
                        let entries = there().map(|(name, metadata)| (name.clone(), metadata));
                        (directory, entries.collect())
                    });
                    refuse_one_entry(directory, &entries)?;
                }
                (above, entries, directory)
            }
        };
        // Where inode numbers belong to names, as on SSHFS, one entry shows
        // another number under another case of its name, or later on.
        let mut respelled: HashMap<_, Vec<usize>> = HashMap::new();
        if directory.as_ref().is_some_and(|it| !numbers_files(it)) {
            for (index, root) in roots.iter().enumerate() {
                let key = (root.parent, folded(&root.name));
                respelled.entry(key).or_default().push(index);
            }
        }
        let mut listed = None;
        if let Some(root) = above.iter().find_map(|ancestor| by_id.get(ancestor)) {
            bail!(
                "cannot move {} into {}, which is inside it",
                roots[*root].label.display(),
                target.display()
            );
        }
        for (entry, parent, name, destination) in entries {
            let mut same = by_id.get(&entry).copied();
            let candidates = respelled.get(&(parent, folded(&name)));
            for index in candidates.into_iter().flatten() {
                let other = &roots[*index].name;
                if same.is_none()
                    && parent.is_some()
                    && (*other == name
                        || !lists_both(
                            directory.as_ref().expect("checked above"),
                            &mut listed,
                            &destination,
                            &name,
                            other,
                        )?)
                {
                    same = Some(*index);
                }
            }
            if let Some(root) = same.map(|index| &roots[index]) {
                if root.contents {
                    bail!(
                        "cannot move into {}: syq mv removes what {} holds, so it would remove the copy too",
                        destination.display(),
                        root.label.display()
                    );
                }
                if parent.is_some()
                    && root.parent == parent
                    && root.name != name
                    && folded(&root.name) == folded(&name)
                {
                    bail!(
                        "{} and {} are the same entry, because this filesystem ignores the case of names; to change only the case, rename it through another name",
                        root.label.display(),
                        destination.display()
                    );
                }
                bail!(
                    "{} and {} are the same entry, so there is nothing to move",
                    root.label.display(),
                    destination.display()
                );
            }
            if let Some(root) = containing.get(&entry).map(|index| &roots[*index]) {
                bail!(
                    "cannot move {} to {}, which contains it: the copy could land inside what the move then removes",
                    root.label.display(),
                    destination.display()
                );
            }
        }
        Ok(checked)
    }

    /// Whether the paths given still lead to the other sources after these
    /// renames: none takes along the directory that relative paths start
    /// from, and no path leaves a directory it names with `..`. Paths through
    /// symlinks, which a rename could move or replace, are left out before.
    fn paths_outlast(&self, renames: &[Rename]) -> bool {
        let leaves = |path: &[u8]| {
            path.split(|byte| *byte == b'/')
                .filter(|component| !component.is_empty() && *component != b".")
                .skip_while(|component| *component == b"..")
                .any(|component| component == b"..")
        };
        let native = &self.copy.native;
        let bases = native.source_cwd.iter().chain(&native.source_root);
        let mut paths = bases.chain(self.sources().iter().map(|source| &source.path));
        if paths.any(|path| leaves(&expand(path))) {
            return false;
        }
        let Ok(Some(working)) = resolve_directory(b".", self.source_policy) else {
            return false;
        };
        let starts = std::iter::once(&working).chain(self.base.iter().map(|(base, _)| base));
        let Ok(above) = starts.map(ancestry).collect::<Result<Vec<_>>>() else {
            return false;
        };
        let above: HashSet<Id> = above.into_iter().flatten().collect();
        !renames
            .iter()
            .any(|rename| above.contains(&id(rename.source)))
    }

    /// Plan which sources to rename and which to copy, or None where the
    /// copy must take them all: nothing can be renamed, two sources have one
    /// name, a source is not what its selector requires, or any lookup
    /// fails. Nothing is changed here, and what the checks looked up is not
    /// looked up again: each rename looks at what it depends on. `metadata`
    /// says that the options ask for metadata, which a copy then sets.
    fn plan_renames(
        &self,
        sources: Vec<Option<Source>>,
        checked: Checked,
        metadata: bool,
    ) -> Option<Plan> {
        // Moving one source would take along another that it holds.
        if checked.nested {
            return None;
        }
        let copy = self.copy;
        let follow = copy.follows_native_source_paths();
        let target = self.target();
        // Each source's directory, name, metadata, and label, its name at the
        // destination, and the argument that selects it.
        let mut found = Vec::new();
        for (argument, source) in self.sources().iter().zip(sources) {
            let path = &argument.path;
            let Source {
                metadata,
                name,
                parent,
                contents,
                ..
            } = source?;
            let label = label(path);
            if argument.copies_contents() {
                let Contents { directory, names } = contents?;
                for name in names {
                    let name = CString::new(name).ok()?;
                    let child = label.join(OsStr::from_bytes(name.as_bytes()));
                    let target = name.clone();
                    found.push((directory.clone()?, name, None, child, target, argument));
                }
                continue;
            }
            // A named symlink needs --src-non-dir to move the link itself;
            // the copy explains that. With a follow option the copy takes
            // what the link names instead, or refuses a directory that
            // --src-non-dir names through a link.
            let symlink = metadata.is_symlink();
            let allowed = match argument.selection {
                SourceSelection::File => !(metadata.is_dir() || symlink && follow),
                SourceSelection::Named | SourceSelection::NamedNoFollow => !symlink,
                SourceSelection::Directory => metadata.is_dir(),
                _ => false,
            };
            if !allowed {
                return None;
            }
            let target = CString::new(crate::cli::native_basename(path)?).ok()?;
            found.push((parent?, name, Some(metadata), label, target, argument));
        }
        // What `--srcs-in` directories hold, looked up together.
        let unknown: Vec<usize> = (0..found.len())
            .filter(|index| found[*index].2.is_none())
            .collect();
        let looked = crate::fsops::look_up_scoped(&unknown, |index| {
            let (parent, name, ..) = &found[*index];
            crate::rooted::metadata_at(parent.directory.as_raw_fd(), name).ok()
        });
        for (index, metadata) in unknown.into_iter().zip(looked) {
            found[index].2 = Some(metadata?);
        }

        // The directory that receives the renamed entries.
        let exact = copy.native.placement == Placement::As;
        let (container, name) = if exact {
            let name = crate::cli::native_basename(&target)?;
            let parent = &target[..target.len() - name.len()];
            let parent = if parent.is_empty() { b"." } else { parent };
            (parent.to_vec(), Some(CString::new(name).ok()?))
        } else {
            (target.clone(), None)
        };
        let (nearest, missing) = match OperatorResolver::resolve_process(
            &container,
            self.destination_policy,
            OperatorFinalComponent::Directory,
            true,
            &mut Vec::new(),
        )
        .ok()?
        {
            PinnedPath::Directory(found) => (found.into_parts().0, Vec::new()),
            PinnedPath::Missing(missing) => {
                let (nearest, components) = missing.into_parts();
                check_missing(Path::new(""), &components).ok()?;
                (nearest, components.into_iter().collect())
            }
            _ => return None,
        };
        let exists = missing.is_empty();
        let existence = copy.native.target_existence;
        match (existence, exact) {
            // --into-new needs a new directory; --into-existing needs one
            // that exists.
            (Existence::New, false) if exists => return None,
            (Existence::Existing, false) if !exists => return None,
            _ => {}
        }
        // --as-new, and the policies that refuse existing files.
        let strict = copy.copy_policy.if_exists != Some(IfExists::Update)
            || (exact && existence == Existence::New);
        // --in-place=update writes into the existing file instead.
        let may_replace = !strict && !copy.copy_policy.in_place_update;
        let here = crate::rooted::metadata_at(nearest.as_raw_fd(), c".").ok()?;
        let destination_mount = mount(&nearest);
        let mut names = HashSet::new();
        let mut renames: Vec<Rename> = Vec::new();
        let mut copied = Vec::new();
        let mut copied_bytes = 0;
        // Not a directory that took the destination's name since.
        let there = match &checked.destination {
            Some((directory, there)) if exists && !exact => {
                if id(here) != *directory {
                    return None;
                }
                Some(there)
            }
            _ => None,
        };
        for (parent, source_name, source, label, target_name, argument) in found {
            let source = source?;
            let target_name = name.clone().unwrap_or(target_name);
            // Two sources with one name: the copy refuses them.
            if !names.insert(target_name.clone()) {
                return None;
            }
            let existing = match there {
                Some(there) => there.get(target_name.as_bytes()).copied(),
                None if exists => {
                    crate::rooted::metadata_at(nearest.as_raw_fd(), &target_name).ok()
                }
                None => None,
            };
            // Whether to rename it, and which entry that replaces, if any.
            let replaces = match existing {
                _ if source.dev != here.dev || parent.mount != destination_mount => None,
                None if exact && existence == Existence::Existing => None,
                None => Some(None),
                Some(there)
                    if may_replace
                        && (source.is_file() || source.is_symlink() || copy.devices)
                        && !source.is_dir()
                        && !there.is_dir()
                        && id(there) != id(source) =>
                {
                    Some(Some(id(there)))
                }
                // The copy merges directories, applies the policy for
                // existing files, or refuses, as it does for special files
                // without --copy-metadata=specials.
                Some(_) => None,
            };
            let Some(replaces) = replaces else {
                // The source as an argument of its own.
                let argument = if !argument.copies_contents() {
                    argument.clone()
                } else {
                    let selection = if source.is_dir() {
                        SourceSelection::Directory
                    } else if source.is_file() || (source.is_symlink() && !follow) {
                        SourceSelection::File
                    } else {
                        return None;
                    };
                    Location {
                        path: label.into_os_string().into_vec(),
                        selection,
                        ..argument.clone()
                    }
                };
                copied_bytes += argument.path.len() + 32;
                copied.push(argument);
                continue;
            };
            renames.push(Rename {
                target_label: Path::new(OsStr::from_bytes(&container))
                    .join(OsStr::from_bytes(target_name.as_bytes())),
                parent,
                name: source_name,
                label,
                target_name,
                source,
                directory: source.is_dir(),
                replaces,
            });
        }
        // A copy of only some of the sources would not set the destination
        // directory's metadata from `--srcs-in`, widen that directory, or
        // keep hard links between all of them. The renames after it could
        // change what the paths of the copied sources, which are still to be
        // removed, lead to, and would have to find the directory that the
        // copy made. They must not fail for reasons known before: strict
        // options need renames that a filesystem may not have, and an
        // overlay cannot rename directories of its lower layers. And the
        // command line must stay within what systems allow.
        let contents = self.sources().iter().any(Location::copies_contents);
        let replaces = renames.iter().any(|rename| rename.replaces.is_some());
        if (metadata && contents && replaces)
            || (!copied.is_empty()
                && (renames.is_empty()
                    || copy.hardlinks
                    || (metadata && contents)
                    || follow
                    || !self.paths_outlast(&renames)
                    || copy.widen_dirs != WidenDirs::None
                    || !exists
                    || strict
                    || (on_overlay(&nearest) && renames.iter().any(|rename| rename.directory))
                    || copied_bytes > MOST_ARGUMENT_BYTES))
        {
            return None;
        }
        // What a filesystem may refuse goes first, before anything has moved:
        // with strict options files, which need a no-replace rename, and
        // otherwise directories, which an overlay cannot move off its lower
        // layers.
        renames.sort_by_key(|rename| rename.directory == strict);
        Some(Plan {
            renames,
            copied,
            strict,
            must_exist: exact && existence == Existence::Existing,
            container,
            policy: self.destination_policy,
            nearest,
            fresh: existence == Existence::New && !exact,
            missing,
        })
    }
}

/// The longest list of sources given to a copy that takes only some of them.
/// Linux allows a command line of 2 MiB by default and macOS 1 MiB, with
/// the environment.
const MOST_ARGUMENT_BYTES: usize = 512 << 10;

/// The names in `directory`, which may be open only for looking them up.
fn list_directory(directory: &File) -> io::Result<Vec<Vec<u8>>> {
    crate::sys::open_at(
        directory.as_raw_fd(),
        c".",
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0,
    )
    .and_then(crate::sys::directory_names)
}

/// Whether inode numbers belong to files here, rather than to their names.
fn numbers_files(directory: &File) -> bool {
    syq_rooted::fs_caps::profile(directory).link_counts_trusted
}

/// A name without its case.
fn folded(name: &[u8]) -> String {
    String::from_utf8_lossy(name).to_lowercase()
}

/// Whether `directory`, which holds the entry at `path`, lists two names
/// separately. `listed` keeps its list for the next question.
fn lists_both(
    directory: &File,
    listed: &mut Option<HashSet<Vec<u8>>>,
    path: &Path,
    one: &[u8],
    other: &[u8],
) -> Result<bool> {
    if listed.is_none() {
        let names = list_directory(directory).with_context(|| {
            format!(
                "cannot tell whether {} and {} are one entry without reading the directory",
                path.display(),
                path.with_file_name(OsStr::from_bytes(other)).display()
            )
        })?;
        *listed = Some(names.into_iter().collect());
    }
    let names = listed.as_ref().expect("listed above");
    Ok(names.contains(one) && names.contains(other))
}

/// Refuse sources that go to one existing entry under different spellings
/// of its name, as on a filesystem that ignores case, because one would
/// replace the other. `entries` are names looked up in `directory`. Such
/// names share an inode, or differ only in case where inode numbers belong
/// to names (SSHFS). Hard links, and names that differ in case where case
/// counts, do that too, but the directory lists each of those.
fn refuse_one_entry(directory: &File, entries: &[Existing]) -> Result<()> {
    let mut by_id = HashMap::new();
    let mut by_name = HashMap::new();
    let mut listed: Option<HashSet<Vec<u8>>> = None;
    let mut numbered = None;
    for entry in entries {
        let (entry_id, _, name, path) = entry;
        let others = [
            by_id.insert(*entry_id, entry),
            by_name.insert(folded(name), entry),
        ];
        for (other_id, _, other, other_path) in others.into_iter().flatten() {
            // Two sources with exactly one name: the copy refuses them.
            if other == name {
                continue;
            }
            // Two numbers are two files, where files have the numbers.
            if other_id != entry_id && *numbered.get_or_insert_with(|| numbers_files(directory)) {
                continue;
            }
            if !lists_both(directory, &mut listed, path, name, other)? {
                bail!(
                    "cannot move two sources to {} and {}: they are one entry on this filesystem, which ignores the case of names, so one source would replace the other",
                    other_path.display(),
                    path.display()
                );
            }
        }
    }
    Ok(())
}

/// One source and the name it gets.
struct Rename {
    parent: Arc<Parent>,
    name: CString,
    label: PathBuf,
    target_name: CString,
    target_label: PathBuf,
    /// The source itself.
    source: RootMetadata,
    /// Whether that is a directory.
    directory: bool,
    /// The entry that has the target name and gets replaced, if any.
    replaces: Option<Id>,
}

/// Every rename, into one destination directory, and what to copy before.
struct Plan {
    renames: Vec<Rename>,
    /// The sources to copy and remove instead, as arguments: the renames
    /// wait until that copy has succeeded.
    copied: Vec<Location>,
    /// Nothing may be replaced, even an entry that appears meanwhile.
    strict: bool,
    /// Something must be replaced (`--as-existing`).
    must_exist: bool,
    /// The destination directory's path, and how to resolve it.
    container: Vec<u8>,
    policy: OperatorSymlinkPolicy,
    /// The existing directory nearest the destination directory.
    nearest: File,
    /// Directories to create beneath `nearest`, outermost first.
    missing: Vec<Vec<u8>>,
    /// The last of them must be created here (`--into-new`), not found.
    fresh: bool,
}

fn resolve_directory(path: &[u8], policy: OperatorSymlinkPolicy) -> Result<Option<File>> {
    let last = OperatorFinalComponent::Directory;
    let found = OperatorResolver::resolve_process(path, policy, last, false, &mut Vec::new());
    Ok(match unless_exhausted(found)? {
        Some(PinnedPath::Directory(directory)) => Some(directory.into_parts().0),
        _ => None,
    })
}

fn denied(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EACCES | libc::EPERM | libc::EROFS)
    )
}

/// Whether this account may remove names from `directory`, as far as its
/// permissions say.
fn writable(directory: &File) -> bool {
    // SAFETY: the name is a NUL-terminated string that outlives the call.
    let access = unsafe {
        libc::faccessat(
            directory.as_raw_fd(),
            c".".as_ptr(),
            libc::W_OK | libc::X_OK,
            libc::AT_EACCESS,
        )
    };
    access == 0
}

/// Renames into one directory, one source after another.
struct Renamer {
    directory: File,
    /// Whether the filesystem may accept no-replace renames.
    no_replace: bool,
    /// Whether one is known to keep an existing entry where it is accepted.
    /// A FUSE server may ignore the flag.
    trusted: bool,
    /// Whether two names of one file show one inode number.
    numbered: bool,
    /// Whether a file can get another one while nobody has it open.
    renumbered: bool,
    /// Whether no rename may replace an entry that was not planned for.
    strict: bool,
    /// Whether each planned replacement must still have one to replace.
    must_exist: bool,
    /// Whether other sources were copied since the move was planned.
    deferred: bool,
    /// The sources that have moved here.
    moved: HashSet<Id>,
}

impl Renamer {
    /// Rename one source, the `index`th. Returns whether it replaced an
    /// entry.
    ///
    /// Where the filesystem refuses no-replace renames, this looks for an
    /// entry first and then renames, so one created in between is replaced
    /// if it is a file, as a copy would replace it, or an empty directory:
    /// rename(2) puts no file over a directory, and nothing over a directory
    /// that holds something. A strict move first makes the name with
    /// mkdir(2), which fails if it exists, and renames a directory over
    /// that; for a file it passes the refusal on.
    fn rename(&mut self, rename: &Rename, index: usize) -> io::Result<bool> {
        let (from, to) = (
            rename.parent.directory.as_raw_fd(),
            self.directory.as_raw_fd(),
        );
        self.check_unchanged(rename)?;
        let mut looked = None;
        if rename.replaces.is_some() || !self.trusted {
            looked = Some(self.look(rename)?);
        }
        hold_rename_for_test(index)?;
        if rename.replaces.is_none() && self.no_replace {
            match self.rename_noreplace(rename) {
                Err(error) if crate::rooted::rename_flag_unsupported(&error) => {
                    self.no_replace = false;
                }
                renamed => {
                    renamed?;
                    self.moved.insert(id(rename.source));
                    return Ok(false);
                }
            }
        }
        let replaced = match looked {
            Some(replaced) => replaced,
            None => self.look(rename)?,
        };
        let claimed = self.strict && rename.replaces.is_none();
        if claimed {
            if !rename.directory {
                return Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP));
            }
            crate::sys::retry_zero(|| unsafe {
                libc::mkdirat(to, rename.target_name.as_ptr(), 0o700)
            })?;
        }
        let renamed = crate::sys::retry_zero(|| unsafe {
            libc::renameat(from, rename.name.as_ptr(), to, rename.target_name.as_ptr())
        });
        if let Err(error) = renamed {
            if claimed {
                unsafe { libc::unlinkat(to, rename.target_name.as_ptr(), libc::AT_REMOVEDIR) };
                // An SFTP server without `posix-rename` replaces nothing.
                if denied(&error) && writable(&rename.parent.directory) {
                    return Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP));
                }
            }
            return Err(error);
        }
        // rename(2) does nothing, successfully, when both names are links to
        // one file. Where inode numbers belong to names, as on SSHFS, both
        // names then still show one size and time.
        if let Ok(left) = crate::rooted::metadata_at(from, &rename.name) {
            let same = || {
                crate::rooted::metadata_at(to, &rename.target_name)
                    .is_ok_and(|there| shows(there) == shows(left))
            };
            if id(left) == id(rename.source) || (!self.numbered && same()) {
                return Err(same_file());
            }
        }
        self.moved.insert(id(rename.source));
        Ok(replaced)
    }

    /// Refuse a source that is not what the move was planned with, where
    /// that matters: after others were copied, which can take long, and where
    /// it replaces an entry that something else must not replace.
    fn check_unchanged(&self, rename: &Rename) -> io::Result<()> {
        if self.deferred || rename.replaces.is_some() {
            let now =
                crate::rooted::metadata_at(rename.parent.directory.as_raw_fd(), &rename.name)?;
            // A long copy can outlast the numbers that SSHFS gives to names, and
            // Linux to files on a memory card. A new entry can get the number of
            // one just removed.
            let same = id(now) == id(rename.source)
                || ((!self.numbered || self.renumbered) && shows(now) == shows(rename.source));
            if !same || now.file_type() != rename.source.file_type() {
                return Err(io::Error::other("it changed after the move was planned"));
            }
        }
        Ok(())
    }

    fn rename_noreplace(&self, rename: &Rename) -> io::Result<()> {
        // Tests stand in for a filesystem that refuses the flag, as NFS does.
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_NO_RENAME_NOREPLACE").is_some() {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        crate::rooted::rename_noreplace(
            rename.parent.directory.as_raw_fd(),
            &rename.name,
            self.directory.as_raw_fd(),
            &rename.target_name,
        )
    }

    /// Whether an entry has the name `rename` wants, or an error where that
    /// entry must stay: one that was not there to be replaced when the move
    /// was planned, or that an earlier source became.
    fn look(&self, rename: &Rename) -> io::Result<bool> {
        let there =
            match crate::rooted::metadata_at(self.directory.as_raw_fd(), &rename.target_name) {
                Ok(there) => id(there),
                Err(error) if error.kind() == io::ErrorKind::NotFound && !self.must_exist => {
                    return Ok(false)
                }
                Err(error) => return Err(error),
            };
        match rename.replaces {
            None => Err(io::Error::from_raw_os_error(libc::EEXIST)),
            Some(_) if there == id(rename.source) => Err(same_file()),
            Some(planned) if there != planned && self.moved.contains(&there) => Err(
                io::Error::other("another source has just been moved to that name"),
            ),
            Some(_) => Ok(true),
        }
    }
}

/// What tells a file apart where inode numbers belong to names or do not last.
fn shows(file: RootMetadata) -> (u32, u64, i64, u32) {
    (file.mode, file.len, file.mtime, file.mtime_nsec)
}

fn same_file() -> io::Error {
    io::Error::other("both names lead to the same file")
}

/// Hold the rename of the source that `SYQ_TEST_HOLD_MOVE_RENAME` numbers,
/// after looking at its destination.
#[cfg(debug_assertions)]
fn hold_rename_for_test(index: usize) -> io::Result<()> {
    if std::env::var_os("SYQ_TEST_HOLD_MOVE_RENAME").is_none_or(|held| held != *index.to_string()) {
        return Ok(());
    }
    crate::fsops::test_race_barrier(
        "SYQ_TEST_MOVE_RENAME_READY_FILE",
        "SYQ_TEST_MOVE_RENAME_CONTINUE_FILE",
        "rename",
    )
    .map_err(io::Error::other)
}

#[cfg(not(debug_assertions))]
fn hold_rename_for_test(_index: usize) -> io::Result<()> {
    Ok(())
}

/// The first of these sources by name, and how many more there are.
fn list(renames: &[Rename]) -> String {
    const SHOWN: usize = 10;
    let mut text = renames
        .iter()
        .take(SHOWN)
        .map(|rename| rename.label.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    if renames.len() > SHOWN {
        text.push_str(&format!(" and {} more", renames.len() - SHOWN));
    }
    text
}

fn entries(count: usize) -> String {
    format!("{count} {}", if count == 1 { "entry" } else { "entries" })
}

/// Rename every source of the plan. Returns the status the move ends with,
/// or None where nothing has changed and the copy must take every source.
fn rename(plan: Plan, copy: &Args, report: &mut Report) -> Result<Option<i32>> {
    let count = plan.renames.len();
    let show = |verb: &str, rename: &Rename, replaces: bool| {
        if copy.verbose > 0 && !copy.quiet {
            crate::output::human_stdout!(
                "{verb} {} -> {}{}",
                rename.label.display(),
                rename.target_label.display(),
                if replaces { " (replacing it)" } else { "" }
            );
        }
    };
    let summary = |verb: &str, replaced: usize, note: &str| {
        if !copy.quiet {
            let replacing = if replaced > 0 {
                format!(", replacing {replaced} at the destination")
            } else {
                String::new()
            };
            crate::output::human_stdout!("syq: {verb} {}{replacing}{note}", entries(count));
        }
    };
    if copy.dry_run {
        for rename in &plan.renames {
            show("would rename", rename, rename.replaces.is_some());
            report.rename(rename, "would_rename", Some(rename.replaces.is_some()));
        }
        let replaced = plan
            .renames
            .iter()
            .filter(|rename| rename.replaces.is_some())
            .count();
        summary("would rename", replaced, " (dry run)");
        return Ok(Some(0));
    }
    // Create the destination directory as a copy would.
    let mut directory = plan.nearest;
    let mut created: Vec<(File, CString)> = Vec::new();
    let remove_created = |created: &[(File, CString)]| {
        for (parent, name) in created.iter().rev() {
            unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) };
        }
    };
    for (index, component) in plan.missing.iter().enumerate() {
        let name = CString::new(component.clone())?;
        let mut new = false;
        match crate::sys::retry_zero(|| unsafe {
            libc::mkdirat(directory.as_raw_fd(), name.as_ptr(), 0o777)
        }) {
            Ok(()) => {
                new = true;
                created.push((directory.try_clone()?, name.clone()));
            }
            // Another process made the directory --into-new requires to be
            // new: the copy refuses it.
            Err(error)
                if error.kind() == io::ErrorKind::AlreadyExists
                    && plan.fresh
                    && index + 1 == plan.missing.len() =>
            {
                remove_created(&created);
                return Ok(None);
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => {
                remove_created(&created);
                return Err(error).context("create the destination directory");
            }
        }
        let child = crate::sys::open_at(
            directory.as_raw_fd(),
            &name,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0,
        )
        .context("open the destination directory")?;
        if new {
            crate::rooted::check_created_directory(&directory, &child)
                .context("create the destination directory")?;
        }
        directory = child;
    }
    let deferred = !plan.copied.is_empty();
    if deferred {
        // The copy resolved the path again, perhaps through a symlink that
        // has changed.
        let here = |directory: &File| crate::rooted::metadata_at(directory.as_raw_fd(), c".");
        let now = resolve_directory(&plan.container, plan.policy)
            .ok()
            .flatten();
        if !now.is_some_and(|now| {
            matches!((here(&now), here(&directory)), (Ok(now), Ok(then)) if id(now) == id(then))
        }) {
            let message = "syq mv: the destination directory changed while some sources were copied, so nothing was renamed";
            crate::output::diagnostic!("{message}");
            report.error(message, None);
            report.skipped(&plan.renames);
            return Ok(Some(1));
        }
    }
    let profile = syq_rooted::fs_caps::profile(&directory);
    let mut renamer = Renamer {
        trusted: profile.atomic_no_replace_rename,
        numbered: profile.link_counts_trusted,
        renumbered: syq_rooted::fs_caps::renumbers_files(&directory),
        directory,
        no_replace: true,
        strict: plan.strict,
        must_exist: plan.must_exist,
        deferred,
        moved: HashSet::new(),
    };
    let mut replaced = 0;
    for (index, rename) in plan.renames.iter().enumerate() {
        // A signal ends the move only once it has passed it on to a copy's
        // processes, if some sources were copied first.
        let renamed = match signals::received() {
            Some(_) => Err(io::Error::other("interrupted")),
            None => renamer.rename(rename, index),
        };
        let error = match renamed {
            Ok(replaces) => {
                replaced += usize::from(replaces);
                show("renamed", rename, replaces);
                report.rename(rename, "renamed", Some(replaces));
                continue;
            }
            Err(error) => error,
        };
        // Where the source may not be removed, or nothing new may be made at
        // the destination, a copy and removal would only copy everything
        // before failing. Otherwise a copy may do better: it can find that an
        // existing file already matches, and widen permissions.
        let hopeless = denied(&error)
            && (!writable(&rename.parent.directory)
                || (rename.replaces.is_none() && copy.widen_dirs == WidenDirs::None));
        // A reason of our own, not the system's, is no reason to copy: where
        // both names lead to one file, removing the source would remove it.
        let refused = error.raw_os_error().is_none();
        if index == 0 {
            remove_created(&created);
            if !hopeless && !refused && !deferred {
                // Another mount of one filesystem, a filesystem without the
                // rename this needs, or an entry that changed meanwhile. The
                // copy decides.
                return Ok(None);
            }
        }
        let message = format!(
            "syq mv: cannot rename {} to {}: {error}",
            rename.label.display(),
            rename.target_label.display()
        );
        crate::output::diagnostic!("{message}");
        report.rename(rename, "failed", None);
        report.error(&message, None);
        report.skipped(&plan.renames[index + 1..]);
        if index > 0 {
            crate::output::diagnostic!(
                "syq mv: renamed {index} of {count} sources: {}",
                list(&plan.renames[..index])
            );
        }
        if index > 0 || deferred {
            crate::output::diagnostic!(
                "syq mv: still where they were: {}; to move these, run syq mv again with them alone",
                list(&plan.renames[index..])
            );
        }
        return Ok(Some(1));
    }
    summary("renamed", replaced, "");
    Ok(Some(0))
}

/// What the copy's terminal result says, read from its result stream. A
/// field that is missing or of another type stays None, which never counts
/// as success.
#[derive(Debug, Default, PartialEq)]
struct Outcome {
    status: Option<String>,
    errors: Option<u64>,
    excluded: Option<u64>,
    dry_run: Option<bool>,
    /// It told what sources it copied, and that was passed on.
    told_sources: bool,
    record: serde_json::Value,
    kept: u64,
    /// Sources that the service has renamed for the copy, and that it could not.
    renamed: u64,
    renames_failed: u64,
}

impl Outcome {
    fn from_record(record: serde_json::Value) -> Self {
        Self {
            status: record["status"].as_str().map(str::to_owned),
            errors: record["errors"].as_u64(),
            excluded: record["files_excluded"].as_u64(),
            dry_run: record["dry_run"].as_bool(),
            told_sources: false,
            record,
            kept: 0,
            renamed: 0,
            renames_failed: 0,
        }
    }

    /// Why the sources must stay, or None when the copy took all of them.
    fn refusal(&self, dry_run: bool) -> Option<String> {
        if self.status.as_deref() != Some("success") || self.errors != Some(0) {
            return Some("the copy did not report complete success".into());
        }
        if self.dry_run != Some(dry_run) {
            return Some(if dry_run {
                "the copy did not report a preview".into()
            } else {
                // For example SYQ_CP_OPTIONS=--dry-run on the machine that
                // ran it.
                "the copy reported only a preview (dry run), not a copy".into()
            });
        }
        match self.excluded {
            Some(0) if !dry_run && !self.told_sources => {
                Some("the copy did not report which sources it copied".into())
            }
            Some(0) => None,
            Some(excluded) => Some(format!(
                "the copy left out {excluded} {}; special files need --copy-metadata=specials, and a source cannot be its own destination",
                if excluded == 1 { "entry" } else { "entries" }
            )),
            None => Some("the copy did not report what it left out".into()),
        }
    }
}

/// Copy the sources and remove them once the copy has taken them all, with
/// the `renames` of other sources in between.
fn copy_then_remove(
    argv: &[OsString],
    request: &Request,
    renames: Option<Plan>,
    report: &mut Report,
) -> Result<i32> {
    let forwarding = signals::forward()?;
    report.forwarding = true;
    let result = run_children(argv, request, renames, report);
    report.forwarding = false;
    // Every child has ended and been reaped.
    if let Some(signal) = signals::received() {
        drop(forwarding);
        signals::end_by(signal);
    }
    result
}

/// Owns the pre-copy listing/removal child alongside our end of its control
/// socket, guaranteeing the socket is shut down before waiting on the child on
/// every exit path (including errors from `copy()`). Closing it is not enough:
/// what passes on the copy's sources can still hold it.
struct ListedRemover {
    control: Option<UnixStream>,
    child: signals::Running,
}

impl ListedRemover {
    fn read_ready(&mut self) -> bool {
        let mut word = [0u8; 1];
        let Some(control) = self.control.as_mut() else {
            return false;
        };
        matches!(read_word(control, &mut word), Ok(1) if word == *b"L")
    }

    /// The end of its input tells the waiting removal child to remove nothing,
    /// unless it was told to.
    fn end_input(&mut self) {
        if let Some(control) = self.control.take() {
            let _ = control.shutdown(std::net::Shutdown::Both);
        }
    }

    fn cancel(mut self) -> io::Result<std::process::ExitStatus> {
        self.end_input();
        self.child.wait()
    }

    /// Have it remove what was copied. `renamed` tells that the service has renamed others.
    fn commit(mut self, renamed: bool) -> (io::Result<()>, io::Result<std::process::ExitStatus>) {
        let word = if renamed { b"N" } else { b"R" };
        let sent = match self.control.as_mut() {
            Some(control) => control.write_all(word),
            None => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "removal control socket closed",
            )),
        };
        self.end_input();
        (sent, self.child.wait())
    }
}

impl Drop for ListedRemover {
    fn drop(&mut self) {
        self.end_input();
    }
}

fn run_children(
    argv: &[OsString],
    request: &Request,
    renames: Option<Plan>,
    report: &mut Report,
) -> Result<i32> {
    // The plan leaves everything to one copy only before anything changes.
    let rename_others = |renames: Option<Plan>, report: &mut Report| match renames {
        Some(plan) => Ok(rename(plan, &request.copy, report)?.unwrap_or(1)),
        None => anyhow::Ok(0),
    };
    let skipped = |report: &mut Report| {
        if let Some(plan) = &renames {
            report.skipped(&plan.renames);
        }
    };
    if request.copy.dry_run {
        if let Some(code) = copy(argv, request, None, report)? {
            skipped(report);
            return Ok(code);
        }
        if !request.copy.quiet {
            crate::output::human_stdout!("syq mv: source removal after a successful copy");
        }
        let (mut child, records) = removal(request, None, report)?;
        let code = finish_removal(child.wait(), true, records, report)?;
        return if code == 0 {
            rename_others(renames, report)
        } else {
            skipped(report);
            Ok(code)
        };
    }
    // List the sources before the copy starts, and have the copy tell which
    // it copied. The removal takes only what is among both: nothing that was
    // added since, and nothing that was away when the copy looked.
    let (ours, theirs) = crate::process::with_inheritance_guard(UnixStream::pair)?;
    let (child, records) = removal(request, Some(theirs.as_raw_fd()), report)?;
    drop(theirs);
    let mut remover = ListedRemover {
        control: Some(ours),
        child,
    };
    if !remover.read_ready() {
        let status = remover.cancel()?;
        let message = "syq mv: could not list the sources, so nothing was copied or removed";
        crate::output::diagnostic!("{message}");
        report.error(message, Some("removal"));
        skipped(report);
        return Ok(status.code().filter(|code| *code != 0).unwrap_or(1));
    }
    let control = remover.control.as_ref().map(UnixStream::try_clone);
    let control = control.transpose().context("reach the source removal")?;
    if let Some(code) = copy(argv, request, control, report)? {
        let _ = remover.cancel();
        skipped(report);
        return Ok(code);
    }
    if signals::received().is_some() {
        let _ = remover.cancel();
        // The copy can have had some renamed.
        crate::output::diagnostic!("syq mv: interrupted before the copied sources were removed");
        return Ok(1);
    }
    let mixed = renames.is_some();
    let code = match rename_others(renames, report)? {
        0 if mixed && signals::received().is_some() => 1,
        code => code,
    };
    if code != 0 {
        let _ = remover.cancel();
        crate::output::diagnostic!(
            "syq mv: the sources copied before that have not been removed; running syq mv again on them does not copy unchanged files again"
        );
        return Ok(code);
    }
    let (sent, status) = remover.commit(report.service_renamed);
    let code = finish_removal(status, sent.is_ok(), records, report)?;
    if code != 0 {
        crate::output::diagnostic!(
            "syq mv: the copy is complete, but removing the sources failed; what remains can be newer than its copy, so move it again rather than removing it"
        );
    }
    Ok(code)
}

fn finish_removal(
    status: io::Result<std::process::ExitStatus>,
    sent: bool,
    records: Option<Records>,
    report: &mut Report,
) -> Result<i32> {
    let status = status.inspect_err(|_| report.removal(&Outcome::default(), 1))?;
    let code = if sent && status.success() {
        0
    } else {
        status.code().filter(|code| *code != 0).unwrap_or(1)
    };
    if let Some(records) = records {
        let outcome = records.finish();
        if code == 0
            && (outcome.status.as_deref() != Some("success")
                || outcome.errors != Some(0)
                || outcome.dry_run != Some(report.dry_run))
        {
            report.removal(&outcome, 1);
            bail!("the removal did not report complete success; check which sources remain");
        }
        report.removal(&outcome, code);
        if code != 0 && outcome.errors.unwrap_or(0) == 0 {
            report.error("source removal did not finish", Some("removal"));
        }
    }
    Ok(code)
}

fn read_word(socket: &mut UnixStream, word: &mut [u8; 1]) -> io::Result<usize> {
    loop {
        match socket.read(word) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

/// A slow caller can fill both the public and the private pipe. Let a
/// child that handles signals (such as an S3 copy) stop waiting in
/// output::Waiting when cancelled. Only our private write end changes.
fn results_pipe() -> io::Result<(io::PipeReader, io::PipeWriter)> {
    let (reader, writer) = crate::process::with_inheritance_guard(io::pipe)?;
    let fd = writer.as_raw_fd();
    // SAFETY: the writer owns this descriptor until we return it.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((reader, writer))
}

/// Start the `syq rm` that removes the sources: with `socket`, one that
/// lists them first and then waits there for the copy (`rm --move-fd`).
fn removal(
    request: &Request,
    socket: Option<RawFd>,
    report: &Report,
) -> Result<(signals::Running, Option<Records>)> {
    let mut arguments = vec![OsString::from("rm")];
    let mut inherit: Vec<_> = socket.into_iter().collect();
    if let Some(fd) = socket {
        arguments.push(OsString::from(format!("--move-fd={fd}")));
    }
    let pipe = if report.writer.is_some() {
        let (reader, writer) = results_pipe()?;
        arguments.push(format!("--results-fd={}", writer.as_raw_fd()).into());
        inherit.push(writer.as_raw_fd());
        Some((reader, writer))
    } else {
        None
    };
    arguments.extend(crate::cli::mv::removal_arguments(request));
    let mut command = child(arguments, inherit)?;
    for (name, value) in crate::cli::mv::removal_environment(request)? {
        match value {
            Some(value) => command.env(name, value),
            None => command.env_remove(name),
        };
    }
    let child = signals::Running::start(&mut command, signals::REMOVAL).context("start syq rm")?;
    let records = pipe.map(|(reader, _)| read_records(reader, None, report, "removal"));
    Ok((child, records))
}

/// What to say of the sources when a service was renaming them.
const PARTLY_RENAMED: &str = "The service renames one object at a time, so some can be at the destination already and the others where they were. Run syq mv again for these";

/// Run the copy, and tell `removal` what sources it copies. None when it took
/// every one that it found; otherwise the status for the move, which then
/// removes nothing.
fn copy(
    argv: &[OsString],
    request: &Request,
    removal: Option<UnixStream>,
    report: &mut Report,
) -> Result<Option<i32>> {
    let (reader, writer) = results_pipe()?;
    let arguments = request.copy_arguments(argv, writer.as_raw_fd());
    let mut command = child(arguments, vec![writer.as_raw_fd()])?;
    let mut process =
        signals::Running::start(&mut command, signals::COPY).context("start syq cp")?;
    drop(writer);
    let records = read_records(reader, removal, report, "copy");
    let renaming = records.renaming.clone();
    let status = process
        .wait()
        .inspect_err(|_| report.copy(&Outcome::default(), 1))?;
    let outcome = records.finish();
    report.service_renamed = renaming.load(Relaxed);
    if !status.success() {
        let code = status.code().unwrap_or(1);
        let message = match renaming.load(Relaxed) {
            false => "syq mv: the copy did not finish, so no source was removed",
            true => &format!("syq mv: the move did not finish. {PARTLY_RENAMED}"),
        };
        crate::output::diagnostic!("{message}");
        report.copy(&outcome, code);
        if outcome.errors.unwrap_or(0) == 0 {
            report.error(message, Some("copy"));
        }
        return Ok(Some(code));
    }
    if let Some(reason) = outcome.refusal(request.copy.dry_run) {
        let message = match renaming.load(Relaxed) {
            false => format!("syq mv: {reason}, so no source was removed"),
            true => format!("syq mv: {reason}. {PARTLY_RENAMED}"),
        };
        crate::output::diagnostic!("{message}");
        report.copy(&outcome, 1);
        report.error(&message, Some("copy"));
        return Ok(Some(1));
    }
    report.copy(&outcome, 0);
    Ok(None)
}

struct Records {
    done: std::sync::mpsc::Receiver<Outcome>,
    // Odd during a write to the caller. A changed value also tells us
    // we were draining the pipe rather than waiting for missing evidence.
    writes: Arc<AtomicU64>,
    /// Whether the copy has begun to have the service rename sources. Also known where
    /// the rest of its report is not.
    renaming: Arc<AtomicBool>,
}

impl Records {
    fn finish(self) -> Outcome {
        use std::sync::mpsc::RecvTimeoutError;
        // A helper that outlives the child can hold the private pipe open.
        // Bound time waiting for a missing terminal record, never time
        // spent delivering results. Leave a stalled writer alone on
        // interruption: copy_then_remove reaps the children and re-raises.
        let mut last = self.writes.load(Relaxed);
        let mut since = Instant::now();
        loop {
            if signals::received().is_some() {
                // Treat the report as incomplete. The child status still
                // determines what we tell the user about the sources.
                return Outcome::default();
            }
            match self.done.recv_timeout(Duration::from_millis(100)) {
                Ok(outcome) => return outcome,
                Err(RecvTimeoutError::Disconnected) => return Outcome::default(),
                Err(RecvTimeoutError::Timeout) => {}
            }
            let now = self.writes.load(Relaxed);
            if now != last || now % 2 == 1 {
                last = now;
                since = Instant::now();
            } else if since.elapsed() >= Duration::from_secs(10) {
                return Outcome::default();
            }
        }
    }
}

fn read_records(
    reader: io::PipeReader,
    removal: Option<UnixStream>,
    report: &Report,
    phase: &'static str,
) -> Records {
    let writer = report.writer.clone();
    let writes = Arc::new(AtomicU64::new(0));
    let progress = writes.clone();
    let renaming = Arc::new(AtomicBool::new(false));
    let begun = renaming.clone();
    let (sender, done) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = sender.send(read_outcome(
            reader,
            removal,
            writer.as_deref().map(|w| (w, phase, &*progress)),
            &begun,
        ));
    });
    Records {
        done,
        writes,
        renaming,
    }
}

/// What `syq mv` does with SIGINT, SIGTERM and SIGHUP while its children
/// run: pass each one on to them, so that none outlives it. The children
/// share its process group, as ssh shares `syq cp`'s, so that they can ask
/// for a password on the terminal; a signal from the terminal reaches them
/// directly too, and they end their own helpers as they would anyway.
mod signals {
    use std::io;
    use std::process::{Child, Command, ExitStatus};
    use std::sync::atomic::{AtomicI32, Ordering::SeqCst};

    /// The removal's slot in `CHILDREN`.
    pub(super) const REMOVAL: usize = 0;
    /// The copy's slot in `CHILDREN`.
    pub(super) const COPY: usize = 1;

    /// The first of these signals received, or 0.
    static RECEIVED: AtomicI32 = AtomicI32::new(0);
    /// The running children's process IDs, or 0.
    static CHILDREN: [AtomicI32; 2] = [AtomicI32::new(0), AtomicI32::new(0)];

    /// Passing the signals on, until dropped. A signal this process
    /// inherited as ignored stays ignored, for it and its children.
    pub(super) struct Forwarding {
        _listeners: crate::process::signals::Owned<crate::process::signals::Registrations>,
    }

    pub(super) fn forward() -> io::Result<Forwarding> {
        let mut signals = Vec::new();
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            if !crate::process::signals::inherited_is_ignored(signal)? {
                signals.push(signal);
            }
        }
        crate::process::signals::owned(&signals, || {
            let mut registrations = crate::process::signals::Registrations::default();
            for &signal in &signals {
                // Only atomics and kill(2) run here.
                let action = move || {
                    crate::output::stop_waiting();
                    let _ = RECEIVED.compare_exchange(0, signal, SeqCst, SeqCst);
                    for child in &CHILDREN {
                        let pid = child.load(SeqCst);
                        if pid > 0 {
                            unsafe { libc::kill(pid, signal) };
                        }
                    }
                };
                registrations.push(unsafe { signal_hook::low_level::register(signal, action) }?);
            }
            Ok(registrations)
        })
        .map(|listeners| Forwarding {
            _listeners: listeners,
        })
    }

    pub(super) fn received() -> Option<i32> {
        Some(RECEIVED.load(SeqCst)).filter(|signal| *signal != 0)
    }

    /// End this process by `signal`, as it would have ended without
    /// passing it on.
    pub(super) fn end_by(signal: i32) -> ! {
        let _ = signal_hook::low_level::emulate_default_handler(signal);
        // Not reached: each of these signals ends a process by default.
        unsafe { libc::_exit(128 + signal) }
    }

    /// A child that the signals pass on to until it is reaped, which
    /// dropping it does too.
    pub(super) struct Running {
        slot: usize,
        child: Child,
        status: Option<ExitStatus>,
    }

    impl Running {
        pub(super) fn start(command: &mut Command, slot: usize) -> io::Result<Self> {
            let child = crate::process::with_inheritance_guard(|| command.spawn())?;
            let pid = child.id() as i32;
            CHILDREN[slot].store(pid, SeqCst);
            // A signal that came before the child was listed.
            if let Some(signal) = received() {
                unsafe { libc::kill(pid, signal) };
            }
            Ok(Self {
                slot,
                child,
                status: None,
            })
        }

        pub(super) fn wait(&mut self) -> io::Result<ExitStatus> {
            if let Some(status) = self.status {
                return Ok(status);
            }
            // Unlisted once it has exited, but before it is reaped: until
            // then its process ID cannot name another process.
            loop {
                let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
                let waited = unsafe {
                    libc::waitid(
                        libc::P_PID,
                        self.child.id() as libc::id_t,
                        &mut info,
                        libc::WEXITED | libc::WNOWAIT,
                    )
                };
                if waited == 0 {
                    break;
                }
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
            CHILDREN[self.slot].store(0, SeqCst);
            let status = self.child.wait()?;
            self.status = Some(status);
            Ok(status)
        }
    }

    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.wait();
        }
    }
}

fn read_outcome(
    reader: io::PipeReader,
    mut removal: Option<UnixStream>,
    relay: Option<(&crate::results::ResultsWriter, &str, &AtomicU64)>,
    renaming: &AtomicBool,
) -> Outcome {
    let mut kept = 0;
    let mut told_sources = false;
    let mut renames: Option<Renames> = None;
    for line in io::BufRead::lines(io::BufReader::new(reader)) {
        let Ok(line) = line else { break };
        let Ok(mut record) = serde_json::from_str::<serde_json::Value>(&line) else {
            continue;
        };
        if record["type"] == crate::results::SOURCES {
            if let Some(replaced) = record["renaming"].as_array() {
                renaming.store(true, Relaxed);
                let replaced = replaced.iter().map(|path| path.to_string());
                renames = Some(Renames {
                    replaced: replaced.collect(),
                    ..Default::default()
                });
                continue;
            }
            let Some(removal) = &mut removal else {
                continue;
            };
            let Ok(message) = copied_sources(&record) else {
                break;
            };
            // If the removal has ended, that shows when it is told to begin.
            // If it has not, the word to begin must not end this message.
            if removal.write_all(&message).is_err() {
                let _ = removal.shutdown(std::net::Shutdown::Both);
            }
            told_sources = true;
        } else if record["type"] == "result" {
            let renames = renames.unwrap_or_default();
            renames.leave_out(&mut record);
            return Outcome {
                told_sources,
                kept,
                renamed: renames.done,
                renames_failed: renames.failed,
                ..Outcome::from_record(record)
            };
        } else if let Some((writer, phase, writes)) = relay {
            match (phase, record["type"].as_str()) {
                (_, Some("error" | "progress")) => record["phase"] = phase.into(),
                ("copy", Some("operation_result")) => {
                    if let Some(renames) = &mut renames {
                        record = renames.take(&record);
                    }
                }
                ("copy", Some("trace")) => {}
                ("removal", Some("selection_result" | "removal_result" | "removal_trace")) => {}
                ("removal", Some("source_kept")) => kept += 1,
                _ => continue,
            }
            writes.fetch_add(1, Relaxed);
            writer.emit_value(record);
            writes.fetch_add(1, Relaxed);
        }
    }
    let renames = renames.unwrap_or_default();
    Outcome {
        kept,
        renamed: renames.done,
        renames_failed: renames.failed,
        ..Outcome::default()
    }
}

/// What a copy has the service rename. It reports that as it does what it copies, and
/// for the caller of the move they are renames.
#[derive(Default)]
struct Renames {
    /// The destinations where something was, as they are written.
    replaced: HashSet<String>,
    done: u64,
    failed: u64,
    symlinks: u64,
    bytes: u64,
}

impl Renames {
    /// The record of a rename for that of a copy.
    fn take(&mut self, copied: &serde_json::Value) -> serde_json::Value {
        let done = copied["disposition"] == "succeeded";
        let mut record = serde_json::json!({
            "type": "rename_result",
            "src": copied["src"],
            "dst": copied["dst"],
            "kind": copied["kind"],
            "disposition": if done { "renamed" } else { "failed" },
        });
        if done {
            self.done += 1;
            self.symlinks += u64::from(copied["kind"] == "symlink");
            self.bytes += copied["bytes"].as_u64().unwrap_or(0);
            let replaces = self.replaced.contains(&copied["dst"].to_string());
            record["replaces"] = replaces.into();
        } else {
            self.failed += 1;
        }
        record
    }

    /// Take the renames out of what the copy says that it has copied.
    fn leave_out(&self, result: &mut serde_json::Value) {
        for (field, renamed) in [
            ("files_transferred", self.done - self.symlinks),
            ("symlinks_created", self.symlinks),
            ("bytes_transferred", self.bytes),
        ] {
            if let Some(count) = result[field].as_u64() {
                result[field] = count.saturating_sub(renamed).into();
            }
        }
    }
}

/// What to tell the removal, which waits for the sources that were copied
/// (`rm::listed_then_wait`).
fn copied_sources(record: &serde_json::Value) -> Result<Vec<u8>> {
    use base64::Engine as _;
    const KEY: usize = std::mem::size_of::<crate::native_rm::EntryKey>();
    let keys = record["keys"].as_str().context("the keys are missing")?;
    let keys = base64::engine::general_purpose::STANDARD_NO_PAD.decode(keys)?;
    anyhow::ensure!(keys.len() % KEY == 0, "a key is cut short");
    let mut message = vec![b'K'];
    message.extend(u32::try_from(keys.len() / KEY)?.to_le_bytes());
    message.extend(keys);
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(record: &str) -> Outcome {
        Outcome {
            told_sources: true,
            ..Outcome::from_record(serde_json::from_str(record).unwrap())
        }
    }

    #[test]
    fn only_a_complete_reported_copy_allows_removal() {
        let complete =
            r#"{"type":"result","status":"success","errors":0,"files_excluded":0,"dry_run":false}"#;
        assert_eq!(outcome(complete).refusal(false), None);
        // Without word of its sources, nothing is known to be copied.
        let silent = Outcome {
            told_sources: false,
            ..outcome(complete)
        };
        assert!(silent.refusal(false).is_some());
        let preview =
            r#"{"type":"result","status":"success","errors":0,"files_excluded":0,"dry_run":true}"#;
        assert_eq!(outcome(preview).refusal(true), None);
        // A preview where a copy was asked for, as SYQ_CP_OPTIONS=--dry-run
        // on another machine would give, removes nothing.
        assert!(outcome(preview).refusal(false).is_some());
        assert!(outcome(complete).refusal(true).is_some());
        for record in [
            r#"{"type":"result","status":"success","files_excluded":0,"dry_run":false}"#,
            r#"{"type":"result","status":"success","errors":"0","files_excluded":0,"dry_run":false}"#,
            r#"{"type":"result","status":"success","errors":0,"dry_run":false}"#,
            r#"{"type":"result","status":"success","errors":0,"files_excluded":-1,"dry_run":false}"#,
            r#"{"type":"result","status":"success","errors":0,"files_excluded":0}"#,
            r#"{"type":"result","status":"success","errors":0,"files_excluded":0,"dry_run":0}"#,
            r#"{"type":"result","status":"partial","errors":0,"files_excluded":0,"dry_run":false}"#,
            r#"{"type":"result","status":"success","errors":1,"files_excluded":0,"dry_run":false}"#,
            r#"{"type":"result","status":"success","errors":0,"files_excluded":2,"dry_run":false}"#,
        ] {
            assert!(outcome(record).refusal(false).is_some(), "{record}");
        }
        assert!(Outcome::default().refusal(false).is_some());
    }

    /// What the copy tells of the sources it copied goes on to the removal.
    #[test]
    fn the_removal_hears_what_sources_were_copied() {
        use base64::Engine as _;
        let result =
            r#"{"type":"result","status":"success","errors":0,"files_excluded":0,"dry_run":false}"#;
        for (keys, told) in [
            (vec![vec![1; 32], vec![2; 16]], true),
            (vec![], false),
            // One that is cut short makes the rest worthless.
            (vec![vec![1; 32], vec![2; 3]], false),
        ] {
            let (reader, mut writer) = io::pipe().unwrap();
            for keys in &keys {
                let keys = base64::engine::general_purpose::STANDARD_NO_PAD.encode(keys);
                writeln!(writer, r#"{{"type":"move_sources","keys":"{keys}"}}"#).unwrap();
            }
            writeln!(writer, "{result}").unwrap();
            drop(writer);
            let (ours, mut removal) = UnixStream::pair().unwrap();
            let outcome = read_outcome(reader, Some(ours), None, &AtomicBool::new(false));
            assert_eq!(outcome.refusal(false).is_none(), told, "{keys:?}");
            let mut heard = Vec::new();
            removal.read_to_end(&mut heard).unwrap();
            if told {
                let expected = [&b"K\x02\0\0\0"[..], &[1; 32], b"K\x01\0\0\0", &[2; 16]];
                assert_eq!(heard, expected.concat());
            }
        }
    }

    /// Once a message to the removal was cut short, it hears of nothing more:
    /// neither that it may begin, nor anything that it takes for the rest.
    #[test]
    fn a_removal_that_misses_a_source_is_not_told_to_begin() {
        use base64::Engine as _;
        let (ours, mut removal) = UnixStream::pair().unwrap();
        // It does not read, and the message is more than the socket holds.
        ours.set_write_timeout(Some(std::time::Duration::from_millis(20)))
            .unwrap();
        let mut control = ours.try_clone().unwrap();
        let (reader, mut writer) = io::pipe().unwrap();
        let telling = std::thread::spawn(move || {
            let keys = base64::engine::general_purpose::STANDARD_NO_PAD.encode(vec![7; 16 << 20]);
            let result = r#"{"type":"result","status":"success","errors":0,"files_excluded":0,"dry_run":false}"#;
            write!(
                writer,
                "{{\"type\":\"move_sources\",\"keys\":\"{keys}\"}}\n{result}\n"
            )
            .unwrap();
        });
        let outcome = read_outcome(reader, Some(ours), None, &AtomicBool::new(false));
        assert_eq!(outcome.refusal(false), None);
        telling.join().unwrap();
        assert!(control.write_all(b"R").is_err());
        let mut heard = Vec::new();
        removal.read_to_end(&mut heard).unwrap();
        assert!(heard.starts_with(b"K") && heard[5..].iter().all(|&byte| byte == 7));
    }

    #[test]
    fn one_server_is_the_same_however_its_address_or_name_is_written() {
        assert!(same_server("::1", "0:0:0:0:0:0:0:1"));
        assert!(same_server("127.0.0.1", "127.0.0.1"));
        assert!(same_server("::ffff:127.0.0.1", "127.0.0.1"));
        assert!(same_server("::FFFF:7f00:1", "127.0.0.1"));
        assert!(same_server(
            "fe80::1%syq-none0",
            "fe80:0:0:0:0:0:0:1%SYQ-NONE0"
        ));
        assert!(same_server("fe80::1%eth0", "fe80::1"));
        assert!(same_server("Nas", "nas"));
        assert!(!same_server("::1", "::2"));
        assert!(!same_server("fe80::1%eth0", "fe80::1%eth1"));
        assert!(!same_server("fe80::1%syq-none0", "fe80::1%syq-none1"));
        assert!(!same_server("::ffff:127.0.0.1", "127.0.0.2"));
        assert!(!same_server("nas", "nas2"));
    }

    /// A zone names one interface by its name or its number, with or
    /// without leading zeros.
    #[test]
    fn a_zone_names_an_interface_by_name_or_number() {
        let loopback = if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        };
        let name = CString::new(loopback).unwrap();
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        assert_ne!(index, 0, "{loopback}");
        assert_eq!(Zone::new(loopback), Zone::Index(index));
        for spelling in [
            format!("{index}"),
            format!("0{index}"),
            format!("00{index}"),
        ] {
            assert_eq!(Zone::new(&spelling), Zone::Index(index), "{spelling}");
            assert!(same_server(
                &format!("fe80::1%{loopback}"),
                &format!("fe80::1%{spelling}")
            ));
        }
        assert!(!same_server(
            &format!("fe80::1%{loopback}"),
            &format!("fe80::1%{}", index + 1)
        ));
    }

    /// Dropping `ListedRemover` (as on an early error from `copy()`) must close
    /// the control socket before waiting on the child, or both would deadlock.
    #[test]
    fn dropping_listed_remover_closes_control_socket_before_waiting() {
        let (ours, theirs) = crate::process::with_inheritance_guard(UnixStream::pair).unwrap();
        let mut command = std::process::Command::new("/bin/sh");
        command.args(["-c", "cat >/dev/null"]);
        command.stdin(std::process::Stdio::from(std::os::fd::OwnedFd::from(
            theirs,
        )));
        let child = signals::Running::start(&mut command, signals::REMOVAL).unwrap();
        let remover = ListedRemover {
            control: Some(ours),
            child,
        };
        drop(remover);
    }
}
