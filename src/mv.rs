//! `syq mv`: rename where one filesystem holds both ends, otherwise copy and
//! then remove.
//!
//! A local move first refuses a destination that overlaps a source: the same
//! entry, a destination inside a source, or a source inside the destination,
//! compared by device and inode, since the removal would delete the copy.
//!
//! The rename path is taken only when every source can be renamed to a
//! destination name that does not exist yet; anything else, including a
//! failed check, goes to the copy path, whose `syq cp` reports problems as a
//! copy would. The copy path first starts the `syq rm` that removes the
//! sources, which lists what they hold and waits. Then it runs `syq cp` with
//! the same arguments, comparing the contents of destination files that
//! already exist, and reads its result stream. Only when the copy's terminal
//! record says it succeeded with no errors, left nothing out, and was not a
//! preview does it let the removal go on, which then removes the listed
//! entries: every one of them is at the destination. Entries created in the
//! sources meanwhile, which the copy may not have seen, stay, and so do the
//! directories that hold them. A failed or partial copy removes nothing, and
//! a preview only previews the removal.
//!
//! SIGINT, SIGTERM and SIGHUP pass on to the `syq rm` and `syq cp` it runs;
//! once they have ended, so does `syq mv`, by the same signal.
use crate::cli::mv::Request;
use crate::cli::{Args, Existence, Location, Placement, SourceSelection};
use crate::proto::OperatorSymlinkPolicy;
use crate::rooted::{OperatorFinalComponent, OperatorResolver, PinnedPath, RootMetadata};
use anyhow::{bail, Context, Result};
use std::collections::{HashMap, HashSet};
use std::ffi::{CString, OsStr, OsString};
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;
use std::time::Duration;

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
    let request = crate::cli::mv::parse(argv).map_err(usage)?;
    let copy = &request.copy;
    check_same_endpoint(copy).map_err(usage)?;
    let local = copy.storage.options.is_none()
        && copy
            .native
            .locations
            .iter()
            .all(|location| !location.is_remote());
    // A base directory that cannot be resolved is the copy's to report.
    if let Some(local) = local.then(|| Local::new(copy)).flatten() {
        local.check_overlap()?;
        if let Some(plan) = local.plan_renames() {
            match rename(plan, copy)? {
                Renamed::All(code) => return Ok(code),
                Renamed::NotHere => {}
            }
        }
    }
    copy_then_remove(argv, &request)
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

/// The directories from `directory` up to `/`, by identity; the first is
/// `directory` itself. Climbing stops early where a parent cannot be opened.
fn ancestry(directory: &File) -> Vec<Id> {
    let mut ids = Vec::new();
    let Ok(mut current) = directory.try_clone() else {
        return ids;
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
        match crate::rooted::open_operator_directory_at(&current, b"..") {
            Ok(parent) => current = parent,
            Err(_) => break,
        }
    }
    ids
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

/// Where the sources land: one exact entry (`--as`), or names inside a
/// directory (`--into`).
enum Landing {
    Exact {
        /// The entry there now, if any.
        entry: Option<(Id, Option<Id>, Vec<u8>)>,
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
    fn new(copy: &'a Args) -> Option<Self> {
        let source_policy = policy(copy.follows_native_source_paths());
        let destination_policy = policy(copy.follows_native_destination_paths());
        // Absolute sources ignore -C, as the copy and the removal do, so an
        // unused -C that does not resolve skips no check.
        let relative = copy.native.locations[..copy.native.locations.len() - 1]
            .iter()
            .any(|source| !expand(&source.path).starts_with(b"/"));
        let base = match (&copy.native.source_root, &copy.native.source_cwd) {
            (Some(root), _) => Some((resolve_directory(&expand(root), source_policy)?, true)),
            (None, Some(cwd)) if relative => {
                Some((resolve_directory(&expand(cwd), source_policy)?, false))
            }
            _ => None,
        };
        Some(Self {
            copy,
            source_policy,
            destination_policy,
            base,
        })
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

    /// A source's final component, not followed, as `syq rm` selects it.
    /// None where the copy decides what the path means or reports it.
    fn source(&self, path: &[u8]) -> Option<PinnedPath> {
        let path = expand(path);
        let entry = OperatorFinalComponent::UnpinnedEntry {
            follow_symlink: false,
        };
        match &self.base {
            Some((directory, confined)) if !path.starts_with(b"/") => {
                OperatorResolver::beneath(directory, *confined, self.source_policy)
                    .ok()?
                    .resolve(&path, entry, false, &mut Vec::new())
                    .ok()
            }
            Some((_, true)) => None,
            _ => OperatorResolver::resolve_process(
                &path,
                self.source_policy,
                entry,
                false,
                &mut Vec::new(),
            )
            .ok(),
        }
    }

    fn landing(&self) -> Result<Option<Landing>> {
        let target = self.target();
        if self.copy.native.placement == Placement::As {
            let entry = OperatorFinalComponent::UnpinnedEntry {
                follow_symlink: false,
            };
            let Ok(resolved) = OperatorResolver::resolve_process(
                &target,
                self.destination_policy,
                entry,
                true,
                &mut Vec::new(),
            ) else {
                return Ok(None);
            };
            let parent_entry = |parent: &File, metadata, name: &CString| {
                let above = ancestry(parent);
                let parent = above.first().copied();
                (
                    above,
                    Some((id(metadata), parent, name.to_bytes().to_vec())),
                )
            };
            let (above, entry) = match resolved {
                PinnedPath::Missing(missing) => {
                    let (parent, components) = missing.into_parts();
                    check_missing(&self.target_label(), &components)?;
                    (ancestry(&parent), None)
                }
                PinnedPath::Leaf(leaf) => {
                    let metadata = leaf.metadata();
                    let (parent, name, _, _) = leaf.into_parts();
                    parent_entry(&parent, metadata, &name)
                }
                PinnedPath::Directory(directory) => {
                    let metadata = directory.metadata();
                    let (directory, entry) = directory.into_parts();
                    match entry {
                        Some(entry) => {
                            let (parent, name, _, _) = entry.into_parts();
                            parent_entry(&parent, metadata, &name)
                        }
                        None => {
                            let above = ancestry(&directory).into_iter().skip(1).collect();
                            (above, Some((id(metadata), None, Vec::new())))
                        }
                    }
                }
                PinnedPath::OpenFile(_) => return Ok(None),
            };
            return Ok(Some(Landing::Exact { entry, above }));
        }
        let Ok(resolved) = OperatorResolver::resolve_process(
            &target,
            self.destination_policy,
            OperatorFinalComponent::Directory,
            true,
            &mut Vec::new(),
        ) else {
            return Ok(None);
        };
        Ok(match resolved {
            PinnedPath::Directory(directory) => {
                let (directory, _) = directory.into_parts();
                Some(Landing::Inside {
                    above: ancestry(&directory),
                    directory: Some(directory),
                })
            }
            PinnedPath::Missing(missing) => {
                let (parent, components) = missing.into_parts();
                check_missing(&self.target_label(), &components)?;
                Some(Landing::Inside {
                    above: ancestry(&parent),
                    directory: None,
                })
            }
            _ => None,
        })
    }

    /// Refuse a move whose copy could land where its removal then deletes,
    /// before anything changes. Paths that do not resolve are left to the
    /// copy, which reports them and so removes nothing.
    fn check_overlap(&self) -> Result<()> {
        let landing = self.landing()?;
        let follow = self.copy.follows_native_source_paths();
        let mut roots = Vec::new();
        let mut names = Vec::new();
        // The directories above the sources, each with the first source
        // beneath it, to find a destination that contains one.
        let mut containing: HashMap<Id, usize> = HashMap::new();
        let mut climbed = HashSet::new();
        let mut climb = |above: &[Id], index: usize| {
            for ancestor in above {
                containing.entry(*ancestor).or_insert(index);
            }
        };
        for source in self.sources() {
            let path = label(&source.path);
            let index = roots.len();
            // The removal's target, its parent's identity, and its name.
            let (metadata, parent, name) = match self.source(&source.path) {
                Some(PinnedPath::Leaf(leaf)) => {
                    let metadata = leaf.metadata();
                    let directory_selector = matches!(
                        source.selection,
                        SourceSelection::Directory | SourceSelection::Contents
                    );
                    if follow && directory_selector && metadata.is_symlink() {
                        bail!(
                            "{} is a symlink: syq mv would copy the directory it names and then could not remove the link; name the directory itself, or move the link with --src-non-dir",
                            path.display()
                        );
                    }
                    let (parent, name, _, _) = leaf.into_parts();
                    (metadata, Some(parent), name.to_bytes().to_vec())
                }
                Some(PinnedPath::Directory(directory)) => {
                    let metadata = directory.metadata();
                    let (opened, entry) = directory.into_parts();
                    if source.copies_contents() {
                        let readable = crate::sys::open_at(
                            opened.as_raw_fd(),
                            c".",
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                            0,
                        );
                        if let Ok(inside) = readable.and_then(crate::sys::directory_names) {
                            names.extend(inside);
                        }
                    }
                    match entry {
                        Some(entry) => {
                            let (parent, name, _, _) = entry.into_parts();
                            (metadata, Some(parent), name.to_bytes().to_vec())
                        }
                        // The path ended at its base, such as `.`.
                        None => {
                            let above = ancestry(&opened);
                            climb(above.get(1..).unwrap_or_default(), index);
                            roots.push(Root {
                                id: id(metadata),
                                label: path,
                                parent: above.get(1).copied(),
                                name: Vec::new(),
                                contents: source.copies_contents(),
                            });
                            continue;
                        }
                    }
                }
                _ => continue,
            };
            if !source.copies_contents() {
                if let Some(name) = crate::cli::native_basename(&source.path) {
                    names.push(name.to_vec());
                }
            }
            let parent = parent.and_then(|parent| {
                let parent_id = crate::rooted::metadata_at(parent.as_raw_fd(), c".")
                    .ok()
                    .map(id)?;
                // Sources in one directory share what is above it.
                if climbed.insert(parent_id) {
                    climb(&ancestry(&parent), index);
                }
                Some(parent_id)
            });
            roots.push(Root {
                id: id(metadata),
                label: path,
                parent,
                name,
                contents: source.copies_contents(),
            });
        }
        let Some(landing) = landing.filter(|_| !roots.is_empty()) else {
            return Ok(());
        };
        let target = label(&self.copy.native.locations.last().expect("copy target").path);
        let by_id: HashMap<Id, usize> = roots
            .iter()
            .enumerate()
            .map(|(index, root)| (root.id, index))
            .collect();

        let (above, entries) = match landing {
            Landing::Exact { entry, above } => (
                above,
                entry
                    .map(|(entry, parent, name)| vec![(entry, parent, name, target.clone())])
                    .unwrap_or_default(),
            ),
            Landing::Inside { directory, above } => {
                let mut entries = Vec::new();
                if let Some(directory) = directory {
                    let parent = above.first().copied();
                    for name in &names {
                        let Ok(name) = CString::new(name.clone()) else {
                            continue;
                        };
                        if let Ok(metadata) =
                            crate::rooted::metadata_at(directory.as_raw_fd(), &name)
                        {
                            entries.push((
                                id(metadata),
                                parent,
                                name.to_bytes().to_vec(),
                                target.join(OsStr::from_bytes(name.to_bytes())),
                            ));
                        }
                    }
                }
                (above, entries)
            }
        };
        if let Some(root) = above.iter().find_map(|ancestor| by_id.get(ancestor)) {
            bail!(
                "cannot move {} into {}, which is inside it",
                roots[*root].label.display(),
                target.display()
            );
        }
        for (entry, parent, name, destination) in entries {
            if let Some(root) = by_id.get(&entry).map(|index| &roots[*index]) {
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
                    && root.name.eq_ignore_ascii_case(&name)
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
        Ok(())
    }

    /// Plan renames for a local move, or None where the copy path must
    /// decide: a destination name exists, a source is not what its selector
    /// requires, or any lookup fails. Nothing is changed here.
    fn plan_renames(&self) -> Option<Plan> {
        let copy = self.copy;
        let follow = copy.follows_native_source_paths();
        let target = self.target();
        let mut renames = Vec::new();
        for source in self.sources() {
            let path = &source.path;
            let resolved = self.source(path)?;
            let label = label(path);
            match (resolved, source.selection) {
                (PinnedPath::Directory(directory), SourceSelection::Contents) => {
                    let (directory, _) = directory.into_parts();
                    let readable = crate::sys::open_at(
                        directory.as_raw_fd(),
                        c".",
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                        0,
                    )
                    .ok()?;
                    // One descriptor serves every entry of the directory.
                    let directory = Rc::new(directory);
                    for name in crate::sys::directory_names(readable).ok()? {
                        let name = CString::new(name).ok()?;
                        let child = label.join(OsStr::from_bytes(name.as_bytes()));
                        renames.push(Rename {
                            parent: directory.clone(),
                            target_name: name.clone(),
                            target_label: PathBuf::new(),
                            name,
                            label: child,
                        });
                    }
                }
                (
                    PinnedPath::Directory(directory),
                    SourceSelection::Named
                    | SourceSelection::NamedNoFollow
                    | SourceSelection::Directory,
                ) => {
                    let (_, entry) = directory.into_parts();
                    let (parent, name, _, _) = entry?.into_parts();
                    let target_name = CString::new(crate::cli::native_basename(path)?).ok()?;
                    renames.push(Rename {
                        parent: Rc::new(parent),
                        name,
                        label,
                        target_name,
                        target_label: PathBuf::new(),
                    });
                }
                (PinnedPath::Leaf(leaf), selection) => {
                    let symlink = leaf.metadata().is_symlink();
                    // A named symlink needs --src-non-dir to move the link
                    // itself; the copy explains that. With a follow option
                    // the copy takes what the link names instead, or refuses
                    // a directory that --src-non-dir names through a link.
                    let allowed = match selection {
                        SourceSelection::File => !(symlink && follow),
                        SourceSelection::Named | SourceSelection::NamedNoFollow => !symlink,
                        _ => false,
                    };
                    if !allowed {
                        return None;
                    }
                    let (parent, name, _, _) = leaf.into_parts();
                    let target_name = CString::new(crate::cli::native_basename(path)?).ok()?;
                    renames.push(Rename {
                        parent: Rc::new(parent),
                        name,
                        label,
                        target_name,
                        target_label: PathBuf::new(),
                    });
                }
                _ => return None,
            }
        }

        // The directory that receives the renamed entries.
        let (container, name) = if copy.native.placement == Placement::As {
            let name = crate::cli::native_basename(&target)?;
            let parent = &target[..target.len() - name.len()];
            let parent = if parent.is_empty() { b"." } else { parent };
            (parent.to_vec(), Some(name.to_vec()))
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
        match (copy.native.target_existence, name.is_some()) {
            // --into-new needs a new directory; --into-existing needs one
            // that exists.
            (Existence::New, false) if exists => return None,
            (Existence::Existing, false) if !exists => return None,
            // --as-existing replaces or merges, which the copy does.
            (Existence::Existing, true) => return None,
            _ => {}
        }
        let device = crate::rooted::metadata_at(nearest.as_raw_fd(), c".")
            .ok()?
            .dev;
        let mut names = HashSet::new();
        for rename in &mut renames {
            if let Some(name) = &name {
                rename.target_name = CString::new(name.clone()).ok()?;
            }
            // Two sources with one name, or a name already at the
            // destination: the copy decides what happens.
            if !names.insert(rename.target_name.clone()) {
                return None;
            }
            if exists
                && crate::rooted::metadata_at(nearest.as_raw_fd(), &rename.target_name).is_ok()
            {
                return None;
            }
            let source =
                crate::rooted::metadata_at(rename.parent.as_raw_fd(), &rename.name).ok()?;
            if source.dev != device {
                return None;
            }
            rename.target_label = Path::new(OsStr::from_bytes(&container))
                .join(OsStr::from_bytes(rename.target_name.as_bytes()));
        }
        Some(Plan {
            renames,
            nearest,
            fresh: copy.native.target_existence == Existence::New && name.is_none(),
            missing,
        })
    }
}

/// One source and the name it gets.
struct Rename {
    parent: Rc<File>,
    name: CString,
    label: PathBuf,
    target_name: CString,
    target_label: PathBuf,
}

/// Every rename, into one destination directory.
struct Plan {
    renames: Vec<Rename>,
    /// The existing directory nearest the destination directory.
    nearest: File,
    /// Directories to create beneath `nearest`, outermost first.
    missing: Vec<Vec<u8>>,
    /// The last of them must be created here (`--into-new`), not found.
    fresh: bool,
}

enum Renamed {
    /// Every source was renamed, or the attempt ended with this status.
    All(i32),
    /// Nothing was renamed; the copy path takes over.
    NotHere,
}

fn resolve_directory(path: &[u8], policy: OperatorSymlinkPolicy) -> Option<File> {
    match OperatorResolver::resolve_process(
        path,
        policy,
        OperatorFinalComponent::Directory,
        false,
        &mut Vec::new(),
    )
    .ok()?
    {
        PinnedPath::Directory(directory) => Some(directory.into_parts().0),
        _ => None,
    }
}

/// Errors that a copy and removal would meet too, so trying one would only
/// copy everything before failing.
fn denied(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EACCES | libc::EPERM | libc::EROFS)
    )
}

fn rename(plan: Plan, copy: &Args) -> Result<Renamed> {
    let count = plan.renames.len();
    let show = |verb: &str, rename: &Rename| {
        if copy.verbose > 0 && !copy.quiet {
            crate::output::human_stdout!(
                "{verb} {} -> {}",
                rename.label.display(),
                rename.target_label.display()
            );
        }
    };
    if copy.dry_run {
        for rename in &plan.renames {
            show("would rename", rename);
        }
        if !copy.quiet {
            crate::output::human_stdout!(
                "syq: would rename {count} {} (dry run)",
                if count == 1 { "entry" } else { "entries" }
            );
        }
        return Ok(Renamed::All(0));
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
        match crate::sys::retry_zero(|| unsafe {
            libc::mkdirat(directory.as_raw_fd(), name.as_ptr(), 0o777)
        }) {
            Ok(()) => created.push((directory.try_clone()?, name.clone())),
            // Another process made the directory --into-new requires to be
            // new: the copy refuses it.
            Err(error)
                if error.kind() == io::ErrorKind::AlreadyExists
                    && plan.fresh
                    && index + 1 == plan.missing.len() =>
            {
                remove_created(&created);
                return Ok(Renamed::NotHere);
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => {
                remove_created(&created);
                return Err(error).context("create the destination directory");
            }
        }
        directory = crate::sys::open_at(
            directory.as_raw_fd(),
            &name,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0,
        )
        .context("open the destination directory")?;
    }
    for (index, rename) in plan.renames.iter().enumerate() {
        let renamed = crate::rooted::rename_noreplace(
            rename.parent.as_raw_fd(),
            &rename.name,
            directory.as_raw_fd(),
            &rename.target_name,
        );
        match renamed {
            Ok(()) => show("renamed", rename),
            // Nothing has moved yet: another mount of one filesystem, a
            // filesystem without no-replace renames, a directory moved into
            // itself, or a name that appeared meanwhile. The copy decides.
            Err(error) if index == 0 && !denied(&error) => {
                remove_created(&created);
                return Ok(Renamed::NotHere);
            }
            Err(error) => {
                crate::output::diagnostic!(
                    "syq mv: cannot rename {} to {}: {error}",
                    rename.label.display(),
                    rename.target_label.display()
                );
                if index == 0 {
                    remove_created(&created);
                } else {
                    crate::output::diagnostic!(
                        "syq mv: renamed {index} of {count} sources; the rest are where they were"
                    );
                }
                return Ok(Renamed::All(1));
            }
        }
    }
    if !copy.quiet {
        crate::output::human_stdout!(
            "syq: renamed {count} {}",
            if count == 1 { "entry" } else { "entries" }
        );
    }
    Ok(Renamed::All(0))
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
}

impl Outcome {
    fn from_record(record: &serde_json::Value) -> Self {
        Self {
            status: record["status"].as_str().map(str::to_owned),
            errors: record["errors"].as_u64(),
            excluded: record["files_excluded"].as_u64(),
            dry_run: record["dry_run"].as_bool(),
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
            Some(0) => None,
            Some(excluded) => Some(format!(
                "the copy left out {excluded} {}; special files need --copy-metadata=specials, and a source cannot be its own destination",
                if excluded == 1 { "entry" } else { "entries" }
            )),
            None => Some("the copy did not report what it left out".into()),
        }
    }
}

fn copy_then_remove(argv: &[OsString], request: &Request) -> Result<i32> {
    let forwarding = signals::forward()?;
    let result = run_children(argv, request);
    // Every child has ended and been reaped.
    if let Some(signal) = signals::received() {
        drop(forwarding);
        signals::end_by(signal);
    }
    result
}

/// Owns the pre-copy listing/removal child alongside our end of its control
/// socket, guaranteeing the socket closes before waiting on the child on every
/// exit path (including errors from `copy()`).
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

    fn cancel(mut self) -> io::Result<std::process::ExitStatus> {
        // Closing the socket tells the waiting removal child to remove nothing.
        self.control.take();
        self.child.wait()
    }

    fn commit(mut self) -> (io::Result<()>, io::Result<std::process::ExitStatus>) {
        let sent = match self.control.as_mut() {
            Some(control) => control.write_all(b"R"),
            None => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "removal control socket closed",
            )),
        };
        self.control.take();
        (sent, self.child.wait())
    }
}

impl Drop for ListedRemover {
    fn drop(&mut self) {
        self.control.take();
    }
}

fn run_children(argv: &[OsString], request: &Request) -> Result<i32> {
    if request.copy.dry_run {
        if let Some(code) = copy(argv, request)? {
            return Ok(code);
        }
        if !request.copy.quiet {
            crate::output::human_stdout!("syq mv: source removal after a successful copy");
        }
        let status = removal(request, None)?.wait()?;
        return Ok(status.code().unwrap_or(1));
    }
    // List the sources before the copy starts, so that the removal takes
    // only what existed then, all of which the copy sees.
    let (ours, theirs) = crate::process::with_inheritance_guard(UnixStream::pair)?;
    let child = removal(request, Some(theirs.as_raw_fd()))?;
    drop(theirs);
    let mut remover = ListedRemover {
        control: Some(ours),
        child,
    };
    if !remover.read_ready() {
        let status = remover.cancel()?;
        crate::output::diagnostic!(
            "syq mv: could not list the sources, so nothing was copied or removed"
        );
        return Ok(status.code().filter(|code| *code != 0).unwrap_or(1));
    }
    if let Some(code) = copy(argv, request)? {
        let _ = remover.cancel();
        return Ok(code);
    }
    if signals::received().is_some() {
        let _ = remover.cancel();
        crate::output::diagnostic!("syq mv: interrupted after the copy, so no source was removed");
        return Ok(1);
    }
    let (sent, status) = remover.commit();
    let status = status?;
    if sent.is_err() || !status.success() {
        crate::output::diagnostic!(
            "syq mv: everything was copied, but removing the sources failed; the copies are complete, and the sources that remain can be removed with syq rm"
        );
        return Ok(status.code().filter(|code| *code != 0).unwrap_or(1));
    }
    Ok(0)
}

fn read_word(socket: &mut UnixStream, word: &mut [u8; 1]) -> io::Result<usize> {
    loop {
        match socket.read(word) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

/// Start the `syq rm` that removes the sources: with `socket`, one that
/// lists them first and then waits there for the copy (`rm --move-fd`).
fn removal(request: &Request, socket: Option<RawFd>) -> Result<signals::Running> {
    let mut arguments = vec![OsString::from("rm")];
    if let Some(fd) = socket {
        arguments.push(OsString::from(format!("--move-fd={fd}")));
    }
    arguments.extend(crate::cli::mv::removal_arguments(request));
    let mut command = child(arguments, socket.into_iter().collect())?;
    for (name, value) in crate::cli::mv::removal_environment(request)? {
        match value {
            Some(value) => command.env(name, value),
            None => command.env_remove(name),
        };
    }
    signals::Running::start(&mut command, signals::REMOVAL).context("start syq rm")
}

/// Run the copy. None when it took every source; otherwise the status for
/// the move, which then removes nothing.
fn copy(argv: &[OsString], request: &Request) -> Result<Option<i32>> {
    let (reader, writer) = crate::process::with_inheritance_guard(io::pipe)?;
    // The results option goes first: after `--` it would name a source.
    let mut arguments = vec![
        OsString::from("cp"),
        OsString::from(format!("--results-fd={}", writer.as_raw_fd())),
    ];
    // A destination file with the source's size and time counts as the
    // same file unless the contents are compared. A copy keeps its source,
    // but a move deletes it, so compare files that already exist; between
    // two S3 locations, which syq never reads, count only stored hashes or
    // checksums, and copy again otherwise. The option also marks the copy
    // as a move's.
    arguments.push(OsString::from("--compare-contents"));
    arguments.extend(argv.iter().cloned());
    let mut command = child(arguments, vec![writer.as_raw_fd()])?;
    let mut process =
        signals::Running::start(&mut command, signals::COPY).context("start syq cp")?;
    drop(writer);
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = sender.send(read_outcome(reader));
    });
    let status = process.wait()?;
    // A helper that outlived the copy could hold the stream open; the
    // terminal record arrives before the copy exits.
    let outcome = receiver
        .recv_timeout(Duration::from_secs(10))
        .unwrap_or_default();
    let code = status.code().unwrap_or(1);
    if !status.success() {
        crate::output::diagnostic!("syq mv: the copy did not finish, so no source was removed");
        return Ok(Some(if code == 0 { 1 } else { code }));
    }
    if let Some(reason) = outcome.refusal(request.copy.dry_run) {
        crate::output::diagnostic!("syq mv: {reason}, so no source was removed");
        return Ok(Some(1));
    }
    Ok(None)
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

fn read_outcome(reader: io::PipeReader) -> Outcome {
    for line in io::BufRead::lines(io::BufReader::new(reader)) {
        let Ok(line) = line else { break };
        let Ok(record) = serde_json::from_str::<serde_json::Value>(&line) else {
            continue;
        };
        if record["type"] == "result" {
            return Outcome::from_record(&record);
        }
    }
    Outcome::default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(record: &str) -> Outcome {
        Outcome::from_record(&serde_json::from_str(record).unwrap())
    }

    #[test]
    fn only_a_complete_reported_copy_allows_removal() {
        let complete =
            r#"{"type":"result","status":"success","errors":0,"files_excluded":0,"dry_run":false}"#;
        assert_eq!(outcome(complete).refusal(false), None);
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
