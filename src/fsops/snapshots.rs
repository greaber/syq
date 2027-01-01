//! Optional bases on the receiving machine. The ordinary control connection
//! registers the directories once. Workers supply only destination names.
use super::*;
use crate::proto::MAX_HELD_SNAPSHOTS;
use crate::rooted::HeldParent;
use clap::Parser;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering::Relaxed};

#[derive(Clone, Debug, Default, Parser)]
pub(crate) struct Options {
    /// Link matching files from an earlier snapshot on the destination (up to 20 directories)
    #[arg(long, value_name = "DIR", alias = "delegated-link-dest")]
    pub link_dest: Vec<PathBuf>,
    /// Share identical extents when a snapshot file cannot be hardlinked (Linux destination)
    #[arg(long, requires = "link_dest")]
    pub dedupe: bool,
}

impl Options {
    pub fn enabled(&self) -> bool {
        !self.link_dest.is_empty()
    }
}

/// Fallbacks that cost the copy disk space, raised once each in this
/// receiver and reported by the copy when it ends (`Request::SnapshotNotices`).
pub(crate) const NOTICE_OTHER_FILESYSTEM: u8 = 1;
pub(crate) const NOTICE_LINK_LIMIT: u8 = 2;
pub(crate) const NOTICE_DEDUPE_UNSUPPORTED: u8 = 4;
pub(crate) const NOTICE_LINKS_UNAVAILABLE: u8 = 8;
static NOTICES: AtomicU8 = AtomicU8::new(0);

fn notice(bits: u8) {
    if bits != 0 {
        NOTICES.fetch_or(bits, Relaxed);
    }
}

pub(super) fn notices() -> u8 {
    NOTICES.load(Relaxed)
}

struct Snapshots {
    roots: Vec<Root>,
    #[cfg(target_os = "linux")]
    dedupe: bool,
    /// What request paths add before a snapshot path: the `--as` name of a
    /// directory copy. Learned from the first plan, for `dedupe`, whose
    /// request has none.
    prefix: OnceLock<PathBytes>,
}

static SNAPSHOTS: OnceLock<Snapshots> = OnceLock::new();

/// Open all the roots before any destination changes. Pruning needs the
/// identities of these exact directories, even if a copy replaces a symlink
/// that led to one of them.
pub(crate) fn configure(registration: SnapshotRegistration) -> Result<Vec<SnapshotDirectory>> {
    let SnapshotRegistration {
        directories,
        expand_home,
        follow,
        dedupe,
        prune,
    } = registration;
    anyhow::ensure!(
        (1..=20).contains(&directories.len()),
        "expected 1 to 20 snapshot directories"
    );
    anyhow::ensure!(
        !dedupe || cfg!(target_os = "linux"),
        "--dedupe requires a Linux destination"
    );
    let policy = if follow {
        OperatorSymlinkPolicy::FollowAll
    } else {
        OperatorSymlinkPolicy::Refuse
    };
    let mut roots = Vec::with_capacity(directories.len());
    let mut opened = Vec::with_capacity(directories.len());
    for path in &directories {
        let dir = if expand_home {
            resolve(&crate::transfer::clean_root(path))
        } else {
            PathBuf::from(OsStr::from_bytes(path))
        };
        let pinned = OperatorResolver::resolve_process(
            dir.as_os_str().as_bytes(),
            policy,
            OperatorFinalComponent::Directory,
            false,
            &mut Vec::new(),
        )
        .with_context(|| format!("open --link-dest directory {}", dir.display()))?;
        let PinnedPath::Directory(directory) = pinned else {
            bail!("--link-dest {} is not a directory", dir.display())
        };
        let directory = directory.into_parts().0;
        let metadata = directory.metadata()?;
        let identity = (metadata.dev(), metadata.ino());
        let ancestors = if prune {
            let (parents, error) =
                operator::ancestors_from(open_operator_directory_at(&directory, b".."), identity);
            if let Some(error) = error {
                return Err(error).with_context(|| {
                    format!("check --prune overlap with --link-dest {}", dir.display())
                });
            }
            parents
        } else {
            Vec::new()
        };
        opened.push(SnapshotDirectory {
            identity,
            ancestors,
        });
        roots.push(Root::from_directory(directory)?);
    }
    SNAPSHOTS
        .set(Snapshots {
            roots,
            #[cfg(target_os = "linux")]
            dedupe,
            prefix: OnceLock::new(),
        })
        .map_err(|_| anyhow!("snapshot directories already configured"))?;
    Ok(opened)
}

/// Candidates that the connections of this receiver hold open beyond the
/// `FD_CACHE_MAX` that each may keep in place of its other cached files.
static EXTRA_HELD: AtomicUsize = AtomicUsize::new(0);

/// One of `EXTRA_HELD`.
struct ExtraHeld;

impl ExtraHeld {
    /// `Descriptors::workers` leaves these descriptors out of its estimate.
    /// Hold none unless the limit is well above what the workers and stages
    /// of an ordinary copy can use, and then only a small share of it.
    fn take() -> Option<Self> {
        static LIMIT: OnceLock<usize> = OnceLock::new();
        let limit = *LIMIT.get_or_init(|| {
            let descriptors = nofile_limits().map_or(0, |limits| limits.rlim_cur);
            usize::try_from(descriptors.saturating_sub(4096) / 8).unwrap_or(usize::MAX)
        });
        EXTRA_HELD
            .fetch_update(Relaxed, Relaxed, |held| (held < limit).then_some(held + 1))
            .ok()
            .map(|_| Self)
    }
}

impl Drop for ExtraHeld {
    fn drop(&mut self) {
        EXTRA_HELD.fetch_sub(1, Relaxed);
    }
}

pub(super) struct PendingLink {
    _extra: Option<ExtraHeld>,
    root: &'static Root,
    /// The donor's path in `root`, which macOS links by name.
    donor: RelativePath,
    file: File,
    checked: RootMetadata,
    preserve_atime: bool,
    target: RootedTarget,
    condition: TargetCondition,
    /// Notices earlier snapshot directories raised, which stand only if
    /// this link is not made.
    passed_over: u8,
}

impl PendingLink {
    fn targets(&self, target: &RootedTarget) -> bool {
        self.target.root.identity() == target.root.identity()
            && self.target.relative == target.relative
    }
}

/// The directories of the last file of a request, kept open for the next one
/// in them, with what was read of them: its own and the snapshot's. One of
/// each, as descriptors can be few.
#[derive(Default)]
pub(super) struct Nearby {
    target: Option<HeldParent>,
    donor: Option<HeldParent>,
}

/// Whether other workers may be linking other names of a snapshot file.
#[derive(Clone, Copy)]
enum Turn {
    /// Tell the worker the identity of a file with several names, to reserve
    /// it. Two of the snapshot directories can also lead to a file with one
    /// name: `publish_snapshot` notices once another worker has linked it.
    Discover,
    /// The worker holds this file reserved.
    Reserved((u64, u64)),
    /// It does, but the file does not match after all. Go on to the next.
    Rejected((u64, u64)),
}

/// What a same-name snapshot file offers.
enum Candidate {
    /// Coordinate with workers linking another name before validating it.
    Shared((u64, u64)),
    /// It can be linked, as `RootMetadata` showed it.
    Link(RootMetadata),
    /// Its contents are all that is left to compare.
    NeedsHash,
    /// It changed while it was read, if only its number of names.
    Changed,
}

impl FsOps {
    /// Link the donor `try_snapshot` holds. Partials earlier copies left for
    /// the name are removed with `remove_partials`, and otherwise only reported,
    /// as for an ordinary completion.
    pub(super) fn publish_snapshot(
        &mut self,
        path: &[u8],
        remove_partials: bool,
    ) -> Result<SnapshotReply> {
        let target = self.destination_mutation_target(path)?;
        let index = self
            .snapshot_links
            .iter()
            .position(|link| link.targets(&target))
            .context("no snapshot link prepared for this target")?;
        let pending = self.snapshot_links.remove(index).expect("found above");
        // Whatever stops the link, the file is copied instead.
        let unused = |raised: u8| {
            notice(pending.passed_over | raised);
            Ok(SnapshotReply::Unused {
                partials: false,
                older: true,
            })
        };
        let identity = (pending.checked.dev, pending.checked.ino);
        // The source was rechecked while we kept this exact candidate open.
        // The candidate may have changed during that round trip. Often only
        // another name of it came or went, as when another copy links the same
        // files, or an old snapshot is deleted meanwhile.
        let current = root_metadata_from_std(&pending.file.metadata()?)?;
        if !pending.checked.same_except_access_time(current)
            || (pending.preserve_atime && pending.checked.atime != current.atime)
        {
            return Ok(SnapshotReply::Changed);
        }
        let linked = target.root.publish_open_hardlink(
            (pending.root, &pending.donor, &pending.file, current),
            &target.relative,
            identity,
            pending.condition,
            true,
        );
        let Err(error) = linked else {
            let partials_remain = if remove_partials {
                self.remove_earlier_partials(&target)
            } else {
                self.descriptor_session.partials.contains(&target)
            } == Some(true);
            return Ok(SnapshotReply::Linked {
                dev: identity.0,
                ino: identity.1,
                partials_remain,
            });
        };
        let cause = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<io::Error>())
            .and_then(io::Error::raw_os_error);
        // Nothing was published: the file is copied instead. The second
        // link macOS makes can reach the link limit the first did not.
        if error.is::<crate::rooted::LinkUnavailable>() || cause == Some(libc::EMLINK) {
            return unused(match cause {
                Some(libc::EMLINK) => NOTICE_LINK_LIMIT,
                Some(libc::EXDEV) => NOTICE_OTHER_FILESYSTEM,
                _ => NOTICE_LINKS_UNAVAILABLE,
            });
        }
        // A file created at the name since it was found absent is kept, as
        // the existing-file policy keeps one found there.
        if pending.condition == TargetCondition::Absent && cause == Some(libc::EEXIST) {
            return Err(crate::fsops::condition_not_met(format!(
                "destination {} already exists",
                target.label.display()
            )));
        }
        Err(error)
    }

    /// Find a snapshot file to link for a file, and keep it open next to
    /// those of others.
    pub(super) fn try_snapshot(
        &mut self,
        file: &SnapshotLookup,
        nearby: &mut Nearby,
    ) -> Result<SnapshotReply> {
        self.stop.check()?;
        let SnapshotLookup {
            path,
            plan,
            reserved,
            ruled_out,
        } = file;
        let snapshots = SNAPSHOTS
            .get()
            .context("snapshot lookup requires a configured receiver")?;
        let target = self.destination_mutation_target(path)?;
        // An unknown scan does not show that there are none.
        let partials = self.descriptor_session.partials.contains(&target) != Some(false);
        let held = self.snapshot_links.len();
        if held >= MAX_HELD_SNAPSHOTS
            || self.snapshot_links.iter().any(|link| link.targets(&target))
        {
            return Ok(SnapshotReply::Full);
        }
        let mut extra = None;
        if held < FD_CACHE_MAX {
            // Charge the held files to this connection's existing descriptor
            // cache. No range reads or writes interleave with a group.
            self.make_cache_room();
        } else {
            extra = ExtraHeld::take();
            if extra.is_none() {
                return Ok(SnapshotReply::Full);
            }
        }
        let lookup = snapshot_path(snapshots, &target, &plan.lookup);
        let mut turn = match *reserved {
            Some(identity) => Turn::Reserved(identity),
            None => Turn::Discover,
        };
        // Notices for directories passed over, raised only if no later one
        // gives the link.
        let mut passed_over = 0;
        let mut older = false;
        for root in &snapshots.roots {
            self.stop.check()?;
            // Opening a file to compare its contents asks the server, too.
            let ask = !plan.hash_required;
            let Some((file, metadata)) = hold_donor(root, &lookup, &mut nearby.donor, ask) else {
                continue;
            };
            older |= metadata.len() > 0;
            let identity = (metadata.dev(), metadata.ino());
            // Directories often hold the same file.
            if ruled_out.contains(&identity) {
                continue;
            }
            if self.owned.is_none() {
                match self.match_snapshot(
                    (root, &lookup),
                    &target,
                    (&file, &metadata),
                    plan,
                    &mut passed_over,
                    turn,
                    &mut nearby.target,
                ) {
                    Ok(Some(Candidate::Shared(key))) => {
                        return Ok(SnapshotReply::Shared(key));
                    }
                    Ok(Some(Candidate::Link(checked))) => {
                        self.snapshot_links.push_back(PendingLink {
                            _extra: extra,
                            root,
                            donor: lookup,
                            file,
                            checked,
                            target,
                            condition: plan.condition,
                            preserve_atime: plan
                                .meta
                                .inode_metadata
                                .as_deref()
                                .is_some_and(|m| m.atime.is_some()),
                            passed_over,
                        });
                        return Ok(SnapshotReply::Ready { partials });
                    }
                    // Asked again with the hash, the lookup raises them again.
                    Ok(Some(Candidate::Changed)) => return Ok(SnapshotReply::Changed),
                    Ok(Some(Candidate::NeedsHash)) => {
                        return Ok(SnapshotReply::NeedsHash);
                    }
                    Ok(None) | Err(_) => {
                        // Its contents, its access time or a change since can
                        // speak against the file that was reserved. The next
                        // directory can still have another.
                        if let Turn::Reserved(reserved) = turn {
                            if reserved == identity {
                                turn = Turn::Rejected(identity);
                            }
                        }
                    }
                }
            }
        }
        notice(passed_over);
        Ok(SnapshotReply::Unused { partials, older })
    }

    #[allow(clippy::too_many_arguments)]
    fn match_snapshot(
        &mut self,
        (root, name): (&Root, &RelativePath),
        target: &RootedTarget,
        (file, metadata): (&File, &fs::Metadata),
        plan: &SnapshotPlan,
        passed_over: &mut u8,
        turn: Turn,
        directory: &mut Option<HeldParent>,
    ) -> Result<Option<Candidate>> {
        let before = root_metadata_from_std(metadata)?;
        // A server can be reached by two different names or even be the
        // invoking machine. Device and inode numbers can coincide between
        // machines, so in that case also require an exact change time
        // match before passing over a possible link to the source itself.
        let source = plan.source;
        let may_be_source = (source.dev, source.ino) == (before.dev, before.ino)
            && (plan.same_machine
                || (source.ctime, source.ctime_nsec) == (before.ctime, before.ctime_nsec));
        if before.len != source.len
            || (before.mtime, before.mtime_nsec) != plan.source_time
            || (before.mtime, before.mtime_nsec) != (plan.meta.mtime, plan.meta.mtime_nsec)
            || may_be_source
        {
            return Ok(None);
        }
        let profile = root.profile_on(before.dev, file);
        let parent = target.root.held_parent(&target.relative, directory)?;
        let parent_metadata = parent.metadata()?.clone();
        if parent_metadata.dev() != before.dev {
            *passed_over |= NOTICE_OTHER_FILESYSTEM;
            return Ok(None);
        }
        if !profile.hard_links || !profile.link_counts_trusted {
            *passed_over |= NOTICE_LINKS_UNAVAILABLE;
            return Ok(None);
        }
        let mut meta = plan.meta.clone();
        let mut flags = plan.flags;
        let replaced =
            self.resolve_publication(target, &mut meta, &mut flags, &mut None, plan.scanned)?;
        meta.mode = receiver_mode::with_kept_set_id(file, meta.mode, replaced)?;
        let inode = meta.inode_metadata.as_deref();
        if before.mode & 0o7777 != meta.mode & 0o7777
            || !vouch::owner_vouches(target.into(), metadata, &meta, flags)
            || (flags & flags::OWNER != 0 && before.uid != meta.uid)
            || (flags & flags::GROUP != 0 && before.gid != meta.gid)
            || (flags & flags::GROUP == 0
                && apply::group_may_differ(
                    Some((parent_metadata.gid(), parent_metadata.mode())),
                    before.gid,
                ))
            || crate::inode_metadata::has_file_capability(file)?
            || crate::inode_metadata::acl_differs_from_final(
                file,
                inode,
                || parent.inherited_acl(),
                meta.mode,
            )?
            || crate::inode_metadata::would_change_besides_atime(file, inode, meta.mode)?
            || crate::inode_metadata::donor_only_attributes(file, inode, &mut || {
                new_file_attributes(parent.directory(), &parent_metadata, meta.mode)
            })?
        {
            return Ok(None);
        }
        if plan.hash_required && plan.hash.is_none() {
            return Ok(Some(Candidate::NeedsHash));
        }
        let identity = (before.dev, before.ino);
        match turn {
            // This is only discovery: a peer may already have linked the
            // file while we inspected its metadata. Repeat the entire
            // lookup under the reservation before holding a donor, and
            // read the contents only then.
            Turn::Discover if before.nlink > 1 => {
                return Ok(Some(Candidate::Shared(identity)));
            }
            Turn::Rejected(rejected) if rejected != identity => {
                return Ok(Some(Candidate::Shared(identity)));
            }
            Turn::Rejected(_) => return Ok(None),
            // The name changed since. Never link another file in place of
            // the reserved one.
            Turn::Reserved(reserved) if reserved != identity => return Ok(None),
            _ => {}
        }
        // `publish_snapshot` checks for any change since.
        let mut checked = before;
        if let (true, Some(hash)) = (plan.hash_required, &plan.hash) {
            #[cfg(debug_assertions)]
            record_test_event(
                "SYQ_TEST_SNAPSHOT_READS",
                format_args!("{}", String::from_utf8_lossy(target.relative.as_bytes())),
            )?;
            let Some(contents) = open_held_donor(root, name, file, identity) else {
                return Ok(None);
            };
            crate::inode_metadata::prepare_read(&contents, self.inode_preservation.open_noatime);
            let mut contents = self.stop.reading(contents);
            if hash
                .verify_reader(
                    &mut contents,
                    crate::hashing::reusable_buffer(&mut self.read_buffer, Some(checked.len)),
                )
                .is_err()
            {
                return Ok(None);
            }
            checked = root_metadata_from_std(&file.metadata()?)?;
            if !before.same_except_access_time(checked) {
                return Ok(Some(Candidate::Changed));
            }
        }
        if inode
            .and_then(|m| m.atime)
            .is_some_and(|time| time != checked.atime)
        {
            return Ok(None);
        }
        Ok(Some(Candidate::Link(checked)))
    }
}

/// What probes in each directory, by its identity, showed a new file gets: its
/// extended attributes, or None where that cannot be learned. By its
/// permissions as well, where the attributes can depend on them.
type NewFileAttributes =
    HashMap<(u64, u64, Option<u32>), Option<crate::inode_metadata::AttributeList>>;

/// The extended attributes a new file gets in each directory, as
/// `new_file_attributes` learned them. Every connection of the receiver
/// shares them, as a directory's files go to all of them.
static NEW_FILE_ATTRIBUTES: Mutex<Option<NewFileAttributes>> = Mutex::new(None);
const NEW_FILE_ATTRIBUTES_MAX: usize = 4096;

/// The extended attributes that a file of a copy with the permissions `mode`
/// gets in `directory`, from files created there once
/// (`rooted::with_new_file`); None where that cannot be learned.
fn new_file_attributes(
    directory: &File,
    metadata: &fs::Metadata,
    mode: u32,
) -> Option<crate::inode_metadata::AttributeList> {
    let mode = mode & 0o777;
    let key = |mode| (metadata.dev(), metadata.ino(), mode);
    let cache = || {
        NEW_FILE_ATTRIBUTES
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    };
    let known = cache().as_ref().and_then(|known| {
        let any = known.get(&key(None));
        any.or_else(|| known.get(&key(Some(mode)))).cloned()
    });
    if let Some(attributes) = known {
        return attributes;
    }
    let (attributes, depends) = attributes_either_way(mode, |created| {
        crate::rooted::with_new_file(directory, created, |file| {
            if file.metadata()?.mode() & 0o777 != mode {
                file.set_permissions(fs::Permissions::from_mode(mode))?;
            }
            // POSIX ACLs are compared on their own.
            let mut attributes = crate::inode_metadata::attributes(file)?;
            attributes.retain(|(name, _)| !name.starts_with(b"system.posix_acl_"));
            anyhow::Ok(attributes)
        })
        .ok()?
        .ok()
    });
    let mut cache = cache();
    let cache = cache.get_or_insert_with(HashMap::new);
    if cache.len() >= NEW_FILE_ATTRIBUTES_MAX {
        cache.clear();
    }
    cache.insert(key(depends.then_some(mode)), attributes.clone());
    attributes
}

/// The attributes of a new file with the permissions `mode`, and whether they
/// can depend on those, from `probe`, which creates a file with the
/// permissions it is given and then sets `mode`. A copy creates some files with
/// their final permissions, and others private to change them later. On NFSv4
/// both steps shape the access list, and a server can narrow or drop what a
/// file inherits in either. So it counts only if both ways lead to the same.
fn attributes_either_way(
    mode: u32,
    probe: impl Fn(u32) -> Option<crate::inode_metadata::AttributeList>,
) -> (Option<crate::inode_metadata::AttributeList>, bool) {
    let attributes = probe(mode);
    // Only system attributes hold permissions.
    let depends = attributes.as_ref().is_none_or(|attributes| {
        let mut names = attributes.iter().map(|(name, _)| name);
        names.any(|name| name.starts_with(b"system."))
    });
    let either_way = !depends
        || mode == PRIVATE_PARTIAL_MODE
        || attributes.is_some() && probe(PRIVATE_PARTIAL_MODE) == attributes;
    (attributes.filter(|_| either_way), depends)
}

/// Where snapshot directories hold `target`: `lookup`, its path in the
/// copy's destination, where the request path ends with it. A directory
/// copied with `--as` is anchored at the directory that holds that name, so
/// its request paths start with it, and a snapshot of it does not.
fn snapshot_path(snapshots: &Snapshots, target: &RootedTarget, lookup: &[u8]) -> RelativePath {
    let relative = target.relative.as_bytes();
    let prefix = relative
        .strip_suffix(lookup)
        .filter(|prefix| prefix.is_empty() || prefix.ends_with(b"/"));
    match (prefix, RelativePath::new(lookup)) {
        (Some(prefix), Ok(path)) if !path.is_empty() => {
            let _ = snapshots.prefix.set(prefix.to_vec());
            path
        }
        _ => target.relative.clone(),
    }
}

/// Hold the regular file `name`, and look at it. `directory` keeps its
/// directory for the next one. With `ask`, a network filesystem asks its server
/// whether the file has changed since it last did, up to a minute ago, as it
/// does when a file is opened to be read.
fn hold_donor(
    root: &Root,
    name: &RelativePath,
    directory: &mut Option<HeldParent>,
    ask: bool,
) -> Option<(File, fs::Metadata)> {
    // Holding a file on macOS opens it, which lets the writer of a FIFO go on
    // and loses what it writes.
    #[cfg(not(target_os = "linux"))]
    if !root.metadata_held(name, directory).ok()?.is_file() {
        return None;
    }
    // On Linux it does not. Opened to be read, NFSv4 can have the server lend
    // the file to this client: it takes it back, after a delay, before a link.
    let file = root.open_metadata_held(name, directory).ok()?;
    let mut metadata = file.metadata().ok()?;
    if !metadata.is_file() {
        return None;
    }
    // Another filesystem can be mounted below the root.
    if ask && (root.on_network_file_system() || metadata.dev() != root.identity().dev) {
        crate::sys::refresh_attributes(&file).ok()?;
        metadata = file.metadata().ok()?;
    }
    Some((file, metadata))
}

/// Open the file that `held` holds, with this `identity`, to read it.
fn open_held_donor(
    root: &Root,
    name: &RelativePath,
    held: &File,
    identity: (u64, u64),
) -> Option<File> {
    #[cfg(target_os = "linux")]
    {
        let _ = (root, name, identity);
        File::open(crate::sys::proc_fd_path(held)).ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = held;
        let file = open_donor(root, name)?;
        let opened = file.metadata().ok()?;
        ((opened.dev(), opened.ino()) == identity).then_some(file)
    }
}

// Skip visible FIFOs and devices before opening anything. The no-follow open
// checks the held descriptor again in case a directory entry was replaced.
fn open_donor(root: &Root, name: &RelativePath) -> Option<File> {
    if !root.metadata(name).ok()?.is_file() {
        return None;
    }
    root.open_regular_read(name).ok()
}

/// Where snapshot directories hold `target`, as an earlier lookup of this copy
/// found (`snapshot_path`).
fn known_snapshot_path(snapshots: &Snapshots, target: &RootedTarget) -> RelativePath {
    snapshots
        .prefix
        .get()
        .and_then(|prefix| target.relative.as_bytes().strip_prefix(prefix.as_slice()))
        .and_then(|lookup| RelativePath::new(lookup).ok())
        .filter(|lookup| !lookup.is_empty())
        .unwrap_or_else(|| target.relative.clone())
}

/// The file at `target`, or where there is none, the one of its name in the
/// first snapshot that has one with contents, and whether it is that one: what
/// a copy that may reuse blocks compares with its source.
pub(super) fn final_or_older_file(
    target: &RootedTarget,
    open_noatime: bool,
) -> Option<(File, bool)> {
    let error = match target.root.open_regular_read(&target.relative) {
        Ok(file) => return Some((file, false)),
        Err(error) => error,
    };
    let snapshots = SNAPSHOTS
        .get()
        .filter(|_| error_is_kind(&error, io::ErrorKind::NotFound))?;
    let lookup = known_snapshot_path(snapshots, target);
    let file = snapshots.roots.iter().find_map(|root| {
        open_donor(root, &lookup)
            .filter(|file| file.metadata().is_ok_and(|metadata| metadata.len() > 0))
    })?;
    crate::inode_metadata::prepare_read(&file, open_noatime);
    Some((file, true))
}

#[cfg(target_os = "linux")]
pub(super) fn dedupe(target: &RootedTarget, file: &File) {
    let Some(snapshots) = SNAPSHOTS.get().filter(|s| s.dedupe) else {
        return;
    };
    let Ok(metadata) = file.metadata() else {
        return;
    };
    let size = metadata.len();
    // NFS cannot share, and finding that out for each file is a request.
    // Another filesystem can be mounted below the root.
    let on_nfs = target.root.on_nfs() && metadata.dev() == target.root.identity().dev;
    let lookup = known_snapshot_path(snapshots, target);
    for root in &snapshots.roots {
        let Some(donor) = open_donor(root, &lookup) else {
            continue;
        };
        let shared = if on_nfs {
            Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP))
        } else {
            crate::local_copy::dedupe(&donor, file, size)
        };
        match shared {
            Ok(shared) if shared == size => break,
            Ok(_) => {}
            Err(error) => match error.raw_os_error() {
                Some(libc::EXDEV) => notice(NOTICE_OTHER_FILESYSTEM),
                Some(libc::EOPNOTSUPP | libc::ENOTTY) => notice(NOTICE_DEDUPE_UNSUPPORTED),
                _ => {}
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One look serves the files of all permissions in a directory where the
    /// filesystem gives new files nothing that depends on them.
    #[test]
    fn a_directory_is_probed_once_unless_permissions_matter() {
        let directory = crate::test_support::tempdir().unwrap();
        let opened = File::open(directory.path()).unwrap();
        let metadata = opened.metadata().unwrap();
        let before = crate::rooted::probes_for_test();
        let modes = [0o644, 0o600, 0o755];
        let seen = modes.map(|mode| new_file_attributes(&opened, &metadata, mode).unwrap());
        let system = |(name, _): &(Vec<u8>, Vec<u8>)| name.starts_with(b"system.");
        let probes = if seen[0].iter().any(system) { 5 } else { 1 };
        assert_eq!(crate::rooted::probes_for_test() - before, probes);
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
    }

    /// A server can keep inherited entries of an access list when a file is
    /// created with its permissions, and drop them when they are changed.
    #[test]
    fn an_access_list_counts_only_if_it_does_not_depend_on_how_a_file_is_made() {
        let list = |value: &str| {
            let name = b"system.nfs4_acl".to_vec();
            Some(vec![(name, value.as_bytes().to_vec())])
        };
        let made = |mode, public, private: Option<_>| {
            attributes_either_way(mode, |created| match created {
                0o600 => private.clone(),
                _ => list(public),
            })
        };
        assert_eq!(made(0o644, "plain", list("plain")), (list("plain"), true));
        assert_eq!(made(0o644, "inherited", list("plain")), (None, true));
        assert_eq!(made(0o644, "plain", None), (None, true));
        assert_eq!(made(0o600, "unused", list("plain")), (list("plain"), true));
        let label = Some(vec![(b"security.label".to_vec(), b"new".to_vec())]);
        let plain = attributes_either_way(0o644, |created| {
            assert_eq!(created, 0o644);
            label.clone()
        });
        assert_eq!(plain, (label.clone(), false));
    }

    #[test]
    fn snapshot_path_drops_the_as_name_of_a_directory_copy() {
        let tree = crate::test_support::tempdir().unwrap();
        let snapshots = Snapshots {
            roots: Vec::new(),
            #[cfg(target_os = "linux")]
            dedupe: false,
            prefix: OnceLock::new(),
        };
        let target = |relative: &[u8]| RootedTarget {
            root: Arc::new(Root::open(tree.path()).unwrap()),
            relative: RelativePath::new(relative).unwrap(),
            label: tree.path().join(OsStr::from_bytes(relative)),
            create_missing_parents: false,
        };
        let path = |relative: &[u8], lookup: &[u8]| {
            snapshot_path(&snapshots, &target(relative), lookup).to_bytes()
        };
        // A plan that does not end the request path is not trusted.
        assert_eq!(path(b"today/report", b"other"), b"today/report");
        assert_eq!(path(b"today/xreport", b"report"), b"today/xreport");
        assert_eq!(path(b"today/sub/report", b"sub/report"), b"sub/report");
        assert_eq!(snapshots.prefix.get().unwrap(), b"today/");
    }
}
