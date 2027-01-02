use super::compared::Known;
use super::spelling::spelling;
use super::*;
use crate::native_rm::{source_key, source_lookalike_key};

/// A control connection. The planner alone uses it during the scan and
/// finalization. Between those phases a worker may own it, after all lookups
/// have settled.
pub(super) struct PlannerControl<'a>(pub(super) &'a mut Option<Box<dyn Conn>>);

impl std::ops::Deref for PlannerControl<'_> {
    type Target = dyn Conn;

    fn deref(&self) -> &Self::Target {
        self.0.as_deref().expect("planning owns the control")
    }
}

impl std::ops::DerefMut for PlannerControl<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.0.as_deref_mut().expect("planning owns the control")
    }
}

pub(super) struct Planner<'a> {
    /// Bounded parent cache, only for newly created rsync leaves without -p.
    pub(super) directory_expression_sources: std::collections::HashMap<PathBytes, PathBytes>,
    pub(super) unselected_dirs: std::collections::HashSet<PathBytes>,
    pub(super) dst: PlannerControl<'a>,
    pub(super) sched: &'a Sched,
    pub(super) progress: &'a Progress,
    pub(super) opts: &'a Opts,
    /// Compile once, only when a scan selects a non-directory root.
    /// The outer None means uninitialized; Some(None) means no ignore rules.
    pub(super) selected_file_ignore: Option<Option<ignore::gitignore::Gitignore>>,
    /// Capability reported by the destination receiver's authenticated
    /// handshake. The coordinator may be running on a different platform.
    pub(super) destination_supports_confined_socket_nodes: bool,
    pub(super) destination_metadata_platform: String,
    pub(super) track_claims: bool,
    /// Destination paths claimed by source entries (see `Claim`).
    pub(super) dst_seen: DestinationClaims,
    /// What a move puts into each directory, to notice names that can be one.
    pub(super) lookalikes: Option<super::lookalikes::Lookalikes>,
    /// The destination held no directories that the copy needs, but for its root.
    pub(super) all_directories_new: bool,
    /// Directories this run will not create — --existing: they don't exist
    /// (or aren't directories); --ignore-existing: an existing non-directory
    /// sits at their path. Nothing under them is touched.
    pub(super) missing_dirs: std::collections::HashSet<PathBytes>,
    /// Directory copies blocked by a destination file or symlink. The conflict
    /// is reported at the parent; its descendants must not be copied.
    pub(super) blocked_directory_paths: std::collections::HashSet<PathBytes>,
    /// Those that could not be looked at when access was prepared
    /// (`prepare_existing_directories`), until their batch is planned.
    pub(super) unprepared_directories: std::collections::HashMap<PathBytes, WireError>,
    /// The destination was missing or empty at preflight. Its root may
    /// still have metadata to preserve; only descendants are known absent.
    pub(super) destination_children_known_missing: bool,
    /// The device of the file system there, if it is known to give each file
    /// and directory a number of its own, and always the same.
    pub(super) numbered_device: Option<u64>,
    /// The destination root itself was missing at preflight. Until this copy
    /// creates it, planning treats it as absent without another lookup.
    pub(super) destination_root_known_missing: bool,
    /// Called after jobs are queued; starts streaming only when useful work
    /// exists. Given the files the batch will still queue when they were
    /// queued while its directories are being created
    /// (`create_directories`).
    pub(super) start_streaming: &'a dyn Fn(Option<super::directory_stream::Anticipated>),
    /// The destination is on a network filesystem: create a batch's new
    /// directories in requests that start small and grow, and plan each leaf
    /// once its directory exists (`create_directories`).
    pub(super) stream_directories: bool,
    /// How large those requests are, kept across batches.
    pub(super) directory_pacing: super::directory_stream::Pacing,
    pub(super) source_partials: u64,
    pub(super) latest_change: super::last_listing::LatestChange,
    pub(super) collision: bool,
    /// (dst path, meta, flags, depth, root condition) for directories,
    /// applied deepest-first at the end.
    pub(super) deferred: Vec<(PathBytes, Meta, u8, usize, TargetCondition)>,
    /// A source scan reported a non-fatal problem (unreadable directory, ...).
    pub(super) scan_warned: bool,
    /// --max-delete stopped the deletions (exit 25, as rsync).
    pub(super) max_delete_hit: bool,
    /// The destination walk reported errors: an unreadable directory there
    /// looks empty and would be rmdir'd over its unknown contents, so
    /// deletion is skipped entirely (the errors already count).
    pub(super) delete_walk_failed: bool,
    /// Several sources: mapped batches waiting for all scans to finish
    /// (see `Mapped`). None with a single source, where batches stream.
    pub(super) buffer: Option<Vec<Mapped>>,
    /// A missing or observed-empty target has no old payload to release and
    /// cannot contain descendant mounts. Its selected source population gives
    /// us one useful whole-copy capacity sanity check.
    pub(super) fresh_capacity: Option<FreshCapacityPlan>,
    /// --mapping: per-destination source override. A manifest entry's `path`
    /// carries the destination-relative path so claims, ordering, and job
    /// naming work unchanged; the read side looks the actual source up here.
    pub(super) src_overrides: std::collections::HashMap<PathBytes, PathBytes>,
    /// --mapping: full destination paths of implicit ancestor directories no
    /// entry names, created with default metadata (no deferred stamping).
    pub(super) implicit_dirs: std::collections::HashSet<PathBytes>,
    /// One pending destination container, including a file-only copy's parent.
    /// The directory the copy goes into, with the owner permission it needs.
    pub(super) container_access: Option<(PathBytes, TargetCondition, u32)>,
    /// Whether a destination container that lacks owner access is widened
    /// (`widens_destination_container`), decided once for every root.
    pub(super) widen_container: bool,
    /// Original receiver modes, only for directories actually widened.
    pub(super) directory_restorations:
        std::collections::HashMap<PathBytes, crate::proto::DirectoryMode>,
    /// The receiving account's user ID, None until asked.
    pub(super) receiver_uid: Option<u32>,
    /// The group and mode of destination directories, as `must_replace`
    /// read them for a root receiver; None for one that does not exist.
    pub(super) parent_groups: std::collections::HashMap<PathBytes, Option<(u32, u32)>>,
    /// The directories the leaves being planned may ask about
    /// (`group_question_parents`): the first question reads them all, in
    /// one request, rather than each wait for its own reply.
    pub(super) leaf_parents: Vec<PathBytes>,
    /// Who a file the receiver creates in the destination belongs to, once
    /// asked (`Request::NewFileOwner`).
    pub(super) new_file_owner: Option<crate::proto::NewFileOwner>,
    /// The destination directory's own entry when its owner lacks write or
    /// search permission, checked with the first batch.
    pub(super) root_access_check: Option<Entry>,
    /// Directories already reported, as needing access or not inspected:
    /// later batches can meet them again.
    pub(super) access_reported: std::collections::HashSet<PathBytes>,
    /// apply_deferred has tried the saved modes once and reported failures;
    /// a retry when the planner is dropped does not report them again.
    pub(super) restorations_attempted: bool,
    /// Directories this copy created may receive metadata from later sources.
    pub(super) created_dirs: std::collections::HashSet<PathBytes>,
    /// A new destination root created private until a contents source's
    /// metadata reaches it: the mode it would otherwise have been created
    /// with, for when that metadata sets no mode.
    pub(super) private_root: Option<u32>,
    /// The mode `syq rsync` creates a new destination root with, from its
    /// contents source, when the planner creates it after scanning.
    pub(super) root_source_mode: Option<u32>,
    /// This run consumes a --mapping manifest (identity entries included).
    pub(super) mapping_mode: bool,
    /// Placement root and receiver-enforced conditions for native operations.
    pub(super) dst_root: PathBytes,
    /// `dst_root` as errors show it, with the destination's host.
    pub(super) shown_dst_root: String,
    /// Did a selected directory supply metadata for the root itself?
    /// A container or a temporary permission repair alone is not an entry.
    pub(super) selected_root_metadata: bool,
    pub(super) exact_condition: TargetCondition,
    pub(super) mutation_root_condition: TargetCondition,
    /// The receiver holds the new destination directory open and resolves
    /// every path beneath it: no other can take its place.
    pub(super) root_is_held: bool,
    /// That directory as it was created, for the first batch. Each batch can
    /// change it, if only its link count.
    pub(super) new_root: Option<Entry>,
    /// A missing retained operator directory: (request prefix, creation
    /// condition, whether it is the destination root). Create it only after
    /// final-destination conflict checks. Restricted transfers use the
    /// same slot only for their missing destination root.
    pub(super) create_root: Option<(PathBytes, TargetCondition, bool)>,
    /// List a buffered copy's new destination root after validation, even in a dry run.
    pub(super) itemize_new_root: bool,
    pub(super) destination_anchor: &'a DestinationAnchorSlot,
    pub(super) use_operator_anchor: bool,
    /// --files-from: listed directories are created even without -r (which
    /// then only decides whether their contents are walked).
    pub(super) keep_dirs: bool,
    /// Destination directories where --delete removes extras.
    pub(super) delete_roots: Vec<PathBytes>,
    /// Kept when this copy prunes on the machine it reads from.
    pub(super) source_directories: Option<SourceDirectories>,
    /// The snapshot directories held by the receiver, in option order.
    pub(super) snapshot_directories: Vec<SnapshotDirectory>,
    pub(super) deletes: Deletes,
    pub(super) dry_run_changes: DryRunChanges,
    /// Descriptor-session capability for the source currently feeding
    /// planner batches. Buffered jobs retain their own derived path.
    pub(super) active_source: Option<RegisteredPath>,
    pub(super) hardlinks: super::hardlinks::Hardlinks,
    /// Lookups sent for batches the scan showed before their turn.
    pub(super) early_lookups: super::early_lookups::EarlyLookups,
    /// What the receiver has compared already of an only source.
    pub(super) compared: Option<super::compared::Compared>,
    /// The path prefixes queued jobs share (`JobPaths`).
    pub(super) job_roots: JobRoots,
    /// The reply to the final directory metadata if that was sent behind the last
    /// removals, and how many requests the destination had been sent with it.
    pub(super) behind_removals: Option<(u64, Response)>,
    /// What to look up as soon as a batch's directories exist.
    pub(super) behind_creations: LookupBehind,
}

/// A lookup that goes right behind the last request to create directories. Its
/// answer counts if nothing was sent to the destination since.
#[derive(Default)]
pub(super) enum LookupBehind {
    #[default]
    None,
    Wanted(Vec<PathBytes>),
    /// Sent as one of so many requests.
    Sent(Vec<PathBytes>, crate::conn::PendingReply, Option<u64>),
    Found(Vec<(PathBytes, LookedUp)>, Option<u64>),
}

/// What a source entry asserts about its destination path. Two dirs merge;
/// a dir against a leaf, or two leaves, conflict. A `Weak` claim comes from
/// an entry syq will not transfer (a leaf excluded by --where, a symlink
/// without -l, a special file without -D, an unknown type): it still marks
/// the path as the source's — so --delete leaves it alone — but yields to any
/// real claim, so two sources overlapping on such an entry are not a conflict.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Claim {
    Dir,
    /// A regular file syq intends to write; its identity, so a second
    /// claimant can be checked against "is one of us the destination file?".
    File {
        dev: u64,
        ino: u64,
    },
    /// A symlink or special file syq intends to create.
    Leaf,
    Weak,
}

// Unbuffered single-source downloads still need exact destination
// spellings, including weak claims. They never compare the inode numbers
// of competing sources. Avoid storing those numbers for every name.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ClaimKind {
    Dir,
    File,
    Leaf,
    Weak,
}

impl Claim {
    fn kind(self) -> ClaimKind {
        match self {
            Self::Dir => ClaimKind::Dir,
            Self::File { .. } => ClaimKind::File,
            Self::Leaf => ClaimKind::Leaf,
            Self::Weak => ClaimKind::Weak,
        }
    }
}

pub(super) enum DestinationClaims {
    Full(std::collections::HashMap<PathBytes, Claim>),
    Names(std::collections::HashMap<Box<[u8]>, ClaimKind>),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum ClaimResult {
    First,
    Existing,
    Contested,
    Conflict,
}

impl DestinationClaims {
    pub(super) fn new(names_only: bool) -> Self {
        if names_only {
            Self::Names(Default::default())
        } else {
            Self::Full(Default::default())
        }
    }

    fn full(&self) -> &std::collections::HashMap<PathBytes, Claim> {
        match self {
            Self::Full(map) => map,
            Self::Names(_) => unreachable!("pruning and buffered planning retain file identities"),
        }
    }

    #[cfg(debug_assertions)]
    fn len(&self) -> usize {
        match self {
            Self::Full(map) => map.len(),
            Self::Names(map) => map.len(),
        }
    }

    pub(super) fn store(&mut self, dst: PathBytes, claim: Claim) {
        match self {
            Self::Full(map) => {
                map.insert(dst, claim);
            }
            Self::Names(map) => {
                map.insert(dst.into_boxed_slice(), claim.kind());
            }
        }
    }

    pub(super) fn record(&mut self, dst: &[u8], claim: Claim) -> ClaimResult {
        let prior = match self {
            Self::Full(map) => map.get(dst).map(|c| c.kind()),
            Self::Names(map) => map.get(dst).copied(),
        };
        match (prior, claim) {
            (Some(ClaimKind::Dir), Claim::Dir) | (Some(_), Claim::Weak) => ClaimResult::Existing,
            (None | Some(ClaimKind::Weak), _) => {
                self.store(dst.to_vec(), claim);
                ClaimResult::First
            }
            (Some(ClaimKind::File), Claim::File { .. }) => ClaimResult::Contested,
            _ => ClaimResult::Conflict,
        }
    }
}

/// A failed entry's result identity, with a source path only in mapping mode.
pub(super) struct FailedEntry<'a> {
    pub(super) dst: &'a [u8],
    pub(super) src: Option<&'a [u8]>,
    pub(super) kind: Option<DeclaredKind>,
}

/// The device and inode of each directory a copy reads, and of the parent of
/// each file named as a source. A second mount gives a directory another path,
/// with other parents, so neither the paths nor the check of a source's
/// ancestors shows that a destination directory is one of these. Pruning must
/// not delete there.
pub(super) type SourceDirectories = std::collections::HashSet<(u64, u64)>;

/// Refuse a plan that deletes `path`, inside the pruned `root`, when it is one
/// of `source_paths` or lies beneath one.
pub(super) fn refuse_pruning_source(
    source_paths: &std::collections::HashSet<PathBytes>,
    root: &[u8],
    path: &[u8],
) -> Result<()> {
    if source_paths.is_empty() {
        return Ok(());
    }
    // The prefixes of a path leave out a root that is `/` or empty.
    let source = ancestor_prefixes(path)
        .chain([root, path])
        .find(|path| source_paths.contains(*path));
    match source {
        Some(source) => bail!(CopyProblem::Conflict(format!(
            "cannot prune destination {:?}: the copy also reads from {:?}, through another mount",
            display(root),
            display(source)
        ))),
        None => Ok(()),
    }
}

/// Keep destination-only candidates, borrowing source claim paths instead of
/// copying every destination spelling. Exact matches are discarded as scanned.
pub(super) struct PruneWalk<'a> {
    pub(super) seen: &'a std::collections::HashMap<PathBytes, Claim>,
    pub(super) unmatched: std::collections::HashSet<&'a PathBytes>,
    /// Whether any claim can lead to one of the entries, not just the unmatched ones.
    reaches_all: bool,
    pub(super) entries: Vec<Extra>,
    pub(super) shielded: std::collections::HashSet<PathBytes>,
    pub(super) recovery_parents: std::collections::HashSet<PathBytes>,
}

impl<'a> PruneWalk<'a> {
    #[cfg(test)]
    pub(super) fn new(
        seen: &'a std::collections::HashMap<PathBytes, Claim>,
        root: &[u8],
        sorted: Option<&[&'a PathBytes]>,
    ) -> Self {
        let mut walk = Self::unindexed(seen);
        walk.index(root, sorted);
        walk
    }

    /// One whose first entry has not come yet, which needs the `index`.
    fn unindexed(seen: &'a std::collections::HashMap<PathBytes, Claim>) -> Self {
        Self {
            seen,
            unmatched: Default::default(),
            reaches_all: false,
            entries: Vec::new(),
            shielded: Default::default(),
            recovery_parents: Default::default(),
        }
    }

    fn index(&mut self, root: &[u8], sorted: Option<&[&'a PathBytes]>) {
        #[cfg(debug_assertions)]
        let _ = crate::fsops::record_test_event("SYQ_TEST_PRUNE_INDEXES", format_args!("index"));
        self.unmatched = match sorted {
            Some(paths) => {
                let mut prefix = root.to_vec();
                if !prefix.ends_with(b"/") {
                    prefix.push(b'/');
                }
                let start = paths.partition_point(|path| path.as_slice() < prefix.as_slice());
                paths[start..]
                    .iter()
                    .copied()
                    .take_while(|path| path.starts_with(&prefix))
                    .collect()
            }
            None => {
                let claims = self.seen.keys();
                claims.filter(|path| path_is_inside(path, root)).collect()
            }
        };
    }

    /// Something is there at `full`, beneath the `root`. False if it may be a partial
    /// file or in the way of one, which is for others to judge.
    fn find(&mut self, full: &PathBytes, root: &[u8]) -> bool {
        let mut names = full[root.len()..].split(|byte| *byte == b'/');
        if names.any(|name| is_recovery_name(OsStr::from_bytes(name))) {
            self.recovery_parents
                .extend(ancestor_prefixes(full).map(<[u8]>::to_vec));
            return false;
        }
        self.unmatched.remove(full);
        true
    }

    /// Returns how a source claims this, if both are directories.
    pub(super) fn push(
        &mut self,
        mut entry: Entry,
        root: &[u8],
        nested: &[PathBytes],
    ) -> Option<&'a PathBytes> {
        if entry.path.is_empty() {
            return self.seen.get_key_value(root).map(|(path, _)| path);
        }
        let full = join(root, &entry.path);
        if !self.find(&full, root) {
            return None;
        }
        if nested
            .iter()
            .any(|n| *n == full || path_is_inside(&full, n))
        {
            return None;
        }
        if let Some((path, claim)) = self.seen.get_key_value(&full) {
            if *claim != Claim::Dir && entry.kind == Kind::Dir {
                self.shielded.insert(full);
            }
            return (*claim == Claim::Dir && entry.kind == Kind::Dir).then_some(path);
        }
        self.entries.push(Extra {
            path: full,
            kind: entry.kind,
            dev: entry.dev,
            ino: entry.ino,
            limited: (entry.kind == Kind::Dir && entry.mode & 0o700 != 0o700).then(|| {
                entry.path = Vec::new();
                entry.inode_metadata = None;
                Box::new(entry)
            }),
        });
        None
    }

    pub(super) fn finish_scan(&mut self, root: &[u8]) {
        // Apply exact directory shields after all batches, independently of
        // scan order. Alias directory shields are applied after lookup.
        self.entries
            .retain(|entry| !Planner::under_any(&self.shielded, &entry.path, root));
    }
}

/// A destination entry that no source claims. There can be very many of them, and
/// more than this is only needed of few.
pub(super) struct Extra {
    pub(super) path: PathBytes,
    kind: Kind,
    dev: u64,
    ino: u64,
    /// The rest of it, for a directory whose owner lacks some permission.
    limited: Option<Box<Entry>>,
}

impl Extra {
    /// The path and entry of a directory that lacks some of these permissions
    /// of its owner.
    fn directory_without(&self, permissions: u32) -> Option<(&PathBytes, &Entry)> {
        let entry = self.limited.as_deref()?;
        (entry.mode & permissions != permissions).then_some((&self.path, entry))
    }
}

/// A walk beneath one destination directory that the sources map onto.
struct DeleteWalk<'a> {
    root: PathBytes,
    /// The other such directories inside it. They have walks of their own.
    nested: Vec<PathBytes>,
    walk: PruneWalk<'a>,
    /// With what to index the walk once something is beneath the root: that
    /// takes time and memory for each path that the sources claim there.
    index: Option<SortedClaims<'a>>,
    /// Destination directories that hold an ignored path, so must stay.
    protected: std::collections::HashSet<PathBytes>,
    /// Each walk warning with the directory its walk started from.
    warnings: Vec<(PathBytes, crate::proto::ScanWarning)>,
}

/// The directories that the copy claims at the destination. One can have several names:
/// where names that differ in case are one, or where it is mounted in several places.
/// Then what a source put there under one name looks extra under another.
#[derive(Default)]
pub(super) struct Directories<'a> {
    /// Each name, by the device and inode number of its directory, once `complete`.
    names: Vec<((u64, u64), &'a PathBytes)>,
    complete: bool,
    /// All names of those that have several.
    several: Vec<&'a PathBytes>,
    /// Whether some have several names, and another number for each.
    unnumbered: bool,
}

impl<'a> Directories<'a> {
    pub(super) fn note(&mut self, identity: (u64, u64), name: &'a PathBytes) {
        if !self.complete {
            self.names.push((identity, name));
        }
    }

    /// Look up what the walks did not come across. And ask whether names in `dst_root`
    /// that look alike are one, as an SSHFS mount gives each a number of its own.
    pub(super) fn complete(
        &mut self,
        conn: &mut dyn Conn,
        dst_root: &'a PathBytes,
        claims: &'a std::collections::HashMap<PathBytes, Claim>,
    ) -> Result<()> {
        if self.complete {
            return Ok(());
        }
        let claimed = claims.iter().filter(|(_, claim)| **claim == Claim::Dir);
        let claimed = claimed.map(|(name, _)| name);
        let all = claimed
            .clone()
            .filter(|name| *name != dst_root)
            .chain([dst_root]);
        self.names.sort_unstable();
        self.names.dedup();
        // Usually the walks came across all of them.
        if self.names.len() < all.clone().count() {
            let met = self.names.iter().map(|(_, name)| *name);
            let met: std::collections::HashSet<_> = met.collect();
            let unmet: Vec<_> = all.filter(|name| !met.contains(name)).collect();
            let paths = unmet.iter().copied().cloned().collect();
            let found = inspect_destination_paths(conn, paths, "inspect the copy's directories")?;
            let found = unmet.into_iter().zip(found);
            // Under --if-exists=keep, there can be a file instead.
            let found = found.filter_map(|(name, entry)| {
                let directory = entry.filter(|entry| entry.kind == Kind::Dir);
                directory.map(|entry| ((entry.dev, entry.ino), name))
            });
            self.names.extend(found);
            self.names.sort_unstable();
        }
        let one = self.names.chunk_by(|(one, _), (other, _)| one == other);
        let several = one.filter(|names| names.len() > 1).flatten();
        self.several = several.map(|(_, name)| *name).collect();
        let places = claimed.filter(|name| {
            super::directory_stream::parent_of(name).unwrap_or_default() == dst_root.as_slice()
                && !self.several.contains(name)
        });
        self.unnumbered = super::lookalikes::any_are_one(places, |names| {
            let sizes = [names.len() as u32];
            Ok(super::lookalikes::judge_names(conn, names, &sizes)?[0])
        })?;
        self.complete = true;
        Ok(())
    }

    /// Whether the walk beneath `root` reaches a directory that the copy also has under
    /// a name that is not among the `unmatched` of the walk.
    pub(super) fn have_others_in(&self, walk: &PruneWalk<'_>, root: &[u8]) -> bool {
        let here = |name: &&PathBytes| *name == root || path_is_inside(name, root);
        let mut extras = walk.entries.iter().filter(|extra| extra.kind == Kind::Dir);
        self.unnumbered
            || self.several.iter().any(here)
            || extras.any(|extra| {
                let identity = (extra.dev, extra.ino);
                let first = self.names.partition_point(|(other, _)| *other < identity);
                let names = self.names[first..].iter();
                let mut names = names.take_while(|(other, _)| *other == identity);
                names.any(|(_, name)| !walk.unmatched.contains(name))
            })
    }
}

/// The claimed paths in order, if there are many roots.
type SortedClaims<'a> = Option<&'a [&'a PathBytes]>;

impl<'a> DeleteWalk<'a> {
    fn new(
        root: &PathBytes,
        roots: &[PathBytes],
        seen: &'a std::collections::HashMap<PathBytes, Claim>,
        sorted: SortedClaims<'a>,
    ) -> Self {
        Self {
            root: root.clone(),
            nested: roots_inside(roots, root),
            walk: PruneWalk::unindexed(seen),
            index: Some(sorted),
            protected: Default::default(),
            warnings: Vec::new(),
        }
    }

    /// Take in that those of the sources' files and links with these paths that are
    /// beneath the root are there, as `scan` would.
    fn find(&mut self, own: &[PathBytes]) {
        for path in own.iter().filter(|path| path_is_inside(path, &self.root)) {
            if let Some(sorted) = self.index.take() {
                self.walk.index(&self.root, sorted);
            }
            self.walk.find(path, &self.root);
        }
    }

    /// Take in what is beneath `base`, the root or a directory in it, unless that is
    /// `listed` already. Add the directories that are among `directories_read` to
    /// `source_paths`, those that the sources have too to `directories`, and keep
    /// their times if `times` are needed.
    #[allow(clippy::too_many_arguments)]
    fn scan(
        &mut self,
        (dst, listed): (&mut dyn Conn, Option<crate::proto::ListedEntries>),
        base: &PathBytes,
        ignore: &[String],
        directories_read: &SourceDirectories,
        source_paths: &mut std::collections::HashSet<PathBytes>,
        directories: &mut Directories<'a>,
        mut times: Option<&mut std::collections::HashMap<PathBytes, DirectoryTime>>,
    ) -> Result<()> {
        let Self {
            root,
            nested,
            walk,
            index,
            protected,
            warnings,
        } = self;
        let prefix = base
            .get(root.len()..)
            .map(|rest| rest.strip_prefix(b"/").unwrap_or(rest).to_vec())
            .unwrap_or_default();
        let mut take = |batch: Vec<Entry>| {
            if batch.iter().any(|entry| !entry.path.is_empty()) {
                if let Some(sorted) = index.take() {
                    walk.index(root, sorted);
                }
            }
            for mut entry in batch {
                if base != root {
                    // Its own entry came from the walk above.
                    if entry.path.is_empty() {
                        continue;
                    }
                    entry.path = join(&prefix, &entry.path);
                }
                let identity = (entry.dev, entry.ino);
                if entry.kind == Kind::Dir && directories_read.contains(&identity) {
                    source_paths.insert(join(root, &entry.path));
                }
                let mtime = entry.mtime();
                if let Some(name) = walk.push(entry, root, nested) {
                    directories.note(identity, name);
                    if let Some(times) = &mut times {
                        let (dev, ino) = identity;
                        times.insert(name.clone(), DirectoryTime { dev, ino, mtime });
                    }
                }
            }
            Ok(())
        };
        let mut protect = |paths: Vec<PathBytes>| {
            for p in paths {
                // Every ancestor of an ignored path is protected.
                let p = join(&prefix, &p);
                protected.extend(ancestor_prefixes(&p).map(|prefix| join(root, prefix)));
            }
            Ok(())
        };
        if let Some(listed) = listed {
            take(listed.entries)?;
            return protect(listed.ignored);
        }
        dst.scan(
            base,
            None,
            false,
            ignore,
            true,
            &mut take,
            &mut protect,
            &mut |w| warnings.push((base.clone(), w)),
        )?;
        Ok(())
    }
}

/// Paths that `lookup_prune_aliases` asks about in one request at most. If all are
/// there, the replies on their way at once take about a quarter of the memory for
/// decoded messages (`wire_budget::MEMORY_LIMIT`).
pub(super) const ALIAS_LOOKUPS_PER_REQUEST: usize = 16 * 1024;

pub(super) fn lookup_prune_aliases(
    conn: &mut dyn Conn,
    walk: &PruneWalk<'_>,
) -> Result<std::collections::HashMap<(u64, u64), Claim>> {
    let mut aliases = std::collections::HashMap::new();
    if walk.entries.is_empty() {
        return Ok(aliases);
    }
    let candidates: std::collections::HashSet<_> = walk
        .entries
        .iter()
        .map(|entry| (entry.dev, entry.ino))
        .collect();
    // Next to its siblings, a path compresses better, and the receiver opens
    // their directory once.
    let mut claims: Vec<&PathBytes> = match walk.reaches_all {
        true => walk.seen.keys().collect(),
        false => walk.unmatched.iter().copied().collect(),
    };
    claims.sort_unstable();
    let mut requests = reply_sized_slices(&claims, ALIAS_LOOKUPS_PER_REQUEST, |path| {
        source_request_bytes(path, None)
    });
    // Remote response queues hold at least this many replies, even when the
    // file-data pipeline is configured smaller. Local calls execute in send.
    let depth = if conn.supports_request_pipelining() {
        crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH
    } else {
        1
    };
    let mut pending = std::collections::VecDeque::new();
    let mut unexplained = Vec::new();
    loop {
        while pending.len() < depth {
            let Some(paths) = requests.next() else {
                break;
            };
            let request = Request::PruneLookup {
                paths: paths.iter().map(|path| (*path).clone()).collect(),
            };
            pending.push_back((conn.send_pending(request)?, paths));
        }
        let Some((reply, paths)) = pending.pop_front() else {
            break;
        };
        let stats = conn.take_reply(reply).and_then(|response| {
            match ok(response, "inspect prune aliases")? {
                Response::Stats(stats) if stats.len() == paths.len() => Ok(stats),
                other => bail!("unexpected prune lookup response {other:?}"),
            }
        });
        let stats = match stats {
            Ok(stats) => stats,
            Err(error) => {
                // Keep the shared control connection at a request boundary.
                for (reply, _) in pending {
                    if conn.is_dead() {
                        break;
                    }
                    let _ = conn.take_reply(reply);
                }
                return Err(error);
            }
        };
        for (path, entry) in paths.iter().zip(stats) {
            if let Some(entry) = entry {
                let identity = (entry.dev, entry.ino);
                if candidates.contains(&identity) {
                    note_alias(&mut aliases, identity, walk.seen[*path]);
                } else if walk.unmatched.contains(path) {
                    unexplained.push(*path);
                }
            }
        }
    }
    // The walk did not come across these, so they are there in another spelling.
    // Many FUSE filesystems, such as SSHFS and rclone, give each spelling of a name
    // an inode number of its own. Then the names have to tell.
    if !unexplained.is_empty() {
        let mut alike = super::spelling::Alike::new();
        let mut claims = std::collections::HashMap::new();
        for path in unexplained {
            note_alias(&mut claims, alike.path(path), walk.seen[path]);
        }
        for extra in &walk.entries {
            if let Some(claim) = claims.get(&alike.path(&extra.path)) {
                note_alias(&mut aliases, (extra.dev, extra.ino), *claim);
            }
        }
    }
    Ok(aliases)
}

/// The sources can claim one entry under several names. If one of them is no
/// directory's, that one counts: then all that is beneath the entry stays.
fn note_alias<Key: Eq + std::hash::Hash>(
    aliases: &mut std::collections::HashMap<Key, Claim>,
    entry: Key,
    claim: Claim,
) {
    let known = aliases.entry(entry).or_insert(claim);
    if *known == Claim::Dir {
        *known = claim;
    }
}

pub(super) fn path_is_inside(path: &[u8], root: &[u8]) -> bool {
    path.starts_with(root) && (root.ends_with(b"/") || path.get(root.len()) == Some(&b'/'))
}

/// Whether no source before this one has its `name`, or it and those are all new
/// files. Workers create files whenever they get to them, so that one does not
/// find another before it anyway. A directory or link is created at once, and
/// can be there when a file is judged that comes before it. `names` holds
/// whether each is that of a new file.
fn is_another<Name: Eq + std::hash::Hash>(
    names: &mut std::collections::HashMap<Name, bool>,
    name: Name,
    new_file: bool,
) -> bool {
    use std::collections::hash_map::Entry::{Occupied, Vacant};
    match names.entry(name) {
        Vacant(entry) => {
            entry.insert(new_file);
            true
        }
        Occupied(other) => new_file && *other.get(),
    }
}

/// How many of these sources lead to entries of their own at the destination,
/// so that none of them finds or replaces what another one puts there.
///
/// Every entry is in one directory. Two sources can only lead to the same one
/// if a directory is in both, or in one and the destination `into` itself, as
/// one can be that is mounted in several places, or if their own names are one
/// for the file system there. Device and inode tell that of all that exists on
/// the file system of `into`, if these `numbers` can be relied on, except that
/// they are the same for the hard links of a file. The names have to tell it
/// otherwise. A source with a directory on another file system goes by itself:
/// a third one may show the same directory with other numbers.
///
/// Different entries can still be one file, by hard links or as it is mounted
/// in several places. Each is judged by what that file was before the batch, as
/// in a scan of the parent.
fn independent(sources: &[Mapped], into: Option<(u64, u64)>, numbers: bool) -> usize {
    let mut names = std::collections::HashMap::new();
    let mut directories = std::collections::HashMap::new();
    let mut others = std::collections::HashMap::new();
    let identity = |entry: &Entry| (entry.dev, entry.ino);
    directories.extend(into.map(|into| (into, usize::MAX)));
    // Whether one before creates an entry that a later one may look for, and
    // whether its name may be any other.
    let (mut creates, mut creates_unclear) = (false, false);
    for (index, source) in sources.iter().enumerate() {
        let leaf = source.named_leaf();
        if source.dirs.is_empty() && leaf.is_none() {
            continue;
        }
        let dirs = source.dir_stats.as_deref().unwrap_or_default();
        let leaves = source.other_stats.as_deref().unwrap_or_default();
        let itself = leaf.map_or(dirs, |_| leaves).first();
        // Nothing is unread there (`Planner::look_up_together`).
        let itself = itself.and_then(LookedUp::found);
        let new_file = itself.is_none() && source.is_named_file();
        let name = spelling(&source.name);
        let clear = name.is_some();
        let mut apart = name.map_or(numbers, |name| {
            let name = (itself.filter(|_| numbers).map(identity), name);
            is_another(&mut names, name, new_file)
        });
        let is_directory = |entry: &&Entry| entry.kind == Kind::Dir;
        // One can also be where the source has something else.
        let all = dirs.iter().chain(leaves).filter_map(LookedUp::found);
        for found in all.filter(is_directory) {
            apart &= *directories.entry(identity(found)).or_insert(index) == index;
            // What is in one that its owner cannot search does not show.
            apart &= found.mode & 0o100 != 0;
            apart &= into.is_some_and(|(dev, _)| found.dev == dev);
        }
        if let Some(found) = itself.filter(|entry| !is_directory(entry)) {
            let other = others.insert(identity(found), clear);
            apart &= other.is_none_or(|other_clear| clear && other_clear);
        }
        apart &= itself.is_some() || !creates || clear && !creates_unclear;
        if !apart {
            return index.max(1);
        }
        // No source can rely on a file, which a worker creates at some time.
        if itself.is_none() && !new_file {
            creates = true;
            creates_unclear |= !clear;
        }
    }
    sources.len()
}

/// The paths of `roots`, sorted by path, that lie inside `root`. They all
/// begin with `root` and a separator, so they sort together: finding them
/// costs a binary search rather than a comparison with every root.
pub(super) fn roots_inside(roots: &[PathBytes], root: &[u8]) -> Vec<PathBytes> {
    let mut prefix = root.to_vec();
    if !prefix.ends_with(b"/") {
        prefix.push(b'/');
    }
    let start = roots.partition_point(|path| path.as_slice() < prefix.as_slice());
    roots[start..]
        .iter()
        .take_while(|path| path.starts_with(&prefix))
        .filter(|path| path.as_slice() != root)
        .cloned()
        .collect()
}

/// A batch can sit in memory for the entire scan. Its leaves share one
/// source spelling and registration, even after batches are joined.
struct LeafRoot {
    name: PathBytes,
    selection: RegisteredPath,
}

/// Keep the scanner's path until we need an owned source for a job.
pub(super) struct MappedLeaf {
    root: Arc<LeafRoot>,
    /// Only a manifest can give the entry a different source spelling.
    mapped_source: Option<Box<[u8]>>,
    pub(super) dst: PathBytes,
    /// `join` leaves the relative path intact at the end of `dst`, even
    /// when the relative path is empty or the root ends in a slash.
    dst_start: usize,
    pub(super) e: Entry,
    /// Another source already claimed `dst` as a regular file. Resolved once
    /// the destination is stat'ed: fine if that file *is* this file (a copy
    /// onto itself), a collision otherwise.
    contested: bool,
}

impl MappedLeaf {
    fn src_relative(&self) -> &[u8] {
        self.mapped_source.as_deref().unwrap_or(&self.e.path)
    }

    /// A path with the source's basename, for partial-name checks.
    fn src_name(&self) -> &[u8] {
        match self.src_relative() {
            [] => &self.root.name,
            relative => relative,
        }
    }

    fn relative_name(&self) -> String {
        relative_name(&self.root.name, self.dst_rel())
    }

    fn source(&self) -> RegisteredPath {
        self.root
            .selection
            .join(self.src_relative())
            .expect("validated when mapping the source")
    }

    pub(super) fn dst_rel(&self) -> &[u8] {
        &self.dst[self.dst_start..]
    }

    fn src(&self) -> PathBytes {
        join(&self.root.name, self.src_relative())
    }

    fn into_planned(self) -> Planned {
        Planned {
            src: self.src(),
            dst_rel: self.dst_rel().to_vec(),
            source: self.source(),
            dst: self.dst,
            e: self.e,
        }
    }
}

/// A leaf with the owned spellings used for planning and queuing.
pub(super) struct Planned {
    pub(super) src: PathBytes,
    pub(super) source: RegisteredPath,
    pub(super) dst: PathBytes,
    pub(super) dst_rel: PathBytes,
    pub(super) e: Entry,
}

/// Use the relative path the planner already built. When it is empty the
/// entry is the source root itself, as mapping entries have nonempty paths.
/// Wait until a message or queued job needs the name to escape its bytes.
pub(super) fn relative_name(src: &[u8], dst_rel: &[u8]) -> String {
    if dst_rel.is_empty() {
        display(src.rsplit(|&c| c == b'/').next().unwrap_or(src))
    } else {
        display(dst_rel)
    }
}

/// A directory that passed the filters, with what the destination held at
/// its path: destination path, path below the destination root, source
/// entry, destination stat.
type PlannedDir = (PathBytes, PathBytes, Entry, Option<Entry>);

/// Directory metadata applied before a batch's contents (see
/// `Planner::early_directory_metadata`).
#[derive(Default)]
struct EarlyMetadata {
    /// For directories that already exist, sent before any creation.
    existing: Vec<Op>,
    /// For new directories and a private root, sent with the creations.
    created: Vec<Op>,
    /// A private destination root to open, with owner access, to the mode
    /// creating it from this proposal would have given it.
    root_default: Option<u32>,
}

/// A batch's directory creations, ready to send (`prepare_new_directories`).
struct NewDirectories {
    /// `Op::Mkdir` for each new directory, in batch order.
    mkdirs: Vec<Op>,
    /// Early metadata sent with the creations (`EarlyMetadata::created`).
    created_metadata: Vec<Op>,
    root_default: Option<u32>,
}

/// A batch's directories being created in requests sent back to back
/// (`Planner::create_directories`).
struct DirectoryStream {
    queue: super::directory_stream::DirectoryQueue,
    /// Where the directories of each further source start in a joined batch.
    source_starts: Vec<usize>,
    /// Each new directory's creation, until it is sent.
    mkdirs: Vec<Option<Op>>,
    /// Each new directory's early metadata, sent in the same request.
    own_metadata: Vec<Vec<Op>>,
    /// Early metadata for directories that already exist, sent with the
    /// last request.
    last_metadata: Vec<Op>,
    /// Each directory's share of its request, with its early metadata, and
    /// the most their failures could add to its reply.
    sizes: Vec<(usize, usize)>,
    in_flight: std::collections::VecDeque<SentDirectories>,
    /// Send nothing more: the copy was cancelled or a request failed.
    stopped: bool,
    /// Directories whose no-replace creation failed: nothing at or beneath
    /// them is created, as the receiver skips within one request.
    failed_guarded: Vec<PathBytes>,
    /// Directories skipped for that, whose leaves are still to be planned.
    skipped: Vec<usize>,
    /// Sending was held for a reply that a no-replace creation, or what lies
    /// beneath one, waits for (`DirectoryQueue`).
    held: bool,
}

/// One request of a `DirectoryStream`, waiting for its reply.
struct SentDirectories {
    pending: crate::conn::PendingReply,
    sent: std::time::Instant,
    /// It was held until an earlier request was answered.
    after_hold: bool,
    /// Its directories, as indices into the batch's new directories.
    chosen: Vec<usize>,
    /// Their paths and conditions, in request order.
    targets: Vec<(PathBytes, TargetCondition)>,
    /// Operations in the request, early metadata included.
    count: usize,
}

/// The path and condition of each `Op::Mkdir` at the start of `ops`.
fn mkdir_targets(ops: &[Op]) -> Vec<(PathBytes, TargetCondition)> {
    ops.iter()
        .map_while(|op| match op {
            Op::Mkdir {
                path, condition, ..
            } => Some((path.clone(), *condition)),
            _ => None,
        })
        .collect()
}

/// One scanned batch after the mapping loop: every destination claimed,
/// nothing touched yet. With several sources these are held until all of
/// them have been scanned, so a conflict between sources is reported before
/// the destination is changed at all.
pub(super) struct Mapped {
    /// The name that its source has right in the destination, or nothing for
    /// a source that fills the destination itself.
    name: PathBytes,
    directory_expression_sources: std::collections::HashMap<PathBytes, PathBytes>,
    pub(super) dst_root: PathBytes,
    pub(super) dirs: Vec<(PathBytes, PathBytes, Entry)>,
    pub(super) others: Vec<MappedLeaf>,
    /// What was found for each of `dirs` and `others`.
    pub(super) dir_stats: Option<Vec<LookedUp>>,
    pub(super) other_stats: Option<Vec<LookedUp>>,
}

impl Mapped {
    fn destinations(&self) -> impl Iterator<Item = &PathBytes> {
        let directories = self.dirs.iter().map(|(path, _, _)| path);
        directories.chain(self.others.iter().map(|planned| &planned.dst))
    }

    /// Whether this is the first batch of a source with a name of its own.
    fn starts_named_source(&self) -> bool {
        let first = self.dirs.first().map(|(_, _, entry)| entry);
        let first = first.or_else(|| self.others.first().map(|leaf| &leaf.e));
        !self.name.is_empty() && first.is_none_or(|entry| entry.path.is_empty())
    }

    /// The source, if it is not a directory.
    fn named_leaf(&self) -> Option<&MappedLeaf> {
        self.others.first().filter(|_| self.dirs.is_empty())
    }

    fn is_named_file(&self) -> bool {
        self.named_leaf()
            .is_some_and(|leaf| leaf.e.kind == Kind::File)
    }

    fn join(&mut self, next: Mapped) {
        // Without the paths, since a report would hold them.
        assert!(self.dst_root == next.dst_root, "one destination");
        self.directory_expression_sources
            .extend(next.directory_expression_sources);
        self.dirs.extend(next.dirs);
        self.others.extend(next.others);
        let both = |(mut stats, more): (Vec<_>, Vec<_>)| {
            stats.extend(more);
            stats
        };
        self.dir_stats = self.dir_stats.take().zip(next.dir_stats).map(both);
        self.other_stats = self.other_stats.take().zip(next.other_stats).map(both);
    }

    fn forget_stats(&mut self) {
        self.dir_stats = None;
        self.other_stats = None;
    }
}

/// A combined lookup may withhold the leaves until after directory creation
/// or access preparation. An absent entry within a returned list is different.
struct BatchStats {
    dirs: Vec<LookedUp>,
    others: Option<Vec<LookedUp>>,
}

/// Directory identity and time observed before early pruning.
struct DirectoryTime {
    dev: u64,
    ino: u64,
    mtime: (i64, u32),
}

/// A destination entry to remove: its full path and record kind.
type Removal = (PathBytes, &'static str);

/// Entries that the receiver removes, and then reports, together.
const REMOVALS_PER_BATCH: usize = 1000;
/// Entries that one request removes. A few requests are on their way at once
/// (`requests_in_flight`): enough to keep a fast receiver busy while an answer
/// comes from far away. If the copy is interrupted, all of these can still be
/// removed, which docs/commands/cp.md ("Pruning") puts at 16,000.
const REMOVALS_PER_REQUEST: usize = 4000;
const _: () = assert!(REMOVALS_PER_REQUEST * super::directory_stream::REQUESTS_IN_FLIGHT == 16_000);

/// What --delete found on the destination that the source doesn't have.
#[derive(Default)]
pub(super) struct Deletes {
    /// After pruning, only the parents of successful deletions remain.
    original_times: std::collections::HashMap<PathBytes, DirectoryTime>,
    /// Only format names when displaying them.
    pub(super) leaves: Vec<Removal>,
    /// Directories by depth, removed deepest-first once they are empty.
    pub(super) dirs: std::collections::BTreeMap<usize, Vec<Removal>>,
    /// Owned destination-only directories without owner write or search
    /// permission that these removals need; widened only once they run.
    pub(super) access: Vec<(PathBytes, TargetCondition)>,
}

impl Deletes {
    pub(super) fn len(&self) -> u64 {
        self.leaves.len() as u64
            + self
                .dirs
                .values()
                .map(|items| items.len() as u64)
                .sum::<u64>()
    }
}

impl Drop for Planner<'_> {
    fn drop(&mut self) {
        // Early setup, planning or pruning errors must not bypass permission
        // restoration. Normal completion has already restored these; a mode
        // whose restoration failed, already reported, gets one quiet retry.
        if !self.directory_restorations.is_empty() {
            let reported = self.restorations_attempted;
            if let Err(error) = self.apply_deferred(true) {
                if !reported {
                    self.progress
                        .error(&format!("syq: restore directory permissions: {error:#}"));
                }
            }
        }
    }
}

impl Planner<'_> {
    /// Called after planning a fresh, automatic upload on a private SSH
    /// login. If the control is lost we cannot use it to restore permissions.
    /// Keep such obligations, and more complex publication, on the usual path.
    pub(super) fn lend_upload_control(
        &mut self,
        jobs: &crate::sched::Jobs,
        bytes: u64,
        available: usize,
        capacity: crate::resources::Capacity,
    ) -> Option<usize> {
        let opts = self.opts;
        if available < SHARED_UPLOAD_WORKERS
            || jobs.len() > STARTUP_BATCH_FILES + 1
            || !self.directory_restorations.is_empty()
            // An already-open control may have a smaller reply queue.
            || self.dst.reply_queue().unwrap_or(0) < crate::transfer_tuning::COMPARE_REQUESTS
            || opts.snapshots.enabled()
            || opts.protects_existing_contents()
            || opts.source_removals.is_some()
        {
            return None;
        }
        // Queued ranges take priority over companions. Bound the work
        // left at the end to one startup batch of tiny files. Leave a
        // second resumable file to the ordinary multi-file worker plan.
        let (idx, main) = jobs
            .iter()
            .enumerate()
            .max_by_key(|(_, job)| job.entry.size)?;
        if bytes - main.entry.size >= crate::fsops::RESUMABLE_PARTIAL_MIN
            || !opts
                .ssh_channels
                .can_lend_control(main.entry.size, capacity)
            || jobs.iter().enumerate().any(|(i, job)| {
                jobs.destination(i).is_some()
                    || opts.has_expected_for(job)
                    || job.inplace
                    || job.compare_per_file
                    || job.compared
                    || job.attempt != 0
                    || !matches!(job.target_condition, TargetCondition::Any)
            })
        {
            return None;
        }
        let control = self.dst.0.take().expect("planning owns the control");
        let lent = LentControl {
            worker: CONTROL_WORKER,
            ..Default::default()
        };
        opts.ssh_channels.lend_control(control, lent);
        Some(idx)
    }

    /// As for a single upload, directory modes must not depend on the control
    /// connection a worker uses.
    pub(super) fn can_lend_small_copy_control(&self) -> bool {
        self.directory_restorations.is_empty() && !self.sched.outgrew_control()
    }

    /// Called after planning a small copy with one remote side, whose files
    /// each fit in a batch: let worker zero copy them over the connection
    /// that planned them. False means that workers need their own, as when
    /// one has begun to connect.
    pub(super) fn lend_small_copy_control(
        &mut self,
        source: &mut PlannerControl,
        budget: Option<&Arc<crate::bwlimit::transport::Budget>>,
        sched: &Arc<Sched>,
        is_far: bool,
    ) -> Result<bool> {
        if !self.can_lend_small_copy_control() || !self.sched.plan_fits_control() {
            return Ok(false);
        }
        let opts = self.opts;
        let closing = if opts.src_remote {
            None
        } else {
            self.metadata_behind_files()
        };
        let control = if opts.src_remote {
            &mut *source.0
        } else {
            &mut *self.dst.0
        };
        let pacing = budget.map(|budget| {
            let control = control.as_mut().expect("planning owns the control");
            control.pace_outgoing(budget.clone(), Arc::downgrade(sched))
        });
        let pacing = pacing.transpose()?;
        let control = control.take().expect("planning owns the control");
        // A receiver needs it for the last metadata, and it holds unfinished files.
        let may_be_lost = opts.src_remote && !opts.hardlinks && !opts.removes_sources();
        let lent = LentControl {
            source: opts.src_remote,
            closing: Mutex::new(closing),
            may_be_lost,
            pacing: Mutex::new(pacing),
            is_far,
            ..Default::default()
        };
        opts.ssh_channels.lend_control(control, lent);
        Ok(true)
    }

    /// The final metadata of the directories, if one request holds it. Sent
    /// right behind the last files, it saves a round trip: the receiver knows
    /// whether it has written all files. Nothing else should be sent after
    /// that, but if it is, `apply_deferred` applies the metadata again.
    fn metadata_behind_files(&self) -> Option<Request> {
        // These change directories once the files are there.
        let prunes = self.opts.delete && !self.delete_roots.is_empty();
        if prunes || self.hardlinks.follow_files() {
            return None;
        }
        let ops = self.last_metadata()?;
        Some(Request::ApplyAfterFiles { ops })
    }

    /// The final metadata of the directories, if one request holds it and it can
    /// be sent behind the last change of what is in them.
    fn last_metadata(&self) -> Option<Vec<Op>> {
        // Tests wait for the request that comes after those changes.
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_DIRECTORY_METADATA_READY_FILE").is_some() {
            return None;
        }
        if self.deferred.is_empty()
            || !self.directory_restorations.is_empty()
            || self.deferred.len() > directories_per_request()
        {
            return None;
        }
        let mut metadata = one_change_each(self.deferred.clone());
        metadata.retain(|(_, _, flags, _, _)| *flags != 0);
        // A root that has to be looked at again is (`assert_mutation_root`).
        // If only its own metadata is left, the receiver does that as it sets
        // it, where inode numbers last (`fsops::set_meta_rooted`).
        if !(self.mutation_root_condition == TargetCondition::Any || self.root_is_held) {
            match metadata.as_mut_slice() {
                [(path, .., condition)]
                    if *path == self.dst_root && self.numbered_device.is_some() =>
                {
                    *condition = self.mutation_root_condition;
                }
                _ => return None,
            }
        }
        // `syq mv` can have to look at files there again (`tell_of_doubtful_files`).
        let searchable = |(_, meta, flags, ..): &DirectoryMetadata| {
            flags & (flags::MODE | flags::RECEIVER_MODE) == 0 || meta.mode & 0o100 != 0
        };
        let (batch, ops) = DirectoryMetadataRequests::new(&metadata).next()?;
        (batch.len() == metadata.len() && metadata.iter().all(searchable)).then_some(ops)
    }

    /// The reply to `metadata_behind_files`, if that was sent and applied, and
    /// nothing sent after it.
    fn applied_behind_files(&self) -> Option<Response> {
        let lent = self.opts.ssh_channels.lent_control.get()?;
        let (sent, response) = lent.closed.lock().unwrap().take()?;
        let last = self.dst.requests_sent() == Some(sent);
        #[cfg(debug_assertions)]
        let _ = crate::fsops::record_test_event(
            "SYQ_TEST_METADATA_BEHIND_FILES",
            format_args!("{}", if last { "used" } else { "repeated" }),
        );
        last.then_some(response)
    }

    /// The reply to a request for this metadata, if the receiver has applied it
    /// already as it prepared the destination (`ahead`).
    fn applied_ahead(&self, metadata: &[DirectoryMetadata]) -> Option<Response> {
        let directories = metadata
            .iter()
            .map(|(path, meta, flags, ..)| (path, meta, *flags));
        let sent = self.dst.requests_sent();
        self.opts.done_ahead.applied(directories, sent)
    }

    /// All workers have joined. Only a clean return permits finalization.
    /// A failed worker may have left unread replies. Its error has already
    /// been reported and no directory modes need restoring in this case.
    pub(super) fn recover_control(&mut self, source: &mut PlannerControl) {
        if let Some(lent) = self.opts.ssh_channels.lent_control.get() {
            let control = if lent.source {
                &mut *source.0
            } else {
                &mut *self.dst.0
            };
            *control = lent.conn.lock().unwrap().take();
            if let (Some(control), Some(pacing)) =
                (control.as_mut(), lent.pacing.lock().unwrap().take())
            {
                control.end_outgoing_pacing(pacing);
            }
            if control.is_none() && !lent.may_be_lost {
                self.sched.abort();
            }
        }
    }

    pub(super) fn record_fresh_entry(
        &mut self,
        dst: &[u8],
        dst_rel: &[u8],
        src_root: &[u8],
        entry: &Entry,
        new_object: bool,
    ) -> Result<()> {
        if !new_object || self.fresh_capacity.is_none() {
            return Ok(());
        }
        let included = match entry.kind {
            Kind::Dir => true,
            Kind::File => {
                self.opts
                    .max_size
                    .is_none_or(|maximum| entry.size <= maximum)
                    && self
                        .opts
                        .min_size
                        .is_none_or(|minimum| entry.size >= minimum)
            }
            Kind::Symlink => self.opts.links,
            Kind::Fifo | Kind::Socket | Kind::CharDev | Kind::BlockDev => {
                self.opts.devices
                    && special_creation_supported(
                        self.destination_supports_confined_socket_nodes,
                        entry.kind,
                    )
            }
            Kind::Other => false,
        };
        if !included {
            return Ok(());
        }
        // A fresh target has no existing leaves. Directory containers are
        // still needed even when --copy-if excludes their source metadata.
        if entry.kind != Kind::Dir && self.opts.expressions.update.is_some() {
            let relative = self
                .src_overrides
                .get(&entry.path)
                .map(Vec::as_slice)
                .unwrap_or(&entry.path);
            if !self
                .opts
                .expressions
                .permits(
                    &crate::expression::file_from_entry(entry),
                    crate::expression::source_path(src_root, relative),
                    &crate::expression::File::default(),
                    crate::expression::source_path(dst, dst_rel),
                )
                .with_context(|| format!("capacity estimate for {}", display(dst)))?
            {
                return Ok(());
            }
        }
        let reuses_existing_root = dst == self.dst_root && entry.kind == Kind::Dir;
        let Some(plan) = &mut self.fresh_capacity else {
            return Ok(());
        };
        if self.opts.hardlinks
            && entry.kind == Kind::File
            && entry.nlink > 1
            && !plan.hardlink_inodes.insert((entry.dev, entry.ino))
        {
            return Ok(());
        }
        // When source contents map directly into an existing empty container,
        // the source's root directory reuses that one existing inode.
        if !(plan.root_existed && reuses_existing_root) {
            match plan.objects.checked_add(1) {
                Some(objects) => plan.objects = objects,
                None => plan.overflowed = true,
            }
        }
        if entry.kind == Kind::File {
            match plan.logical_bytes.checked_add(entry.size) {
                Some(bytes) => plan.logical_bytes = bytes,
                None => plan.overflowed = true,
            }
        }
        Ok(())
    }

    pub(super) fn assess_fresh_capacity(&mut self) -> Result<Option<FreshCapacityAssessment>> {
        let Some(plan) = self.fresh_capacity.as_mut() else {
            return Ok(None);
        };
        // The completed estimate no longer needs the scan's hardlink set.
        plan.hardlink_inodes = Default::default();
        if plan.overflowed {
            return Err(std::io::Error::from_raw_os_error(libc::ENOSPC)).context(
                "fresh destination logical size or object count exceeds supported limits",
            );
        }
        let response = self.dst.call(Request::DestinationFilesystemInfo {
            check_empty: false,
            target: plan.target.clone(),
        })?;
        let info = match response {
            Response::DestinationFilesystemInfo(info) if info.device == plan.device => info,
            Response::DestinationFilesystemInfo(_) => return Ok(None),
            // Capacity inspection is a best-effort optimization. Actual
            // allocations remain authoritative when a filesystem cannot
            // expose useful counters.
            Response::EndpointError(_) | Response::Err(_) => return Ok(None),
            other => bail!("unexpected response {other:?}"),
        };
        Ok(Some(FreshCapacityAssessment {
            logical_bytes: plan.logical_bytes,
            check_bytes: !self.opts.sparse,
            objects: plan.objects,
            available_bytes: info.available_bytes,
            available_inodes: info.available_inodes,
        }))
    }

    pub(super) fn exact_condition_for(&self, path: &[u8]) -> TargetCondition {
        if path == self.dst_root {
            self.exact_condition
        } else {
            TargetCondition::Any
        }
    }

    pub(super) fn metadata_condition_for(&self, path: &[u8]) -> TargetCondition {
        match self.exact_condition_for(path) {
            condition @ TargetCondition::Matches { .. } => condition,
            TargetCondition::MatchesFingerprint { dev, ino, .. } => {
                TargetCondition::Matches { dev, ino }
            }
            TargetCondition::Any | TargetCondition::Absent => TargetCondition::Any,
        }
    }

    /// Fail if the destination root is no longer the directory that this copy
    /// created. Where the receiver holds that one, there is nothing to ask.
    pub(super) fn assert_mutation_root(&mut self) -> Result<()> {
        if !self.root_is_held {
            self.inspect_mutation_root()?;
        }
        Ok(())
    }

    /// The same, unless the receiver has seen to it with the last request (`ahead`).
    fn assert_mutation_root_since(&mut self) -> Result<()> {
        let sent = self.dst.requests_sent();
        if self.opts.done_ahead.target_stayed(sent) {
            return Ok(());
        }
        self.assert_mutation_root()
    }

    /// The same, with the root's entry as the batches before have left it, if
    /// this copy created it.
    fn inspect_mutation_root(&mut self) -> Result<Option<Entry>> {
        let (dev, ino) = match self.mutation_root_condition {
            TargetCondition::Matches { dev, ino }
            | TargetCondition::MatchesFingerprint { dev, ino, .. } => (dev, ino),
            TargetCondition::Any | TargetCondition::Absent => return Ok(None),
        };
        // Only identity matters here. A plain lookup avoids the rich-metadata
        // capture that preserving ACLs or xattrs adds to ordinary stats: its
        // change guard trips on entries this copy's workers are adding to the
        // root while later batches are still being planned.
        let current = match ok(
            self.dst.call(Request::PruneLookup {
                paths: vec![self.dst_root.clone()],
            })?,
            "inspect destination root",
        )? {
            Response::Stats(mut entries) if entries.len() == 1 => entries.pop().flatten(),
            other => bail!("unexpected destination inspection response {other:?}"),
        };
        match current {
            Some(entry) if entry.dev == dev && entry.ino == ino => Ok(Some(entry)),
            _ => Err(self.target_changed()),
        }
    }

    fn target_changed(&self) -> anyhow::Error {
        anyhow::anyhow!(
            "target {} changed after the placement precondition was checked",
            self.shown_dst_root
        )
    }

    fn selected_file_is_ignored(&mut self, path: &[u8]) -> Result<bool> {
        if self.selected_file_ignore.is_none() {
            self.selected_file_ignore = Some(crate::scan::build_ignore(&self.opts.ignore)?);
        }
        Ok(crate::scan::selected_file_is_ignored(
            self.selected_file_ignore.as_ref().unwrap().as_ref(),
            path,
        ))
    }

    pub(super) fn scan_source(
        &mut self,
        src: &mut dyn Conn,
        src_root: &[u8],
        source: SourceMapping<'_>,
        destination: DestinationRoot<'_>,
    ) -> Result<DryRunMapping> {
        let SourceMapping {
            kind,
            follow_root,
            contents,
            selection,
            sub,
        } = source;
        let dst_root = destination.path;
        if self.opts.src_remote {
            self.latest_change.begin_source();
        }
        let mut first = true;
        let mut sub = sub.to_vec();
        let mut skip_all = false;
        let mut mapping = None;
        let ignore = self.opts.ignore.clone();
        let source = self
            .active_source
            .clone()
            .context("registered source reference was not initialized")?;
        // A source given without a trailing slash that the filter rules
        // exclude is settled by what it was registered as, so nothing in it is
        // read: an excluded tree costs no walk and reports no scan errors.
        if self
            .opts
            .filter_excludes(src_root, contents, kind == Kind::Dir)
        {
            let (mapping, skip) = self.settle_source_root(
                kind,
                src_root,
                (contents, selection),
                &destination,
                &mut sub,
            )?;
            anyhow::ensure!(skip, "an excluded source root was not skipped");
            return Ok(mapping);
        }
        // It is about what that scan has found.
        if !src.scanned_in_advance(src_root, Some(&source), &ignore) {
            self.compared = None;
        }
        scan_into_planner(
            self,
            src,
            src_root,
            Some(&source),
            (follow_root, true),
            &ignore,
            |pl, scanned| {
                if skip_all {
                    return Ok(());
                }
                let (batch, shown) = match scanned {
                    Scanned::BeforeWarning => return Ok(()),
                    Scanned::Batch { entries, shown } => (entries, shown),
                    Scanned::Upcoming(entries) => {
                        // Only after the first batch, which settles `sub`.
                        anyhow::ensure!(!first, "a scan showed its first batch early");
                        pl.show_upcoming(entries, src_root, &sub, dst_root);
                        return Ok(());
                    }
                };
                if first {
                    first = false;
                    if let Some(root) = batch.first() {
                        let (settled, skip) = pl.settle_source_root(
                            root.kind,
                            src_root,
                            (contents, selection),
                            &destination,
                            &mut sub,
                        )?;
                        mapping = Some(settled);
                        if skip {
                            skip_all = true;
                            return Ok(());
                        }
                    }
                }
                pl.progress.scanned.fetch_add(batch.len() as u64, Relaxed);
                if let Some(results) = pl.progress.results_writer() {
                    // What the scan has seen of these is what is copied. A file is
                    // told of once that has been read (`Opts::settled_source_job`).
                    // A source whose contents are copied stays where it is, unless
                    // another source holds it, and that one has to find it.
                    let copied = |entry: &&Entry| {
                        entry.kind != Kind::File && !(contents && entry.path.is_empty())
                    };
                    results.emit_sources(batch.iter().filter(copied).flat_map(|entry| {
                        let (path, identity) = (&entry.path, (entry.dev, entry.ino, entry.mode));
                        // Of a directory, that needs nothing but its name.
                        let other = (!pl.opts.numbers_files(entry.dev)).then(|| {
                            source_lookalike_key(src_root, path, identity, Default::default())
                        });
                        let key = source_key(src_root, path, identity, Default::default());
                        std::iter::once(key).chain(other.flatten())
                    }));
                }
                pl.handle_scanned_batch(batch, src_root, &sub, dst_root, shown)
            },
        )?;
        mapping.ok_or_else(|| anyhow::anyhow!("source scan returned no root entry"))
    }

    /// Settle how a source of this `kind` maps: check that against the
    /// destination, then decide whether anything it holds is copied.
    /// `source` is whether its contents are copied, and how it was selected.
    /// Returns its mapping, and whether everything below the root is
    /// skipped.
    fn settle_source_root(
        &mut self,
        kind: Kind,
        src_root: &[u8],
        source: (bool, crate::cli::SourceSelection),
        destination: &DestinationRoot<'_>,
        sub: &mut Vec<u8>,
    ) -> Result<(DryRunMapping, bool)> {
        let (contents, selection) = source;
        let dst_root = destination.path;
        let dst_is_dir = destination.is_container;
        validate_native_source_type(src_root, selection, kind)?;
        if destination.exact && destination.entry_is_dir && kind != Kind::Dir {
            bail!(CopyProblem::Conflict(format!(
                "destination {} is an existing directory; cannot replace it with non-directory source {}",
                self.shown_dst_root,
                display(src_root)
            )));
        }
        if self.opts.dry_run
            && kind == Kind::Dir
            && !contents
            && self.opts.recursive
            && destination.existed
            && !destination.entry_is_dir
            && !destination.exact
            && !self.opts.existing
        {
            bail!(CopyProblem::Conflict(format!(
                "destination {} is not a directory; cannot place directory {} inside it",
                self.shown_dst_root,
                display(src_root)
            )));
        }
        if kind != Kind::Dir && !dst_is_dir {
            sub.clear();
        }
        let mapping = DryRunMapping {
            target: join(dst_root, sub),
            semantics: if destination.exact {
                "exact destination path"
            } else {
                match (kind, contents, dst_is_dir) {
                    (Kind::Dir, true, _) => "directory contents",
                    (Kind::Dir, false, _) => "directory as child",
                    (_, _, true) => "entry inside destination directory",
                    _ => "exact destination path",
                }
            },
        };
        let excluded = if self.opts.rsync_filter.is_some() {
            self.opts
                .filter_excludes(src_root, contents, kind == Kind::Dir)
        } else {
            kind != Kind::Dir && self.selected_file_is_ignored(src_root)?
        };
        if excluded {
            self.progress.paths_ignored.fetch_add(1, Relaxed);
            if self.track_claims && !self.opts.delete_excluded {
                self.dst_seen.record(&join(dst_root, sub), Claim::Weak);
            }
            return Ok((mapping, true));
        }
        if kind == Kind::Dir && !self.opts.recursive {
            if !self.opts.quiet {
                self.progress
                    .eprintln(&format!("skipping directory {}", display(src_root)));
            }
            return Ok((mapping, true));
        }
        if kind == Kind::Dir {
            self.refuse_pruning_snapshots(&join(dst_root, sub))?;
            self.delete_roots.push(join(dst_root, sub));
        }
        Ok((mapping, false))
    }

    /// --files-from: instead of walking the source, stat each listed path (and
    /// the directories leading to it) and feed them to the planner as if a scan
    /// had produced them. Implied parents are descriptor-relative and never
    /// traversed through symlinks, including with `--insecure-links`. Listed directories —
    /// only those, not implied parents — are walked with an explicit -r.
    /// `directories` holds the lines `-R` was given with a trailing slash,
    /// which must name directories: `-R` copies a named symlink as a symlink.
    pub(super) fn scan_files_from<'list>(
        &mut self,
        src: &mut dyn Conn,
        src_root: &[u8],
        dst_root: &[u8],
        (lines, directories): (&'list [PathBytes], &'list [PathBytes]),
        recurse: bool,
        read_ahead: bool,
    ) -> Result<()> {
        use std::borrow::Cow;
        use std::collections::{HashMap, HashSet, VecDeque};
        enum ParentState {
            Pending(Box<Entry>),
            EmittedDir,
            NotDir,
            Missing,
        }
        struct PreparedChunk<'list> {
            batch: Vec<Entry>,
            subtrees: Vec<&'list [u8]>,
            errors: Vec<String>,
            shown: bool,
            has_more_lines: bool,
        }
        struct FilesFromState<'s, 'list> {
            source_base: RegisteredPath,
            src_root: &'s [u8],
            recurse: bool,
            directories: HashSet<&'list [u8]>,
            leaves: HashMap<&'list [u8], Option<Kind>>,
            parents: HashMap<&'list [u8], ParentState>,
            emitted: HashMap<Cow<'list, [u8]>, Kind>,
            recursed: HashSet<&'list [u8]>,
        }
        impl<'s, 'list> FilesFromState<'s, 'list> {
            fn ancestors(line: &[u8]) -> impl Iterator<Item = &[u8]> {
                line.iter()
                    .enumerate()
                    .filter(|(_, &b)| b == b'/')
                    .map(|(i, _)| &line[..i])
            }

            fn overlaps(selected: &HashSet<&'list [u8]>) -> HashSet<&'list [u8]> {
                let mut related = HashSet::new();
                for &rel in selected {
                    for ancestor in Self::ancestors(rel) {
                        if selected.contains(ancestor) {
                            related.insert(ancestor);
                            related.insert(rel);
                            // Nested selected ancestors get their own turn.
                            break;
                        }
                    }
                }
                related
            }

            fn possible_pair(&self, roots: &[&[u8]]) -> bool {
                // A window needs two adjacent roots. Already listed parents
                // and children can rule it out without indexing later chunks.
                roots.windows(2).any(|pair| {
                    pair.iter().all(|&root| {
                        !self.parents.contains_key(root)
                            && !Self::ancestors(root).any(|a| self.leaves.contains_key(a))
                    })
                })
            }

            fn stat(
                &self,
                src: &mut dyn Conn,
                paths: &[&[u8]],
                follow: bool,
            ) -> Result<Vec<Option<Entry>>> {
                if paths.is_empty() {
                    return Ok(Vec::new());
                }
                let legacy_paths = paths.iter().map(|r| join(self.src_root, r)).collect();
                let registered = paths
                    .iter()
                    .map(|relative| self.source_base.join(relative))
                    .collect::<Result<Vec<_>>>()?;
                stat_many_registered(src, legacy_paths, Some(registered), follow)
            }

            fn prepare_chunk(
                &mut self,
                src: &mut dyn Conn,
                chunk: &'list [PathBytes],
                has_more_lines: bool,
            ) -> Result<PreparedChunk<'list>> {
                let mut want_parents: Vec<&'list [u8]> = Vec::new();
                let mut want_leaves: Vec<&'list [u8]> = Vec::new();
                // Per role: a path may be needed both as a followed ancestor and
                // as an lstat'ed leaf, with different answers.
                let mut wanted_parents: HashSet<&'list [u8]> = HashSet::new();
                let mut wanted_leaves: HashSet<&'list [u8]> = HashSet::new();
                for line in chunk {
                    for anc in Self::ancestors(line) {
                        if !self.parents.contains_key(anc) && wanted_parents.insert(anc) {
                            want_parents.push(anc);
                        }
                    }
                    let line_slice = line.as_slice();
                    if !self.leaves.contains_key(line_slice) && wanted_leaves.insert(line_slice) {
                        want_leaves.push(line_slice);
                    }
                }
                let parent_stats = self.stat(src, &want_parents, true)?;
                for (rel, st) in want_parents.into_iter().zip(parent_stats) {
                    let state = match st {
                        Some(mut e) if e.kind == Kind::Dir => {
                            e.path = rel.to_vec();
                            ParentState::Pending(Box::new(e))
                        }
                        Some(_) => ParentState::NotDir,
                        None => ParentState::Missing,
                    };
                    self.parents.insert(rel, state);
                }
                let mut chunk_leaves: HashMap<&'list [u8], Entry> =
                    HashMap::with_capacity(want_leaves.len());
                let leaf_stats = self.stat(src, &want_leaves, false)?;
                for (rel, st) in want_leaves.into_iter().zip(leaf_stats) {
                    match st {
                        Some(mut e) => {
                            self.leaves.insert(rel, Some(e.kind));
                            e.path = rel.to_vec();
                            chunk_leaves.insert(rel, e);
                        }
                        None => {
                            self.leaves.insert(rel, None);
                        }
                    }
                }
                let mut batch: Vec<Entry> = Vec::new();
                let mut subtrees: Vec<&'list [u8]> = Vec::new();
                let mut errors: Vec<String> = Vec::new();
                'line: for line in chunk {
                    let line = line.as_slice();
                    let shown = display(line);
                    // Validate the whole chain before emitting any of it, so a bad
                    // path leaves no half-created ancestors behind.
                    let mut chain: Vec<&'list [u8]> = Vec::new();
                    for anc in Self::ancestors(line) {
                        match self.parents.get_mut(anc) {
                            Some(state @ ParentState::Pending(_)) => match self.emitted.get(anc) {
                                Some(Kind::Dir) => {
                                    *state = ParentState::EmittedDir;
                                }
                                Some(_) => {
                                    errors.push(format!(
                                        "syq: --files-from: {shown}: {} was listed as a non-directory",
                                        display(anc)
                                    ));
                                    continue 'line;
                                }
                                None => {
                                    chain.push(anc);
                                }
                            },
                            Some(ParentState::EmittedDir) => {}
                            Some(ParentState::NotDir) => {
                                errors.push(format!(
                                    "syq: --files-from: {shown}: {} is not a directory",
                                    display(anc)
                                ));
                                continue 'line;
                            }
                            Some(ParentState::Missing) | None => {
                                errors.push(format!(
                                    "syq: --files-from: {shown}: no such file or directory"
                                ));
                                continue 'line;
                            }
                        }
                    }
                    let Some(Some(leaf_kind)) = self.leaves.get(line).copied() else {
                        errors.push(format!(
                            "syq: --files-from: {shown}: no such file or directory"
                        ));
                        continue;
                    };
                    if leaf_kind != Kind::Dir && self.directories.contains(line) {
                        errors.push(if leaf_kind == Kind::Symlink {
                            format!(
                                "syq: -R: {shown}/ names a symlink, which -R copies as a symlink; leave out the trailing slash to copy the link, or name the directory it points to"
                            )
                        } else {
                            format!("syq: -R: {shown}/: not a directory")
                        });
                        continue;
                    }
                    for anc in chain {
                        let prev = std::mem::replace(
                            self.parents
                                .get_mut(anc)
                                .expect("validated pending ancestor"),
                            ParentState::EmittedDir,
                        );
                        if let ParentState::Pending(e) = prev {
                            self.emitted.insert(Cow::Borrowed(anc), Kind::Dir);
                            batch.push(*e);
                        }
                    }
                    match self.emitted.get(line).copied() {
                        None => {
                            let e = chunk_leaves
                                .remove(line)
                                .expect("un-emitted valid leaf was statted in this chunk");
                            self.emitted.insert(Cow::Borrowed(line), e.kind);
                            batch.push(e);
                        }
                        Some(k) if k == leaf_kind => {}
                        Some(_) => {
                            // Listed as a symlink (or file) after a path through it
                            // already made it a directory: the same conflict as the
                            // other order, refused the same way.
                            errors.push(format!(
                                "syq: --files-from: {shown}: listed as a non-directory but already used as a directory"
                            ));
                            continue;
                        }
                    }
                    if leaf_kind == Kind::Dir && self.recurse && self.recursed.insert(line) {
                        subtrees.push(line);
                    }
                }
                Ok(PreparedChunk {
                    batch,
                    subtrees,
                    errors,
                    shown: false,
                    has_more_lines,
                })
            }
        }

        let source_base = self
            .active_source
            .clone()
            .context("registered source reference was not initialized")?;
        // Validate the root but never plan it: it isn't in the list, so an
        // existing destination is not stamped with source-root metadata.
        let mut source_root_stat = stat_many_registered(
            src,
            vec![src_root.to_vec()],
            Some(vec![source_base.clone()]),
            true,
        )?;
        match source_root_stat.pop().flatten() {
            Some(e) if e.kind == Kind::Dir => {}
            Some(_) => bail!(
                "--files-from: source {} is not a directory",
                display(src_root)
            ),
            None => bail!("--files-from: source {} does not exist", display(src_root)),
        }
        self.progress.scanned.fetch_add(1, Relaxed);

        // Listed paths are lstat'ed (a listed symlink copies as a symlink).
        // Implied ancestors must be directories. Registered stats never follow
        // descendant symlinks. Only outcomes (plus un-emitted parent entries)
        // are retained across chunks, since a later line may repeat a path or
        // name one first seen as a parent.
        let mut state = FilesFromState {
            source_base,
            src_root,
            recurse,
            directories: directories.iter().map(Vec::as_slice).collect(),
            leaves: HashMap::new(),
            parents: HashMap::new(),
            // What the planner has been given for each path (Dir or not).
            emitted: HashMap::new(),
            recursed: HashSet::new(),
        };
        let mut completed_subtrees: HashSet<&'list [u8]> = HashSet::new();
        let mut overlaps = HashSet::new();
        let mut checked_list = false;

        let chunk_size = crate::scan::batch_entries();
        let mut chunks = lines.chunks(chunk_size).peekable();
        let mut prepared: VecDeque<PreparedChunk<'list>> = VecDeque::new();
        let mut preparation_error = None;
        let result: Result<()> = (|| {
            loop {
                let window = self.early_lookup_window();
                while preparation_error.is_none()
                    && prepared.len() < window
                    && prepared.back().is_none_or(|c| c.subtrees.is_empty())
                {
                    let Some(chunk) = chunks.next() else {
                        break;
                    };
                    let mut next = match state.prepare_chunk(src, chunk, chunks.peek().is_some()) {
                        Ok(chunk) => chunk,
                        Err(error) => {
                            // Apply the prepared prefix (including its diagnostics)
                            // before reporting a later chunk's source error.
                            preparation_error = Some(error);
                            break;
                        }
                    };
                    if !self.early_lookups.rich_batch_deferred {
                        self.show_upcoming(&next.batch, src_root, b"", dst_root);
                        next.shown = true;
                    }
                    prepared.push_back(next);
                }
                let mut current = match prepared.pop_front() {
                    Some(current) => current,
                    None => {
                        if let Some(error) = preparation_error.take() {
                            return Err(error);
                        }
                        let Some(chunk) = chunks.next() else {
                            break;
                        };
                        state.prepare_chunk(src, chunk, chunks.peek().is_some())?
                    }
                };
                for msg in current.errors {
                    self.progress.error(&msg);
                }
                self.progress
                    .scanned
                    .fetch_add(current.batch.len() as u64, Relaxed);
                self.handle_scanned_batch(current.batch, src_root, b"", dst_root, current.shown)?;
                if self.collision {
                    break;
                }
                if !current.subtrees.is_empty() {
                    let selected: HashSet<&[u8]> = current.subtrees.iter().copied().collect();
                    let disjoint = current.subtrees.iter().all(|rel| {
                        FilesFromState::ancestors(rel).all(|ancestor| !selected.contains(ancestor))
                    });
                    if disjoint {
                        current.subtrees.retain(|rel| {
                            !FilesFromState::ancestors(rel).any(|a| completed_subtrees.contains(a))
                        });
                        if current.subtrees.is_empty() {
                            continue;
                        }
                        self.set_scan_batches(src);
                        let selected_paths: Vec<PathBytes> =
                            current.subtrees.iter().map(|rel| rel.to_vec()).collect();
                        let progress = self.progress;
                        let warned = std::cell::Cell::new(false);
                        let source = state.source_base.clone();
                        let look_ahead =
                            self.looks_up_early() && !self.early_lookups.rich_batch_deferred;
                        let track_emitted = current.has_more_lines;
                        let scanned = {
                            let scan_state =
                                std::cell::RefCell::new((&mut *self, &mut state.emitted, 0usize));
                            let mut sink = |batch: Vec<Entry>| {
                                let (pl, emitted, shown) = &mut *scan_state.borrow_mut();
                                let was_shown = *shown > 0;
                                *shown -= usize::from(was_shown);
                                let batch: Vec<_> = batch
                                    .into_iter()
                                    .filter(|e| {
                                        if emitted.contains_key(e.path.as_slice()) {
                                            false
                                        } else {
                                            if track_emitted {
                                                emitted.insert(Cow::Owned(e.path.clone()), e.kind);
                                            }
                                            true
                                        }
                                    })
                                    .collect();
                                pl.progress.scanned.fetch_add(batch.len() as u64, Relaxed);
                                pl.handle_scanned_batch(batch, src_root, b"", dst_root, was_shown)
                            };
                            let mut upcoming = |entries: &[Entry]| {
                                let (pl, emitted, shown) = &mut *scan_state.borrow_mut();
                                if entries
                                    .iter()
                                    .any(|e| emitted.contains_key(e.path.as_slice()))
                                {
                                    let filtered: Vec<_> = entries
                                        .iter()
                                        .filter(|e| !emitted.contains_key(e.path.as_slice()))
                                        .cloned()
                                        .collect();
                                    pl.show_upcoming(&filtered, src_root, b"", dst_root);
                                } else {
                                    pl.show_upcoming(entries, src_root, b"", dst_root);
                                }
                                *shown += 1;
                            };
                            src.scan_selected(
                                src_root,
                                &source,
                                &selected_paths,
                                &mut sink,
                                look_ahead.then_some(&mut upcoming as crate::scan::Upcoming<'_>),
                                &mut |w| {
                                    warned.set(true);
                                    crate::open_files::explain_wire(&w.error);
                                    progress.error_classified(
                                        &format!("syq: {w}"),
                                        Some("io"),
                                        wire_os_kind(&w.error),
                                    );
                                },
                            )
                        };
                        self.drop_early_lookups();
                        self.scan_warned |= warned.get();
                        let scanned = scanned?;
                        if self.collision {
                            break;
                        }
                        if scanned {
                            if !self.scan_warned {
                                completed_subtrees.extend(current.subtrees);
                            }
                            continue;
                        }
                    }
                    // Only queue roots known to be independent of the entire
                    // list. A completed ancestor can suppress a child, and a
                    // partial walk can leave that same child to scan later.
                    let single_chunk = lines.len() <= chunk_size;
                    let queue_scans = read_ahead
                        && current.subtrees.len() > 1
                        && (single_chunk || checked_list || state.possible_pair(&current.subtrees));
                    if queue_scans && !checked_list {
                        checked_list = true;
                        if single_chunk {
                            if !disjoint {
                                overlaps = FilesFromState::overlaps(&selected);
                            }
                        } else if lines.iter().any(|line| line.contains(&b'/')) {
                            // Later chunks haven't been statted. Treat every
                            // normalized name as a possible root. Borrow the
                            // paths and keep only related names for later chunks.
                            let listed = lines.iter().map(Vec::as_slice).collect();
                            overlaps = FilesFromState::overlaps(&listed);
                        }
                    }
                    let mut queued_until = 0;
                    // Keep the walk and the completion decision for each
                    // root. Only plain files from short walks can share
                    // their destination observations across roots.
                    // The receiver may share a filesystem with the sender.
                    // A matching file's metadata repair could then change a
                    // later source before its walk. With only -t, a quick
                    // match already implies matching times.
                    let mut files = (!disjoint
                        && self.can_share_lookups()
                        && self.opts.matching_flags & !flags::TIMES == 0
                        && !self.opts.size_only
                        && self.opts.mapping_metadata.is_empty()
                        && !self.filters_scanned_entries()
                        && self.opts.source_removals.is_none()
                        && self.sched.scan_batches() == crate::scan::Batching::Normal)
                        .then(super::early_lookups::SubtreeFiles::default);
                    for (index, &rel) in current.subtrees.iter().enumerate() {
                        if FilesFromState::ancestors(rel)
                            .any(|ancestor| completed_subtrees.contains(ancestor))
                        {
                            continue;
                        }
                        if queue_scans && index >= queued_until && !overlaps.contains(rel) {
                            let scans = current.subtrees[index..]
                                .iter()
                                .take(crate::descriptor_broker::MAX_SOURCE_ROOTS)
                                .take_while(|path| !overlaps.contains(**path))
                                .map(|path| {
                                    let source = state.source_base.join(path)?;
                                    Ok((join(src_root, path), Some(source)))
                                })
                                .collect::<Result<Vec<_>>>()?;
                            queued_until = index + scans.len();
                            src.queue_scans(scans, (&[], false))?;
                        }
                        let scan = self.scan_subtree(
                            src,
                            src_root,
                            rel,
                            dst_root,
                            &mut state.emitted,
                            files.as_mut(),
                        );
                        if let Err(error) = scan {
                            if let Some(files) = &mut files {
                                files.flush(self, src_root, dst_root)?;
                            }
                            return Err(error);
                        }
                        if self.collision {
                            break;
                        }
                        // A partial walk may miss a readable, explicitly selected
                        // child. After a scan warning, keep walking later selections.
                        if !self.scan_warned {
                            completed_subtrees.insert(rel);
                        }
                    }
                    if let Some(files) = &mut files {
                        files.flush(self, src_root, dst_root)?;
                    }
                    if self.collision {
                        break;
                    }
                }
            }
            Ok(())
        })();
        self.drop_early_lookups();
        result
    }

    /// Keep partials where a file with one of these names, which this copy
    /// reads or writes, could be taken for one
    /// (`Progress::partials_may_be_payload`).
    pub(super) fn note_partial_names<'n>(&self, paths: impl IntoIterator<Item = &'n [u8]>) {
        if paths
            .into_iter()
            .any(|path| is_partial_name(OsStr::from_bytes(split_name(path).1)))
        {
            self.progress.partials_may_be_payload.store(true, Relaxed);
        }
    }

    /// Consume an already-acquired NDJSON mapping manifest: each entry claims
    /// exactly one source object (relative to `src_root`) at an explicit
    /// destination (relative to `dst_root`). The caller buffers the complete
    /// input and validates it before opening the destination. Destination ancestors with
    /// no entries are synthesized as implicit directories with default
    /// metadata.
    pub(super) fn scan_mapping(
        &mut self,
        src: &mut dyn Conn,
        src_root: &[u8],
        dst_root: &[u8],
        entries: Vec<(u64, ManifestEntry)>,
    ) -> Result<()> {
        use std::collections::{HashMap, HashSet};
        self.mapping_mode = true;
        for (_, manifest) in &entries {
            self.note_partial_names([manifest.src.as_slice(), &manifest.dst]);
        }
        let source_base = self
            .active_source
            .clone()
            .context("registered source reference was not initialized")?;
        match stat_many_registered(
            src,
            vec![src_root.to_vec()],
            Some(vec![source_base.clone()]),
            true,
        )?
        .pop()
        .flatten()
        {
            Some(e) if e.kind == Kind::Dir => {}
            Some(_) => bail!(
                "--mapping: source base {} is not a directory",
                display(src_root)
            ),
            None => bail!(
                "--mapping: source base {} does not exist",
                display(src_root)
            ),
        }
        self.progress.scanned.fetch_add(1, Relaxed);

        // Stat sources and plan the already-validated entries in chunks.
        // Conflicts that depend on source or destination state fail individual
        // entries here. `synthesized` tracks ancestors a later entry can name.
        let mut emitted: HashMap<PathBytes, Kind> = HashMap::new();
        let mut synthesized: HashSet<PathBytes> = HashSet::new();
        let mut remaining = entries.into_iter().peekable();
        while remaining.peek().is_some() {
            let chunk: Vec<(u64, ManifestEntry)> =
                remaining.by_ref().take(crate::scan::BATCH).collect();
            let source_paths = chunk
                .iter()
                .map(|(_, manifest)| source_base.join(&manifest.src))
                .collect::<Result<Vec<_>>>()?;
            let stats = stat_many_registered(
                src,
                chunk.iter().map(|(_, m)| join(src_root, &m.src)).collect(),
                Some(source_paths),
                false,
            )?;
            let mut batch: Vec<Entry> = Vec::new();
            for ((line_number, m), st) in chunk.into_iter().zip(stats) {
                let Some(e) = st else {
                    let message = format!(
                        "--mapping line {line_number}: source {} does not exist",
                        display(&m.src)
                    );
                    self.progress.error_classified(
                        &format!("syq: {message}"),
                        Some("io"),
                        Some("not_found"),
                    );
                    self.emit_mapping_entry_failed(
                        &m,
                        "unknown",
                        "io",
                        Some("not_found"),
                        &message,
                    );
                    continue;
                };
                if let Some(declared) = m.kind {
                    if !declared.matches(e.kind) {
                        let message = format!(
                            "--mapping line {line_number}: source {} is {}, not the declared {}",
                            display(&m.src),
                            kind_label(e.kind),
                            declared.label(),
                        );
                        self.progress.error_classified(
                            &format!("syq: {message}"),
                            Some("conflict"),
                            None,
                        );
                        self.emit_mapping_entry_failed(&m, "no", "conflict", None, &message);
                        continue;
                    }
                }
                if let Some(metadata) = &m.metadata {
                    if let Err(error) = metadata.validate_kind(e.kind) {
                        let message = format!("--mapping line {line_number}: {error}");
                        self.progress
                            .error_classified(&message, Some("conflict"), None);
                        self.emit_mapping_entry_failed(&m, "no", "conflict", None, &message);
                        continue;
                    }
                }
                // Filter real mapping entries before synthesizing containers;
                // an excluded leaf must not create its otherwise unused parents.
                if self.opts.expressions.selection.is_some()
                    && !self
                        .opts
                        .expressions
                        .selects(&crate::expression::file_from_entry(&e), &m.src)
                        .with_context(|| {
                            format!("--mapping line {line_number}: source {}", display(&m.src))
                        })?
                {
                    if self.opts.delete {
                        self.dst_seen.record(&join(dst_root, &m.dst), Claim::Weak);
                    }
                    self.progress.files_excluded.fetch_add(1, Relaxed);
                    self.progress.filtered.fetch_add(1, Relaxed);
                    if self.opts.verbose > 0 {
                        self.progress.println(&format!(
                            "skip {} (--where)",
                            self.opts.display_source(&m.src)
                        ));
                    }
                    continue;
                }
                // Destination ancestors: consistent with what earlier entries
                // established, with missing ones synthesized parent-first.
                let mut conflict = false;
                let mut chain: Vec<PathBytes> = Vec::new();
                for (i, &byte) in m.dst.iter().enumerate() {
                    if byte != b'/' {
                        continue;
                    }
                    let anc = &m.dst[..i];
                    match emitted.get(anc) {
                        Some(Kind::Dir) => {}
                        Some(_) => {
                            let message = format!(
                                "--mapping line {line_number}: destination ancestor {} was mapped as a non-directory",
                                display(anc)
                            );
                            self.progress.error_classified(
                                &format!("syq: {message}"),
                                Some("conflict"),
                                None,
                            );
                            self.emit_mapping_entry_failed(&m, "no", "conflict", None, &message);
                            conflict = true;
                            break;
                        }
                        None => chain.push(anc.to_vec()),
                    }
                }
                if conflict {
                    continue;
                }
                match emitted.get(&m.dst) {
                    None => {}
                    Some(Kind::Dir) if e.kind == Kind::Dir && synthesized.remove(&m.dst) => {
                        // An explicit directory entry for a path an earlier
                        // entry implied: upgrade it from default metadata to
                        // this entry's metadata. If the synthetic entry is
                        // still queued in this chunk, replace it — otherwise
                        // a manifest listing x/a.txt before x would create,
                        // count, and stamp the directory twice.
                        self.implicit_dirs.remove(&join(dst_root, &m.dst));
                        if let Some(position) = batch
                            .iter()
                            .position(|queued| queued.path == m.dst && queued.kind == Kind::Dir)
                        {
                            batch.remove(position);
                        }
                    }
                    Some(_) => {
                        let message = format!(
                            "--mapping line {line_number}: destination {} was already used as a directory",
                            display(&m.dst)
                        );
                        self.progress.error_classified(
                            &format!("syq: {message}"),
                            Some("conflict"),
                            None,
                        );
                        self.emit_mapping_entry_failed(&m, "no", "conflict", None, &message);
                        continue;
                    }
                }
                for anc in chain {
                    self.implicit_dirs.insert(join(dst_root, &anc));
                    emitted.insert(anc.clone(), Kind::Dir);
                    synthesized.insert(anc.clone());
                    batch.push(implicit_dir_entry(anc));
                }
                emitted.insert(m.dst.clone(), e.kind);
                if m.src != m.dst {
                    self.src_overrides.insert(m.dst.clone(), m.src);
                }
                let mut e = e;
                e.path = m.dst;
                batch.push(e);
            }
            self.progress.scanned.fetch_add(batch.len() as u64, Relaxed);
            self.handle_batch(batch, src_root, b"", dst_root)?;
        }
        Ok(())
    }

    /// Walk `src_root/rel` and plan its entries under the same relative prefix.
    fn scan_subtree(
        &mut self,
        src: &mut dyn Conn,
        src_root: &[u8],
        rel: &[u8],
        dst_root: &[u8],
        emitted: &mut std::collections::HashMap<std::borrow::Cow<'_, [u8]>, Kind>,
        mut files: Option<&mut super::early_lookups::SubtreeFiles>,
    ) -> Result<()> {
        let source = self
            .active_source
            .as_ref()
            .context("registered source reference was not initialized")?
            .join(rel)?;
        scan_into_planner(
            self,
            src,
            &join(src_root, rel),
            Some(&source),
            (false, true),
            &[],
            |pl, scanned| match scanned {
                Scanned::BeforeWarning => {
                    if let Some(files) = files.take() {
                        files.flush(pl, src_root, dst_root)?;
                    }
                    Ok(())
                }
                Scanned::Upcoming(entries) => {
                    let filtered: Vec<Entry> = entries
                        .iter()
                        .filter(|e| !e.path.is_empty())
                        .filter_map(|e| {
                            let path = join(rel, &e.path);
                            if emitted.contains_key(path.as_slice()) {
                                None
                            } else {
                                Some(Entry { path, ..e.clone() })
                            }
                        })
                        .collect();
                    pl.show_upcoming(&filtered, src_root, b"", dst_root);
                    Ok(())
                }
                Scanned::Batch {
                    entries: batch,
                    shown,
                } => {
                    // A first batch below the scanner's early flush
                    // threshold is the entire walk. Check before filtering
                    // out the root or any directories already selected.
                    let short = files.is_some()
                        && !shown
                        && batch.len() < crate::scan::FIRST_BATCH.min(crate::scan::batch_entries())
                        && batch
                            .first()
                            .is_some_and(|e| e.path.is_empty() && e.kind == Kind::Dir)
                        && batch[1..].iter().all(|e| e.kind == Kind::File);
                    let mut batch: Vec<Entry> = batch
                        .into_iter()
                        .filter(|e| !e.path.is_empty())
                        .map(|mut e| {
                            e.path = join(rel, &e.path);
                            e
                        })
                        .filter(|e| {
                            if emitted.contains_key(e.path.as_slice()) {
                                false
                            } else {
                                emitted.insert(std::borrow::Cow::Owned(e.path.clone()), e.kind);
                                true
                            }
                        })
                        .collect();
                    pl.progress.scanned.fetch_add(batch.len() as u64, Relaxed);
                    if let Some(files) = files.take() {
                        if short && files.try_push(&mut batch, dst_root, pl) {
                            if files.full() {
                                files.flush(pl, src_root, dst_root)?;
                            }
                            return Ok(());
                        }
                        files.flush(pl, src_root, dst_root)?;
                    }
                    pl.handle_scanned_batch(batch, src_root, b"", dst_root, shown)
                }
            },
        )
    }

    pub(super) fn handle_batch(
        &mut self,
        batch: Vec<Entry>,
        src_root: &[u8],
        sub: &[u8],
        dst_root: &[u8],
    ) -> Result<()> {
        self.handle_scanned_batch(batch, src_root, sub, dst_root, false)
    }

    /// `handle_batch` for a batch from a scan, `shown` when the scan showed
    /// it earlier (`show_upcoming`).
    pub(super) fn handle_scanned_batch(
        &mut self,
        batch: Vec<Entry>,
        src_root: &[u8],
        sub: &[u8],
        dst_root: &[u8],
        shown: bool,
    ) -> Result<()> {
        let early = self.next_early_lookup(shown);
        self.handle_batch_with_lookup(batch, src_root, sub, dst_root, early)
    }

    pub(super) fn handle_batch_with_lookup(
        &mut self,
        batch: Vec<Entry>,
        src_root: &[u8],
        sub: &[u8],
        dst_root: &[u8],
        mut early: Option<super::early_lookups::EarlyLookup>,
    ) -> Result<()> {
        let before = self.other_requests();
        let planned = self.plan_batch(batch, src_root, sub, dst_root, &mut early);
        if let Some(unused) = early {
            self.discard_early_lookup(unused);
        }
        planned?;
        self.batch_planned(before);
        Ok(())
    }

    fn plan_batch(
        &mut self,
        batch: Vec<Entry>,
        src_root: &[u8],
        sub: &[u8],
        dst_root: &[u8],
        early: &mut Option<super::early_lookups::EarlyLookup>,
    ) -> Result<()> {
        for entry in &batch {
            self.latest_change.see(entry);
        }
        let batch = if self.filters_scanned_entries() {
            let mut cached = early
                .as_mut()
                .and_then(|lookup| lookup.take_selection(&batch));
            let mut selected = Vec::with_capacity(batch.len());
            for entry in batch {
                let keep = match &mut cached {
                    Some(decisions) => decisions.next().expect("selection covers the shown batch"),
                    None => self.selects_scanned_entry(&entry, src_root),
                }?;
                if !keep {
                    // Selection never makes a source counterpart extraneous.
                    if self.opts.delete {
                        let dst = join(dst_root, &join(sub, &entry.path));
                        self.dst_seen.record(&dst, Claim::Weak);
                    }
                    self.progress.files_excluded.fetch_add(1, Relaxed);
                    self.progress.filtered.fetch_add(1, Relaxed);
                    if self.opts.verbose > 0 {
                        self.progress.println(&format!(
                            "skip {} (--where)",
                            self.opts.display_source(&join(src_root, &entry.path))
                        ));
                    }
                    continue;
                }
                selected.push(entry);
            }
            selected
        } else {
            batch
        };
        if self.opts.hardlinks
            && batch
                .iter()
                .any(|e| e.nlink > 1 && !matches!(e.kind, Kind::File | Kind::Dir))
        {
            bail!("hardlink preservation currently supports regular files only; the source contains a multiply linked non-regular file");
        }
        // Temporary names include a fresh invocation nonce. They are created
        // exclusively by the receiver, not reserved in a whole-copy index.
        for entry in &batch {
            if self.entry_is_payload(entry) {
                let name = if entry.path.is_empty() {
                    src_root
                } else {
                    &entry.path
                };
                if name
                    .rsplit(|&byte| byte == b'/')
                    .next()
                    .is_some_and(|name| is_partial_name(OsStr::from_bytes(name)))
                {
                    self.source_partials += 1;
                }
            }
        }
        // Every selected regular file is work for an empty destination. An
        // existing one may hold it unchanged; its first queued file is the
        // signal instead.
        if self.destination_children_known_missing {
            let (files, bytes) = batch
                .iter()
                .filter(|entry| entry.kind == Kind::File && self.entry_is_payload(entry))
                .fold((0, 0u64), |(files, bytes), entry| {
                    (files + 1, bytes.saturating_add(entry.size))
                });
            if files > 0 {
                self.sched.anticipate_file_work(files, bytes);
            }
        }
        let mut mapped = self.map_batch(batch, src_root, sub, dst_root)?;
        if self.collision {
            return Ok(());
        }
        // Before any of these files is queued. A mapping can give a file named
        // as a partial another name, or another file such a name.
        for planned in &mapped.others {
            self.note_partial_names([planned.src_name(), &planned.dst]);
        }
        self.inspect_destination_batch(&mut mapped, early.take())?;
        match &mut self.buffer {
            Some(buf) => buf.push(mapped),
            None => self.apply_mapped(mapped)?,
        }
        (self.start_streaming)(None);
        #[cfg(debug_assertions)]
        if self.progress.files_total.load(Relaxed) >= STREAMING_START_FILES as u64 {
            crate::fsops::test_race_barrier(
                "SYQ_TEST_PLANNED_BATCH_READY_FILE",
                "SYQ_TEST_PLANNED_BATCH_CONTINUE_FILE",
                "streaming planning batch",
            )?;
        }
        Ok(())
    }

    pub(super) fn finish_planning(&mut self) -> Result<()> {
        if let Some(lookalikes) = &mut self.lookalikes {
            lookalikes.close();
        }
        if self.buffer.is_none() {
            self.retire_planning_state();
        }
        Ok(())
    }

    pub(super) fn retire_planning_state(&mut self) {
        #[cfg(debug_assertions)]
        let _ = crate::fsops::record_test_event(
            "SYQ_TEST_DESTINATION_CLAIMS",
            format_args!("{}", self.dst_seen.len()),
        );
        // These sets exist only to validate and apply mapped scan entries.
        // Jobs already own the source spelling needed by workers. Deletion
        // alone still needs the destination claims.
        self.created_dirs = std::collections::HashSet::new();
        self.missing_dirs = std::collections::HashSet::new();
        self.blocked_directory_paths = std::collections::HashSet::new();
        self.compared = None;
        // Dry-run traces need every directory identity. Live copies only need
        // identities for deferred metadata failures; retire the leaf mappings.
        if self.mapping_mode && !self.opts.dry_run {
            let deferred: std::collections::HashSet<_> =
                self.deferred.iter().map(|(path, ..)| path).collect();
            // A representative the planner kept may still go to a worker
            // (`recheck_kept_representatives`), which names its source.
            let kept = self.hardlinks.kept_destinations();
            self.src_overrides.retain(|dst, _| {
                deferred.contains(&join(&self.dst_root, dst)) || kept.contains(dst)
            });
            self.implicit_dirs.retain(|path| deferred.contains(path));
            self.src_overrides.shrink_to_fit();
            self.implicit_dirs.shrink_to_fit();
        }
        if !self.opts.delete {
            self.dst_seen = DestinationClaims::new(false);
            self.delete_roots = Vec::new();
        }
    }

    /// Whether `plan_batch` drops the scanned entries `--where` leaves out.
    /// A mapping's entries are filtered as they are read instead.
    pub(super) fn filters_scanned_entries(&self) -> bool {
        self.opts.expressions.selection.is_some() && !self.mapping_mode
    }

    /// Whether `--where` selects a scanned entry. It sees only the entry,
    /// its source path and the time the command started, so it gives the
    /// same answer whenever it is asked.
    pub(super) fn selects_scanned_entry(&self, entry: &Entry, src_root: &[u8]) -> Result<bool> {
        // Directories bypass --where: they are created and receive metadata
        // as in an unfiltered copy.
        if entry.kind == Kind::Dir {
            return Ok(true);
        }
        let relative = self
            .src_overrides
            .get(&entry.path)
            .map(Vec::as_slice)
            .unwrap_or(&entry.path);
        let path = crate::expression::source_path(src_root, relative);
        #[cfg(debug_assertions)]
        crate::fsops::record_test_event("SYQ_TEST_SCANNED_SELECTION", format_args!("evaluated"))?;
        self.opts
            .expressions
            .selects(&crate::expression::file_from_entry(entry), path)
            .with_context(|| format!("source {}", display(path)))
    }

    /// The mapping loop: decide and claim everything about each entry.
    /// What a scanned entry claims at its destination; None for a directory
    /// this copy does not take.
    pub(super) fn claim_for(&self, e: &Entry) -> Option<Claim> {
        let opts = self.opts;
        Some(match e.kind {
            Kind::Dir if !opts.recursive && !self.keep_dirs => return None,
            Kind::Dir => Claim::Dir,
            Kind::File => Claim::File {
                dev: e.dev,
                ino: e.ino,
            },
            Kind::Symlink if opts.links => Claim::Leaf,
            Kind::Fifo | Kind::Socket | Kind::CharDev | Kind::BlockDev
                if opts.devices
                    && special_creation_supported(
                        self.destination_supports_confined_socket_nodes,
                        e.kind,
                    ) =>
            {
                Claim::Leaf
            }
            _ => Claim::Weak,
        })
    }

    fn report_collision(&mut self, message: &str) {
        self.progress
            .error_classified(message, Some("conflict"), None);
        self.collision = true;
    }

    pub(super) fn map_batch(
        &mut self,
        batch: Vec<Entry>,
        src_root: &[u8],
        sub: &[u8],
        dst_root: &[u8],
    ) -> Result<Mapped> {
        use std::borrow::Cow;

        let opts = self.opts;
        let mut dirs: Vec<(PathBytes, PathBytes, Entry)> = Vec::new();
        let mut others = Vec::new();
        let mut root = None;
        let mut directory_expression_sources = std::collections::HashMap::new();
        for e in batch {
            let Some(claim) = self.claim_for(&e) else {
                continue;
            };
            if let (Kind::Dir, Some(read)) = (e.kind, &mut self.source_directories) {
                read.insert((e.dev, e.ino));
            }
            let dst_rel = if sub.is_empty() {
                Cow::Borrowed(e.path.as_slice())
            } else {
                Cow::Owned(join(sub, &e.path))
            };
            if opts.expected_for(&dst_rel).is_some()
                && e.kind != Kind::File
                && !self.implicit_dirs.contains(&join(dst_root, &dst_rel))
            {
                let message = "expected digest requires a regular file";
                self.progress
                    .error_classified(message, Some("conflict"), None);
                let source = self.mapping_source_rel(&dst_rel);
                self.emit_entry_failed(
                    FailedEntry {
                        dst: &dst_rel,
                        src: source.as_deref(),
                        kind: Some(DeclaredKind::File),
                    },
                    "no",
                    "conflict",
                    None,
                    message,
                    crate::results::ReceiverListing::Unlisted,
                );
                continue;
            }
            let dst = join(dst_root, &dst_rel);
            // Every source entry claims its destination here, before any
            // decision about it: that blocks two sources from mapping onto one
            // path, and it is what makes --delete safe — whatever happens
            // below (skip, filter, unsupported type), a path the source has is
            // never an extra.
            // A later real claim can replace a weak claim from an entry that
            // is not copied. In that case it is the first capacity-relevant
            // object at this path even though the namespace was already seen.
            let result = if self.track_claims {
                self.dst_seen.record(&dst, claim)
            } else {
                ClaimResult::First
            };
            let (contested, new_capacity_object) = match result {
                ClaimResult::First => (false, true),
                ClaimResult::Existing => (false, false),
                ClaimResult::Contested => (true, false),
                ClaimResult::Conflict => {
                    let rel = relative_name(src_root, &dst_rel);
                    self.report_collision(&format!(
                        "syq: {rel}: two sources map to the same destination {} with conflicting types — refusing to clobber it",
                        display(&dst)
                    ));
                    continue;
                }
            };
            if claim != Claim::Weak && self.under_blocked_directory(&dst) {
                continue;
            }
            if let Some(lookalikes) = &mut self.lookalikes {
                if claim != Claim::Weak {
                    lookalikes.note(&dst_rel, claim == Claim::Dir);
                }
            }
            self.record_fresh_entry(&dst, &dst_rel, src_root, &e, new_capacity_object)?;
            let mapped_source = self.src_overrides.get(&e.path).map(Vec::as_slice);
            let source_relative = mapped_source.unwrap_or(&e.path);
            crate::proto::validate_relative_path(source_relative)
                .expect("scanner and manifest paths are strict relative paths");
            match claim {
                Claim::Dir => {
                    if opts.expressions.update.is_some() {
                        directory_expression_sources.insert(
                            dst.clone(),
                            crate::expression::source_path(src_root, source_relative).to_vec(),
                        );
                    }
                    dirs.push((dst, dst_rel.into_owned(), e));
                }
                Claim::Weak if e.kind == Kind::Other => {
                    // Unknown type: never transferred.
                    self.progress.files_excluded.fetch_add(1, Relaxed);
                }
                Claim::Weak
                    if e.kind == Kind::Socket
                        && opts.devices
                        && !special_creation_supported(
                            self.destination_supports_confined_socket_nodes,
                            e.kind,
                        ) =>
                {
                    self.progress.eprintln(&format!(
                        "syq: skipping socket \"{}\": macOS cannot create socket nodes through a confined destination",
                        relative_name(src_root, &dst_rel)
                    ));
                    self.progress.files_excluded.fetch_add(1, Relaxed);
                }
                Claim::Weak => {
                    // Symlink without -l, special without -D. Like rsync,
                    // `syq rsync` says so on stdout unless -q.
                    let message = || {
                        format!(
                            "skipping non-regular file \"{}\"",
                            relative_name(src_root, &dst_rel)
                        )
                    };
                    if !opts.quiet && opts.rsync_creation {
                        self.progress.println(&message());
                    } else if opts.verbose > 0 {
                        self.progress.eprintln(&message());
                    }
                    self.progress.files_excluded.fetch_add(1, Relaxed);
                }
                Claim::File { .. } | Claim::Leaf => {
                    let root = root.get_or_insert_with(|| {
                        Arc::new(LeafRoot {
                            name: src_root.to_vec(),
                            selection: self
                                .active_source
                                .clone()
                                .expect("planner source reference initialized"),
                        })
                    });
                    others.push(MappedLeaf {
                        root: root.clone(),
                        mapped_source: mapped_source.map(Into::into),
                        dst_start: dst.len() - dst_rel.len(),
                        dst,
                        e,
                        contested,
                    });
                }
            }
        }
        if let Some(lookalikes) = &mut self.lookalikes {
            lookalikes.compare();
        }
        Ok(Mapped {
            name: sub.to_vec(),
            directory_expression_sources,
            dst_root: dst_root.to_vec(),
            dirs,
            others,
            dir_stats: None,
            other_stats: None,
        })
    }

    pub(super) fn buffered_file_population(&self, fast_limit: u64) -> (usize, u64, bool) {
        let mut files = 0;
        let mut bytes = 0u64;
        let mut all_small = true;
        for planned in self
            .buffer
            .iter()
            .flatten()
            .flat_map(|mapped| &mapped.others)
        {
            let entry = &planned.e;
            if entry.kind == Kind::File
                && self.opts.max_size.is_none_or(|max| entry.size <= max)
                && self.opts.min_size.is_none_or(|min| entry.size >= min)
            {
                files += 1;
                bytes = bytes.saturating_add(entry.size);
                all_small &= entry.size <= fast_limit;
            }
        }
        (files, bytes, all_small)
    }

    /// Several sources: every batch has been mapped and claimed, nothing
    /// applied. Contested claims (two sources naming one regular file) are
    /// fine only when one of them *is* the destination file; settle those
    /// with one stat pass, then apply everything if there was no conflict.
    pub(super) fn replay_buffered(
        &mut self,
        prepare_for_pruning: bool,
        before_mutations: impl FnOnce(&mut Self) -> Result<()>,
        before_apply: impl FnOnce(),
    ) -> Result<()> {
        let Some(mut buffered) = self.buffer.take() else {
            return Ok(());
        };
        if self.opts.hardlinks && self.opts.inode_preservation.acls {
            super::hardlinks::validate_macos_acls(buffered.iter().flat_map(|m| &m.others).filter(
                |p| {
                    self.opts.max_size.is_none_or(|max| p.e.size <= max)
                        && self.opts.min_size.is_none_or(|min| p.e.size >= min)
                },
            ))?;
        }
        // Every claimant of each contested destination, as a group: the first
        // (from dst_seen) plus all the contested ones. The group is fine only
        // if at most one *distinct* file among them is not the destination
        // file itself — otherwise two different contents want one path.
        let mut groups: std::collections::BTreeMap<PathBytes, (String, Vec<(u64, u64)>)> =
            std::collections::BTreeMap::new();
        for p in buffered
            .iter()
            .flat_map(|m| m.others.iter().filter(|p| p.contested))
        {
            let g = groups.entry(p.dst.clone()).or_insert_with(|| {
                let first = match self.dst_seen.full().get(&p.dst) {
                    Some(Claim::File { dev, ino }) => vec![(*dev, *ino)],
                    _ => Vec::new(),
                };
                (p.relative_name(), first)
            });
            g.1.push((p.e.dev, p.e.ino));
        }
        if !groups.is_empty() {
            let stats = self.stat_many(groups.keys().cloned().collect())?;
            for ((dst, (rel, ids)), st) in groups.into_iter().zip(stats) {
                let st = st.known().with_context(|| {
                    format!("inspect destination {}", self.opts.display_target(&dst))
                })?;
                let dst_id = st.filter(|_| self.opts.same_host).map(|d| (d.dev, d.ino));
                // Every claimant must be the destination file itself (a copy
                // onto itself, written by nobody). One claimant being that
                // file does not license another to overwrite it: the user
                // named it as a source, and it would be lost.
                let total = ids.len();
                let mut distinct: Vec<(u64, u64)> =
                    ids.into_iter().filter(|id| Some(*id) != dst_id).collect();
                distinct.sort_unstable();
                distinct.dedup();
                if !distinct.is_empty() {
                    self.report_collision(&format!(
                        "syq: {rel}: {total} sources map to the same destination {} — refusing to clobber it",
                        display(&dst)
                    ));
                }
            }
        }
        if self.collision {
            self.retire_planning_state();
            return Ok(());
        }
        // Early pruning needs access before walking the destination. Ordinary
        // buffered copies prepare each batch in apply_mapped, so directories
        // for later batches are not widened merely because they were planned.
        if prepare_for_pruning {
            self.prepare_container_access()?;
            self.prepare_existing_directories(
                buffered
                    .iter()
                    .flat_map(|mapped| mapped.dirs.iter().map(|(path, _, _)| path.clone()))
                    .collect(),
            )?;
        }
        before_mutations(self)?;
        if let Some((root, condition, is_destination_root)) = self.create_root.take() {
            if self.use_operator_anchor {
                let mode = match self.private_root {
                    Some(_) if is_destination_root => 0o700,
                    _ => self
                        .root_source_mode
                        .filter(|_| is_destination_root)
                        .unwrap_or(NEW_DIRECTORY_MODE),
                };
                let (selection, created, anchor, entry) =
                    create_anchored_directory(&mut *self.dst, condition, mode, root.clone())
                        .map_err(|error| new_root_refused(error, condition, &self.shown_dst_root))
                        .map_err(|error| with_failure_hint(self.opts, error))?;
                if is_destination_root && !created {
                    self.adopt_existing_root(&root, &selection);
                }
                self.root_is_held = is_destination_root;
                self.new_root = Some(entry).filter(|_| is_destination_root);
                if is_destination_root && created {
                    self.progress.container_created.store(true, Relaxed);
                    self.mutation_root_condition = TargetCondition::Matches {
                        dev: anchor.dev,
                        ino: anchor.ino,
                    };
                }
                self.destination_anchor
                    .set(anchor)
                    .expect("destination anchor set once");
            } else {
                debug_assert!(is_destination_root);
                let mode = if self.private_root.is_some() {
                    0o700
                } else {
                    self.root_source_mode.unwrap_or(NEW_DIRECTORY_MODE)
                };
                let created = mkdir_root(
                    &mut *self.dst,
                    (&root, &self.shown_dst_root),
                    condition,
                    mode,
                )
                .map_err(|error| new_root_refused(error, condition, &self.shown_dst_root))?;
                self.progress.container_created.store(true, Relaxed);
                self.mutation_root_condition = target_identity(&created);
            }
        }
        if self.itemize_new_root {
            self.progress.println(&itemize::new_directory(b""));
        }
        // Validated: from here on they are ordinary entries (the one that is
        // the destination file skips itself; the other is written).
        for m in &mut buffered {
            for p in &mut m.others {
                p.contested = false;
            }
        }
        before_apply();
        // Nothing is looked up in a new or empty destination. But where names
        // count as one, a later one may be there by then, unless this is a
        // preview. What the contents of a directory bring is not compared, so
        // next to them new files count as well.
        if self.destination_children_known_missing && !self.opts.dry_run {
            let contents = buffered.iter().any(|batch| batch.name.is_empty());
            let mut names = std::collections::HashMap::new();
            let mut named = buffered.iter().filter(|batch| {
                batch.starts_named_source() && batch.destinations().next().is_some()
            });
            self.destination_children_known_missing = named.all(|batch| {
                let new_file = batch.is_named_file() && !contents;
                spelling(&batch.name).is_none_or(|name| is_another(&mut names, name, new_file))
            });
        }
        // Rather than remove a source because of a wrong number, go by names.
        let numbers = self.numbered_device.is_some() && self.opts.source_removals.is_none();
        let mut buffered = buffered.into_iter();
        let mut into = None;
        // How many of those that are left have been looked up, and how many to
        // look up at most the next time.
        let (mut known, mut most) = (0, usize::MAX);
        while !buffered.as_slice().is_empty() && !self.collision && !self.sched.is_aborted() {
            let left = buffered.as_mut_slice();
            if known == 0 {
                let tried = self.joinable(&left[..left.len().min(most)]);
                if self.look_up_together(&mut left[..tried], &mut into)? {
                    known = tried;
                } else {
                    // The reply may have been too large.
                    most = 1;
                }
            }
            // A preview lists one source after the other.
            let count = match self.opts.dry_run {
                true => 1,
                false => independent(&left[..known], into, numbers).max(1),
            };
            let sent = self.dst.requests_sent();
            let mut batch = buffered.next().expect("a batch is left");
            for next in buffered.by_ref().take(count - 1) {
                batch.join(next);
            }
            self.apply_mapped_group(batch, count > 1)?;
            known = known.saturating_sub(count);
            most = most.saturating_mul(2);
            // What was found for the others holds until something is changed.
            // Do not look up all that are left each time.
            if known > 0
                && !self.opts.dry_run
                && !self.destination_children_known_missing
                && self.dst.requests_sent() != sent
            {
                let others = &mut buffered.as_mut_slice()[..known];
                others.iter_mut().for_each(Mapped::forget_stats);
                (known, most) = (0, count.saturating_mul(2));
            }
        }
        if !self.collision {
            self.finish_hardlink_planning()?;
        }
        self.retire_planning_state();
        Ok(())
    }

    /// How many of these batches may be looked up and applied as one: those that
    /// start sources with names of their own, as many as the scan of one
    /// directory puts in a batch. The later batches of a source, and a source
    /// that fills the destination itself, can hold what another one does.
    fn joinable(&self, batches: &[Mapped]) -> usize {
        if self.mapping_mode {
            return 1;
        }
        let max_entries = crate::scan::batch_entries();
        let (mut entries, mut bytes) = (0, 0);
        let together = batches.iter().take_while(|batch| {
            entries += batch.dirs.len() + batch.others.len();
            if entries > max_entries || !batch.starts_named_source() {
                return false;
            }
            let paths = batch.destinations();
            bytes += paths
                .map(|path| source_request_bytes(path, None))
                .sum::<usize>();
            bytes <= SOURCE_BATCH_PATH_BYTES
        });
        together.count().max(1)
    }

    /// Look all of these batches up in one round trip and, the first time that a
    /// directory might lead back to it, the destination `into` which they go.
    /// Return whether it is known then what is there for them.
    fn look_up_together(
        &mut self,
        batches: &mut [Mapped],
        into: &mut Option<(u64, u64)>,
    ) -> Result<bool> {
        if self.destination_children_known_missing {
            return Ok(true);
        }
        // What was found must not be used once something has been changed.
        if self.dst.requests_sent().is_none()
            // An inaccessible child must not be taken for absent.
            || self.container_access.is_some()
            || self.looks_up_in_steps()
            // A preview uses nothing in a destination that it cannot search.
            || self.opts.dry_run && self.blocked_directory_paths.contains(&self.dst_root)
        {
            return Ok(false);
        }
        if let (Some(_), [batch]) = (&self.compared, &mut *batches) {
            self.look_up_batch(batch, None)?;
            return Ok(batch.dir_stats.is_some());
        }
        // This lookup leaves out all leaves if something else is in the place of
        // a directory. Several sources can only go together if it is known what
        // each of them is, so ask for those that are no directories by themselves.
        let joins = batches.len() > 1 && !self.opts.dry_run;
        let by_itself = |batch: &Mapped| joins && batch.dirs.is_empty();
        if self.take_known(batches)? {
            // That is the directory which was looked at then.
            *into = into.or_else(|| self.destination_anchor.get().map(|it| (it.dev, it.ino)));
            return Ok(true);
        }
        let (mut directories, mut others, mut named) = (Vec::new(), Vec::new(), Vec::new());
        for batch in &*batches {
            directories.extend(batch.dirs.iter().map(|(path, _, _)| path.clone()));
            let leaves = batch.others.iter().map(|leaf| leaf.dst.clone());
            if by_itself(batch) {
                named.extend(leaves);
            } else {
                others.extend(leaves);
            }
        }
        let mut asked = None;
        if !directories.is_empty() || !others.is_empty() {
            let Some(request) = batch_lookup(self.opts, &directories, &others) else {
                return Ok(false);
            };
            self.count_batch_lookup();
            asked = Some(self.dst.send_pending(request)?);
        }
        // A plain lookup, as in `inspect_mutation_root`.
        let mut root = None;
        if joins && !directories.is_empty() && into.is_none() {
            let paths = vec![self.dst_root.clone()];
            root = Some(self.dst.send_pending(Request::PruneLookup { paths })?);
        }
        let named = match named.is_empty() {
            true => Ok(Vec::new()),
            false => self.stat_many(named),
        };
        // Leave no reply behind when one of them is an error.
        let asked = asked.map(|asked| self.dst.take_reply(asked)).transpose()?;
        let root = root.map(|root| self.dst.take_reply(root)).transpose()?;
        let named = named?;
        if named.iter().any(|it| matches!(it, LookedUp::Unread(_))) {
            return Ok(false);
        }
        let mut named = named.into_iter();
        if let Some(response) = root {
            if let Response::Stats(mut found) = ok(response, "inspect destination root")? {
                *into = found.pop().flatten().map(|entry| (entry.dev, entry.ino));
            }
        }
        let mut stats = BatchStats {
            dirs: Vec::new(),
            others: Some(Vec::new()),
        };
        if let Some(response) = asked {
            match self.batch_stats(response, directories.len(), others.len())? {
                Some(found) => stats = found,
                None => return Ok(false),
            }
            let others = stats.others.iter().flatten();
            let mut found = stats.dirs.iter().chain(others);
            // Each by itself reports that.
            if found.any(|it| matches!(it, LookedUp::Unread(_))) {
                return Ok(false);
            }
        }
        let mut dirs = stats.dirs.into_iter();
        let mut others = stats.others.map(Vec::into_iter);
        for batch in batches {
            batch.dir_stats = Some(dirs.by_ref().take(batch.dirs.len()).collect());
            let found = match by_itself(batch) {
                true => Some(&mut named),
                false => others.as_mut(),
            };
            batch.other_stats =
                found.map(|found| found.by_ref().take(batch.others.len()).collect());
        }
        Ok(true)
    }

    /// Take what is there for all of these batches from the lookup before the
    /// planner started. Return whether that has told it.
    fn take_known(&mut self, batches: &mut [Mapped]) -> Result<bool> {
        if !self.early_lookups.has_known() {
            return Ok(false);
        }
        let directories = batches.iter().flat_map(|batch| &batch.dirs);
        let directories: Vec<_> = directories.map(|(path, ..)| path.clone()).collect();
        let others = batches.iter().flat_map(|batch| &batch.others);
        let others: Vec<_> = others.map(|leaf| leaf.dst.clone()).collect();
        let Some(response) = self.known_reply(&directories, &others) else {
            return Ok(false);
        };
        let found = self.batch_stats(response, directories.len(), others.len())?;
        let Some(BatchStats {
            dirs,
            others: Some(others),
        }) = found
        else {
            return Ok(false);
        };
        let (mut dirs, mut others) = (dirs.into_iter(), others.into_iter());
        for batch in batches {
            batch.dir_stats = Some(dirs.by_ref().take(batch.dirs.len()).collect());
            batch.other_stats = Some(others.by_ref().take(batch.others.len()).collect());
        }
        Ok(true)
    }

    /// Whether files of several short walks share a destination lookup,
    /// without combining their claims, creation policies or application
    /// order. Strict and rich lookups can fail on a later path before an
    /// earlier one's turn.
    fn can_share_lookups(&self) -> bool {
        let opts = self.opts;
        !self.destination_children_known_missing
            && !opts.dry_run
            && self.buffer.is_none()
            && self.container_access.is_none()
            && self.dst.requests_sent().is_some()
            && self.root_access_check.is_none()
            && (self.mutation_root_condition == TargetCondition::Any || self.root_is_held)
            && !opts.src_remote
            && !opts.restricted_receiver
            && !opts.hardlinks
            && !opts.inplace
            && opts.expressions.update.is_none()
            && !opts.inode_preservation.any()
    }

    /// Everything after the mapping loop: stat, create directories, filter,
    /// enqueue.
    pub(super) fn apply_mapped(&mut self, mapped: Mapped) -> Result<()> {
        self.apply_mapped_group(mapped, false)
    }

    /// `apply_mapped` for a batch that may hold several sources, `joined`.
    fn apply_mapped_group(&mut self, mapped: Mapped, joined: bool) -> Result<()> {
        if self.opts.inode_preservation.xattrs {
            for entry in mapped
                .dirs
                .iter()
                .map(|(_, _, e)| e)
                .chain(mapped.others.iter().map(|p| &p.e))
            {
                if let Some(attributes) = entry
                    .inode_metadata
                    .as_ref()
                    .and_then(|m| m.xattrs.as_ref())
                {
                    crate::inode_metadata::validate_xattr_destination(
                        attributes,
                        &self.destination_metadata_platform,
                    )?;
                }
            }
        }
        if self.collision {
            return Ok(());
        }
        // Only a batch for the root itself needs its entry.
        let created_root = self.new_root.take();
        let root_entry = if !mapped.destinations().any(|path| *path == self.dst_root) {
            self.assert_mutation_root()?;
            None
        } else if created_root.is_some() {
            created_root
        } else {
            self.inspect_mutation_root()?
        };
        if !mapped.dirs.is_empty() || !mapped.others.is_empty() {
            self.prepare_container_access()?;
        }
        if let Some(entry) = self.root_access_check.take() {
            let root = self.dst_root.clone();
            // Only `all` widens a destination the copy goes into without
            // filling it.
            let needed = if self.opts.outer_directory.get() == Some(&root) {
                crate::cli::WidenDirs::All
            } else {
                crate::cli::WidenDirs::Rsync
            };
            if !self
                .check_directory_access(vec![(root.clone(), entry)], needed)?
                .is_empty()
            {
                // Nothing beneath an uninspected root can be previewed.
                self.blocked_directory_paths.insert(root);
            }
        }
        let opts = self.opts;
        let Mapped {
            name: _,
            directory_expression_sources,
            dst_root,
            dirs,
            others,
            dir_stats,
            mut other_stats,
        } = mapped;
        let dst_root = &dst_root[..];
        self.directory_expression_sources = directory_expression_sources;
        self.unselected_dirs.clear();

        // Directories: one stat pass decides everything about each one, and
        // the same filtered list drives creation, listing and deferred
        // metadata so they can't disagree.
        if !dirs.is_empty() {
            let observed = self.dst.requests_sent();
            let mut stats = if self.destination_children_known_missing {
                self.stat_fresh_descendants(
                    root_entry.as_ref(),
                    dirs.iter().map(|(path, _, _)| path),
                )?
            } else {
                self.stat_directories_with_dry_run_overlay(&dirs, dir_stats, dst_root)?
            };
            let hide_done = |stats: &mut Vec<LookedUp>| {
                for ((path, ..), found) in dirs.iter().zip(stats) {
                    opts.done_ahead.hide(path, found);
                }
            };
            hide_done(&mut stats);
            if opts.moving {
                // Before the copy changes anything about them, such as their mode.
                for ((path, _, source), found) in dirs.iter().zip(&stats) {
                    let found = match found {
                        LookedUp::Found(found) => found,
                        LookedUp::Absent => continue,
                        LookedUp::Unread(_) => {
                            self.all_directories_new = false;
                            continue;
                        }
                    };
                    if opts.is_itself(source, found) {
                        self.skip_itself(&opts.display_target(path), source, found);
                    }
                    self.all_directories_new &=
                        path == dst_root || self.created_dirs.contains(path);
                }
            }
            let fill = self.fill_access();
            if opts.widens_inside_copy()
                && stats
                    .iter()
                    .filter_map(LookedUp::found)
                    .any(|entry| entry.kind == Kind::Dir && entry.mode & fill != fill)
            {
                self.prepare_existing_directories(
                    dirs.iter().map(|(path, _, _)| path.clone()).collect(),
                )?;
                stats = self.stat_directories_with_dry_run_overlay(&dirs, None, dst_root)?;
                hide_done(&mut stats);
                // Previously unsearchable children may now be visible.
                other_stats = None;
            }
            // If one can be looked at again by now, what it holds is not prepared all the same.
            if !self.unprepared_directories.is_empty() {
                for ((path, ..), found) in dirs.iter().zip(&mut stats) {
                    if let Some(error) = self.unprepared_directories.remove(path) {
                        *found = LookedUp::Unread(error);
                    }
                }
            }
            if !opts.dry_run {
                let candidates = dirs
                    .iter()
                    .zip(&stats)
                    .filter_map(|((path, _, _), stat)| {
                        stat.found()
                            .filter(|entry| entry.kind == Kind::Dir && entry.mode & 0o300 != 0o300)
                            .map(|entry| (path.clone(), entry.clone()))
                    })
                    .collect::<Vec<_>>();
                if !candidates.is_empty() {
                    self.check_directory_access(candidates, crate::cli::WidenDirs::Rsync)?;
                }
            }
            let planned = self.filter_dirs(dirs, stats, dst_root)?;
            if opts.dry_run {
                self.trace_dry_run_dirs(&planned, dst_root);
            } else if self.stream_directories {
                // What each leaf's destination holds is looked up before any
                // directory is created, so that its file can be planned as
                // soon as its directory exists.
                let leaves =
                    self.leaf_entries(others, other_stats, root_entry.as_ref(), dst_root)?;
                let mut leaf_ops = LeafOps::default();
                if !self.create_directories(&planned, dst_root, leaves, &mut leaf_ops, joined)? {
                    return Ok(());
                }
                self.itemize_existing_directories(&planned, dst_root);
                self.defer_directory_metadata(&planned)?;
                self.flush_meta_fixes(leaf_ops.meta_fixes)?;
                return self.flush_leaf_ops(leaf_ops.ops, &leaf_ops.names);
            } else {
                // Leaves are planned once every directory exists.
                self.behind_creations = self.lookup_behind(&others);
                let created = self.create_directories(
                    &planned,
                    dst_root,
                    Vec::new(),
                    &mut LeafOps::default(),
                    joined,
                );
                let looked = self.await_lookup_behind();
                let created = created?;
                looked?;
                if !created {
                    return Ok(());
                }
                self.itemize_existing_directories(&planned, dst_root);
                self.defer_directory_metadata(&planned)?;
                // Even an existing directory can need an early permission
                // or group change. Observe its children after that change.
                if self.dst.requests_sent() != observed {
                    other_stats = None;
                }
            }
        }

        let leaves = self.leaf_entries(others, other_stats, root_entry.as_ref(), dst_root)?;
        let mut leaf_ops = LeafOps::default();
        self.plan_leaves(leaves, dst_root, &mut leaf_ops)?;
        self.flush_meta_fixes(leaf_ops.meta_fixes)?;
        self.flush_leaf_ops(leaf_ops.ops, &leaf_ops.names)
    }

    /// The batch's leaves that are still to be planned, each with what the
    /// destination holds at its path, or held before something went ahead.
    fn leaf_entries(
        &mut self,
        others: Vec<MappedLeaf>,
        other_stats: Option<Vec<LookedUp>>,
        root_entry: Option<&Entry>,
        dst_root: &[u8],
    ) -> Result<Vec<(MappedLeaf, LookedUp)>> {
        let mut leaves = self.leaf_entries_now(others, other_stats, root_entry, dst_root)?;
        for (leaf, found) in &mut leaves {
            self.opts.done_ahead.hide(&leaf.dst, found);
        }
        Ok(leaves)
    }

    fn leaf_entries_now(
        &mut self,
        mut others: Vec<MappedLeaf>,
        other_stats: Option<Vec<LookedUp>>,
        root_entry: Option<&Entry>,
        dst_root: &[u8],
    ) -> Result<Vec<(MappedLeaf, LookedUp)>> {
        if let Some(stats) = other_stats.filter(|_| !self.destination_children_known_missing) {
            anyhow::ensure!(stats.len() == others.len(), "a lookup left out files");
            let leaves = others.into_iter().zip(stats);
            // With no exclusions, the exact length lets collect allocate
            // space for the whole batch of entries and stats in one go.
            if self.blocked_directory_paths.is_empty() {
                return Ok(leaves.collect());
            }
            let open = |(leaf, _): &(MappedLeaf, _)| !self.under_blocked_directory(&leaf.dst);
            return Ok(leaves.filter(open).collect());
        }
        if !self.blocked_directory_paths.is_empty() {
            others.retain(|p| !self.under_blocked_directory(&p.dst));
        }
        if others.is_empty() {
            return Ok(Vec::new());
        }
        if self.destination_children_known_missing {
            let paths = others.iter().map(|planned| &planned.dst);
            let stats = self.stat_fresh_descendants(root_entry, paths)?;
            return Ok(others.into_iter().zip(stats).collect());
        }
        // Nobody sets the time of a directory that is the same again, so what it holds has
        // to count as the same as well (`defer_directory_metadata`).
        let places = || others.iter().map(|leaf| (&leaf.dst, &leaf.e));
        let known = self.compared_entries(places());
        let asked = unknown(&known, places());
        let stats = if asked.is_empty() {
            Vec::new()
        } else if let Some(stats) = self.looked_up_behind(&asked) {
            stats
        } else {
            let asked = asked.into_iter().cloned().collect();
            self.stat_many_with_dry_run_overlay(asked, dst_root)?
        };
        let stats = fill_in(known, stats);
        Ok(others.into_iter().zip(stats).collect())
    }

    /// The lookup of these leaves, if a single plain one asks about them and takes a
    /// round trip.
    fn lookup_behind(&self, leaves: &[MappedLeaf]) -> LookupBehind {
        let is_open = |leaf: &&MappedLeaf| !self.under_blocked_directory(&leaf.dst);
        let leaves = leaves.iter().filter(is_open);
        let leaves = leaves.filter(|leaf| !self.stays_known(&leaf.dst, &leaf.e));
        let paths = leaves.map(|leaf| &leaf.dst);
        let bytes = paths.clone().map(|path| source_request_bytes(path, None));
        let is_plain = self.opts.dst_remote
            && !self.opts.dry_run
            && self.opts.expressions.update.is_none()
            && !self.destination_children_known_missing;
        match bytes.sum() {
            1..=SOURCE_BATCH_PATH_BYTES if is_plain => {
                LookupBehind::Wanted(paths.cloned().collect())
            }
            _ => LookupBehind::None,
        }
    }

    /// Send the lookup that is wanted behind the last creation.
    fn look_up_behind(&mut self) -> Result<()> {
        let LookupBehind::Wanted(paths) = &mut self.behind_creations else {
            return Ok(());
        };
        let paths = std::mem::take(paths);
        let reply = self.dst.send_pending(Request::StatMany {
            paths: paths.clone(),
            sources: None,
            follow: false,
        })?;
        let sent = self.dst.requests_sent();
        self.behind_creations = LookupBehind::Sent(paths, reply, sent);
        Ok(())
    }

    /// Take the reply to such a lookup, if it was sent.
    fn await_lookup_behind(&mut self) -> Result<()> {
        self.behind_creations = match std::mem::take(&mut self.behind_creations) {
            LookupBehind::Sent(paths, reply, sent) => {
                let found = looked_up(self.dst.take_reply(reply)?)?;
                anyhow::ensure!(found.len() == paths.len(), "destination stat count changed");
                LookupBehind::Found(paths.into_iter().zip(found).collect(), sent)
            }
            _ => LookupBehind::None,
        };
        Ok(())
    }

    /// What it found at these places, if it was about all of them and still counts.
    fn looked_up_behind(&mut self, places: &[&PathBytes]) -> Option<Vec<LookedUp>> {
        let LookupBehind::Found(found, sent) = std::mem::take(&mut self.behind_creations) else {
            return None;
        };
        if sent.is_none() || self.dst.requests_sent() != sent {
            return None;
        }
        // Those beneath a directory that could not be created are left out since.
        let mut found = found.into_iter();
        let stats: Vec<_> = places
            .iter()
            .map_while(|place| Some(found.find(|(path, _)| path == *place)?.1))
            .collect();
        if stats.len() != places.len() {
            return None;
        }
        self.progress
            .observe_destination_devices(stats.iter().filter_map(LookedUp::found));
        Some(stats)
    }

    /// Plan leaves whose directories exist, queuing their files as one
    /// burst, so that the workers waiting for work are woken once for all
    /// of them (`Sched::file_burst`). Planning a leaf waits on nothing but
    /// a few questions about ownership, which announce the queued files
    /// first (`announce_before_asking`); anything else that waits here must
    /// do the same.
    fn plan_leaves(
        &mut self,
        leaves: Vec<(MappedLeaf, LookedUp)>,
        dst_root: &[u8],
        leaf_ops: &mut LeafOps,
    ) -> Result<()> {
        let _burst = self.sched.file_burst();
        self.leaf_parents =
            self.group_question_parents(leaves.iter().map(|(leaf, destination)| {
                (
                    &leaf.e,
                    leaf.dst.as_slice(),
                    leaf.dst_rel(),
                    destination.found(),
                )
            }));
        let planned = leaves
            .into_iter()
            .try_for_each(|(leaf, entry)| self.plan_leaf(leaf, entry, dst_root, leaf_ops));
        self.leaf_parents = Vec::new();
        planned
    }

    /// The directories whose group planning `leaves` may ask a root
    /// receiver (`new_file_group_may_differ`) and has not read: those of the
    /// existing files the copy would write in place or link new names to,
    /// where it does not copy the group. Only a file the copy does not
    /// keep by its size and time is written in place (`plan_file`); one
    /// missed here is asked by itself.
    pub(super) fn group_question_parents<'l>(
        &self,
        leaves: impl Iterator<Item = (&'l Entry, &'l [u8], &'l [u8], Option<&'l Entry>)>,
    ) -> Vec<PathBytes> {
        let opts = self.opts;
        if !(opts.inplace_update || opts.hardlinks) || self.receiver_uid.is_some_and(|uid| uid != 0)
        {
            return Vec::new();
        }
        let mut parents: Vec<PathBytes> = Vec::new();
        for (entry, dst, rel, destination) in leaves {
            let Some(destination) = destination.filter(|d| d.kind == Kind::File) else {
                continue;
            };
            let asks = entry.kind == Kind::File
                && opts.flags_for(rel) & flags::GROUP == 0
                && ((opts.hardlinks && entry.nlink > 1)
                    || (opts.inplace_update
                        && !(opts.keeps_matching_file(rel)
                            && opts.metadata_matches(rel, entry, destination))));
            let Some(parent) = super::directory_stream::parent_of(dst).filter(|_| asks) else {
                continue;
            };
            // A directory's files are planned together.
            if parents.last().is_none_or(|last| last != parent)
                && !self.parent_groups.contains_key(parent)
            {
                parents.push(parent.to_vec());
            }
        }
        parents
    }

    /// Decide what one mapped leaf needs, given what its destination holds.
    fn plan_leaf(
        &mut self,
        p: MappedLeaf,
        found: LookedUp,
        dst_root: &[u8],
        leaf_ops: &mut LeafOps,
    ) -> Result<()> {
        let opts = self.opts;
        // A preview reported this entry's directory as not inspected.
        if opts.dry_run && Self::under_any(&self.blocked_directory_paths, &p.dst, dst_root) {
            return Ok(());
        }
        let dst_entry = match found {
            LookedUp::Found(entry) => Some(entry),
            LookedUp::Absent => None,
            // It can be newer, or the same.
            LookedUp::Unread(error) => {
                self.fail_unread_destination(&p.dst, p.dst_rel(), p.e.kind, &error);
                return Ok(());
            }
        };
        let target_condition = self.exact_condition_for(&p.dst);
        let target_condition_holds = match (target_condition, &dst_entry) {
            (TargetCondition::Any, _) | (TargetCondition::Absent, None) => true,
            (TargetCondition::Absent, Some(_)) => false,
            (TargetCondition::Matches { dev, ino }, Some(entry)) => {
                entry.dev == dev && entry.ino == ino
            }
            (TargetCondition::Matches { .. }, None) => false,
            (
                TargetCondition::MatchesFingerprint {
                    dev,
                    ino,
                    ctime,
                    ctime_nsec,
                },
                Some(entry),
            ) => {
                entry.dev == dev
                    && entry.ino == ino
                    && entry.ctime == ctime
                    && entry.ctime_nsec == ctime_nsec
            }
            (TargetCondition::MatchesFingerprint { .. }, None) => false,
        };
        if !target_condition_holds {
            self.report_collision(&format!(
                "syq: target {} changed after the placement precondition was checked",
                display(&p.dst)
            ));
            return Ok(());
        }
        if (opts.existing || opts.ignore_existing) && self.under_missing_dir(&p.dst, dst_root) {
            // Below a directory we won't create: nothing to do, even if the
            // destination has something reachable there through a symlink.
            self.progress.files_excluded.fetch_add(1, Relaxed);
            return Ok(());
        }
        if opts.expressions.update.is_some() {
            let source = crate::expression::file_from_entry(&p.e);
            let destination = dst_entry
                .as_ref()
                .map(crate::expression::file_from_entry)
                .unwrap_or_default();
            if !opts
                .expressions
                .permits(
                    &source,
                    crate::expression::source_path(&p.root.name, p.src_relative()),
                    &destination,
                    crate::expression::source_path(&p.dst, p.dst_rel()),
                )
                .with_context(|| format!("entry {}", p.relative_name()))?
            {
                self.progress.files_excluded.fetch_add(1, Relaxed);
                self.progress.filtered.fetch_add(1, Relaxed);
                if opts.verbose > 0 {
                    self.progress
                        .println(&format!("skip {} (--copy-if)", opts.display_target(&p.dst)));
                }
                return Ok(());
            }
        }
        match p.e.kind {
            Kind::File => self.plan_file(p, dst_entry, target_condition, leaf_ops),
            Kind::Symlink | Kind::Fifo | Kind::Socket | Kind::CharDev | Kind::BlockDev => {
                self.plan_link_or_special(p.into_planned(), dst_entry, leaf_ops)
            }
            Kind::Dir | Kind::Other => unreachable!("handled in the mapping loop"),
        }
        Ok(())
    }

    /// Leave out a source that is what was `found` at its destination
    /// (`Opts::is_itself`). A move that leaves anything out removes nothing.
    fn skip_itself(&self, rel: &str, source: &Entry, found: &Entry) {
        if !self.opts.quiet {
            let same = (found.dev, found.ino) == (source.dev, source.ino);
            let are = if self.opts.same_host && same {
                "are"
            } else {
                "look like"
            };
            let what = match source.kind {
                Kind::File => "file",
                Kind::Dir => "directory",
                Kind::Symlink => "symlink",
                _ => "special file",
            };
            self.progress.eprintln(&format!(
                "skipping {rel}: source and destination {are} the same {what}"
            ));
        }
        self.progress.files_excluded.fetch_add(1, Relaxed);
    }

    /// Decide what a mapped regular file needs: a skip, a metadata fix, a
    /// dry-run trace or a transfer.
    fn plan_file(
        &mut self,
        leaf: MappedLeaf,
        dst_entry: Option<Entry>,
        target_condition: TargetCondition,
        leaf_ops: &mut LeafOps,
    ) {
        let opts = self.opts;
        let dst_path = &leaf.dst;
        let dst_rel = leaf.dst_rel();
        let e = &leaf.e;
        // Never copy a file onto itself (same path, hardlink, or a
        // symlinked alias) — with --inplace that would truncate the
        // source. Only possible when both ends are the same machine, or
        // share their storage, which only matters to a move.
        // This is also what settles a contested claim: two sources
        // may map onto one destination file only if one of them
        // *is* that file (so nothing is actually written twice).
        let same_file = dst_entry.as_ref().filter(|d| opts.is_itself(e, d));
        if same_file.is_some() && opts.if_exists == Some(crate::cli::IfExists::Error) {
            self.existing_conflict(dst_path, dst_rel, "destination already exists");
            return;
        }
        if let Some(found) = same_file {
            self.skip_itself(&leaf.relative_name(), e, found);
            // --remove-source-files keeps the file and reports it, as it
            // does a file reached through another machine.
            if opts.source_removals.is_some() {
                opts.settled_source_file(&leaf.src(), &leaf.source(), e, dst_entry.as_ref());
            }
            if self.track_claims && !leaf.contested {
                // Nothing will be written here; let another source have it.
                self.dst_seen.store(leaf.dst, Claim::Weak);
            }
            return;
        }
        if leaf.contested {
            let rel = leaf.relative_name();
            self.report_collision(&format!(
                "syq: {rel}: two sources map to the same destination {} — refusing to clobber it",
                display(dst_path)
            ));
            return;
        }
        if opts.max_size.is_some_and(|m| e.size > m)
            || opts.min_size.is_some_and(|m| e.size < m)
            || self.skip_existing(&dst_entry)
        {
            if opts.ignore_existing && dst_entry.is_some() {
                self.note_kept(dst_path, "destination exists");
            }
            self.progress.files_excluded.fetch_add(1, Relaxed);
            return;
        }
        if self.refuse_directory_target(dst_path, dst_rel, e.kind, dst_entry.as_ref()) {
            return;
        }
        if opts.if_exists == Some(crate::cli::IfExists::Error) && dst_entry.is_some() {
            self.existing_conflict(dst_path, dst_rel, "destination already exists");
            return;
        }
        if opts.if_exists == Some(crate::cli::IfExists::ErrorIfDifferent)
            && dst_entry
                .as_ref()
                .is_some_and(|d| d.kind != Kind::File || d.size != e.size)
        {
            if dst_entry.as_ref().is_some_and(|d| d.kind == Kind::File) {
                self.report_existing_conflict(dst_rel, &opts.file_difference_message(dst_path));
            } else {
                self.existing_conflict(dst_path, dst_rel, "destination contents differ");
            }
            return;
        }
        let same = dst_entry
            .as_ref()
            .is_some_and(|d| opts.metadata_matches(dst_rel, e, d));
        let dst_newer = opts.update
            && dst_entry.as_ref().is_some_and(|d| {
                (d.kind == Kind::File || opts.if_exists.is_some())
                    && (d.mtime, d.mtime_nsec) > (e.mtime, e.mtime_nsec)
            });
        if dst_newer {
            self.note_kept(dst_path, "destination is newer");
            self.progress.files_excluded.fetch_add(1, Relaxed);
            return;
        }
        if opts.hardlinks && e.nlink > 1 {
            self.plan_hardlinked_file(leaf.into_planned(), dst_entry, target_condition);
            return;
        }
        // Content is up to date, but its metadata differs, and the receiver
        // cannot change it in place: the file is replaced as a changed file
        // is (`must_replace`).
        let quick = same && opts.keeps_matching_file(dst_rel);
        let changes = dst_entry.as_ref().filter(|_| quick);
        let changes = changes.and_then(|d| {
            let changes = opts.file_metadata_changes(dst_rel, e, d)?;
            let kept = !opts.dry_run && !changes.other && opts.receiver_keeps(changes.flags, e, d);
            Some((changes, kept, d))
        });
        let replace = changes
            .as_ref()
            .is_some_and(|(_, kept, d)| !kept && self.must_replace((dst_path, dst_rel), e, d));
        if quick && !replace {
            // Content is up to date, but still reconcile metadata
            // (mode/owner/group) the way rsync does — a skipped file
            // shouldn't keep stale permissions.
            if let Some(d) = &dst_entry {
                if let Some((changes, kept, _)) = changes {
                    self.progress.files_unchanged.fetch_add(1, Relaxed);
                    self.progress.bytes_unchanged.fetch_add(e.size, Relaxed);
                    self.progress.add_unchanged_file_bytes(e.size);
                    if opts.dry_run {
                        let report = changes.preview(opts);
                        report.count(self.progress);
                        self.emit_metadata_trace("transfer_file", dst_rel, "file", report);
                        if opts.itemize {
                            self.progress.println(&opts.itemized(
                                Update::Attributes,
                                e,
                                Some(d),
                                dst_rel,
                                false,
                            ));
                        } else if opts.verbose > 0 {
                            self.progress.println(&report.line(
                                &opts.display_target(dst_path),
                                "file",
                                opts,
                            ));
                        }
                        return;
                    }
                    if kept {
                        self.report_kept_owner(changes.flags, e, d, (dst_path, dst_rel));
                        opts.settled_source_file(&leaf.src(), &leaf.source(), e, Some(d));
                        return;
                    }
                    leaf_ops.meta_fixes.push(MetaFix {
                        op: Op::SetFileMetaIfSame {
                            path: dst_path.clone(),
                            condition: match target_condition {
                                TargetCondition::Any => target_identity(d),
                                condition => condition,
                            },
                            meta: opts.metadata_for(dst_rel, e),
                            flags: changes.flags | opts.ownership_flags(dst_rel),
                        },
                        dst_rel: dst_rel.to_vec(),
                        kind: DeclaredKind::File,
                        // Replaced instead if the receiver will not change it
                        // in place.
                        replacement: Some(Box::new(Replacement {
                            inode_changed: changes.other,
                            dst_rel: dst_rel.to_vec(),
                            source: (leaf.src(), leaf.source()),
                            dst: leaf.dst,
                            entry: leaf.e,
                            destination: d.clone(),
                        })),
                    });
                    return;
                }
            }
            self.progress.files_unchanged.fetch_add(1, Relaxed);
            self.progress.bytes_unchanged.fetch_add(e.size, Relaxed);
            self.progress.add_unchanged_file_bytes(e.size);
            if opts.verbose > 0 && !opts.rsync_creation && !opts.dry_run {
                self.progress.println(&format!(
                    "skip {} ({})",
                    opts.display_target(dst_path),
                    opts.quick_match_reason()
                ));
            }
            if opts.source_removals.is_some() {
                opts.settled_source_file(&leaf.src(), &leaf.source(), e, dst_entry.as_ref());
            }
        } else if opts.dry_run
            && opts.previews_by_comparing()
            && dst_entry
                .as_ref()
                .is_some_and(|d| d.kind == Kind::File && d.size == e.size)
        {
            // Equal-size files need a real comparison, as the copy would make
            // one. Hash them through the workers so large trees do not
            // serialize all reads in the planner.
            self.enqueue(leaf.into_planned(), dst_entry);
        } else if opts.dry_run {
            self.preview_changed_file((dst_path, dst_rel), e, dst_entry.as_ref(), replace);
        } else {
            if opts.changes_directory_certainly(e, dst_entry.as_ref()) {
                self.note_directory_change(dst_path, true);
            }
            self.enqueue(leaf.into_planned(), dst_entry);
        }
    }

    /// A dry run's account of a regular file the copy would write: it is
    /// missing, of another kind, or not known to match, or `replace` says it
    /// matches but would be replaced (`must_replace`).
    pub(super) fn preview_changed_file(
        &mut self,
        (dst_path, dst_rel): (&[u8], &[u8]),
        e: &Entry,
        dst_entry: Option<&Entry>,
        replace: bool,
    ) {
        let opts = self.opts;
        self.note_directory_change(dst_path, true);
        self.progress.files_total.fetch_add(1, Relaxed);
        self.progress.bytes_total.fetch_add(e.size, Relaxed);
        self.progress.add_files(1);
        // Dry aggregates mean planned work, bytes included —
        // files_done already moves here, so bytes_done must
        // too or the terminal record contradicts its traces.
        self.progress.bytes_done.fetch_add(e.size, Relaxed);
        if dst_entry.is_some_and(|d| d.kind != Kind::File) {
            self.dry_run_changes.type_replacements += 1;
        }
        let refused = self.update_refusal_for((dst_path, dst_rel), e, dst_entry, replace, None);
        if let Some(reason) = refused {
            self.progress.in_place_refusals.add(reason);
        }
        self.emit_trace(
            "transfer_file",
            dst_rel,
            "file",
            Some(e.size),
            match dst_entry {
                None => "destination_missing",
                Some(d) if d.kind != Kind::File => "type_differs",
                Some(d) if d.size != e.size => "content_differs",
                Some(_) => "metadata_differs",
            },
        );
        if opts.itemize {
            let contents_differ = opts.checksum
                && dst_entry.is_some_and(|d| d.kind == Kind::File && d.size != e.size);
            self.progress.println(&opts.itemized(
                Update::Transfer,
                e,
                dst_entry,
                dst_rel,
                contents_differ,
            ));
        } else if opts.verbose > 0 {
            let shown = opts.display_target(dst_path);
            let action = match dst_entry {
                _ if replace => format!(
                    "replace file {shown} (requested file metadata differs, and it cannot be changed in place)"
                ),
                None => format!("create file {shown} (destination missing)"),
                Some(d) if d.kind != Kind::File => format!(
                    "replace with file {shown} (destination is {})",
                    kind_label(d.kind)
                ),
                Some(d) if d.size != e.size => {
                    format!("update file {shown} (size differs)")
                }
                Some(_) if opts.checksum => {
                    format!("update file {shown} (content comparison requested)")
                }
                Some(d) if opts.hash_or_copy && opts.metadata_matches(dst_rel, e, d) => {
                    format!("update file {shown} (size and time not trusted)")
                }
                Some(d)
                    if opts.flags & flags::TIMES != 0
                        && (d.mtime, d.mtime_nsec) != (e.mtime, e.mtime_nsec) =>
                {
                    format!("update file {shown} (modification time differs)")
                }
                Some(_) => {
                    format!("update file {shown} (content quick check unavailable)")
                }
            };
            self.progress.println(&action);
        }
    }

    /// Report an entry whose owner or group differs from the source's and stays, as the
    /// receiver can change neither (`Opts::receiver_keeps`).
    fn report_kept_owner(
        &self,
        kept: u8,
        source: &Entry,
        found: &Entry,
        (path, rel): (&[u8], &[u8]),
    ) {
        let outcome = MetadataOutcome { changed: 0, kept };
        let report = MetadataReport::confirmed(outcome, false);
        report.settled(self.opts, self.progress, || self.opts.display_target(path));
        if self.opts.itemize {
            let update = Update::Attributes;
            let line = self.opts.itemized(update, source, Some(found), rel, false);
            self.progress.println(&line);
        }
    }

    /// An existing link or special entry needs no content copy, but an explicit
    /// metadata request still applies. A symlink can keep its identity for
    /// an access-time repair or an ownership change the receiver cannot make.
    fn plan_explicit_leaf_metadata(
        &mut self,
        path: &PathBytes,
        rel: &[u8],
        source: &Entry,
        destination: &Entry,
        ops: &mut LeafOps,
    ) {
        let requested = self.opts.mapping_metadata.get(rel);
        let mut flags = self.opts.matching_flags_for(rel);
        // Where the destination leaves symlink times alone, as rsync does
        // when it cannot set them, they are not compared either, so that a
        // rerun finds nothing to change.
        let link_times = source.kind != Kind::Symlink || self.opts.symlink_times();
        if !link_times {
            flags &= !flags::TIMES;
        }
        if flags == 0 && source.inode_metadata.is_none() {
            return;
        }
        let symlink = source.kind == Kind::Symlink;
        let mut meta = self.opts.metadata_for(rel, source);
        let current = destination.meta();
        // Explicit nanoseconds must be attempted even if preservation's quick
        // comparison would tolerate truncation by the destination filesystem.
        let time_differs = flags & flags::TIMES != 0
            && if requested.is_some_and(|r| r.mtime.is_some()) {
                (meta.mtime, meta.mtime_nsec) != (current.mtime, current.mtime_nsec)
            } else {
                metadata_mtime_differs(&meta, &current, self.opts.two_second_mtimes())
            };
        // The receiver compares exact times. A group or access-time request
        // must not turn tolerated truncation into a reason to replace a link.
        if symlink && !time_differs && flags & flags::TIMES != 0 {
            (meta.mtime, meta.mtime_nsec) = (current.mtime, current.mtime_nsec);
        }
        // Comparing a symlink target can change its access time after the
        // destination stat. Even matching captured times need restoration.
        let restore_link_atime =
            symlink && link_times && self.opts.inode_preservation.atimes && !self.opts.dry_run;
        let atime_differs = link_times
            && meta
                .inode_metadata
                .as_ref()
                .and_then(|m| m.atime)
                .is_some_and(|atime| {
                    Some(atime) != current.inode_metadata.as_ref().and_then(|m| m.atime)
                });
        let other = time_differs
            || (flags & flags::MODE != 0 && meta.mode & 0o7777 != current.mode & 0o7777)
            || meta
                .inode_metadata
                .as_ref()
                .is_some_and(|m| m.differs_besides_atime(current.inode_metadata.as_deref()));
        let ownership = meta.ownership_changes(flags, current.uid, current.gid);
        let differs = other || atime_differs || ownership != 0;
        if !differs && !restore_link_atime {
            return;
        }
        let only_owner = symlink && !other && !atime_differs && !restore_link_atime;
        if only_owner
            && !self.opts.dry_run
            && self.opts.receiver_keeps(ownership, source, destination)
        {
            self.report_kept_owner(ownership, source, destination, (path, rel));
            return;
        }
        // A best-effort group requires confirmation from the staged link.
        // Preview it as conditional, like other ownership changes. An owner
        // request made as root and explicit mapping fields must succeed.
        if symlink
            && self.opts.dry_run
            && !other
            && ownership & (flags::REQUIRE_OWNER | flags::REQUIRE_GROUP) == 0
            && !(ownership & flags::OWNER != 0
                && !self.opts.dst_remote
                && crate::fsops::is_superuser())
        {
            let report = MetadataChanges {
                flags: ownership,
                other: atime_differs,
            }
            .preview(self.opts);
            report.count(self.progress);
            self.emit_metadata_trace("create_symlink", rel, "symlink", report);
            if self.opts.itemize {
                self.progress.println(&self.opts.itemized(
                    Update::Attributes,
                    source,
                    Some(destination),
                    rel,
                    false,
                ));
            } else if self.opts.verbose > 0 {
                self.progress.println(&report.line(
                    &self.opts.display_target(path),
                    "symlink",
                    self.opts,
                ));
            }
            return;
        }
        self.note_directory_change(path, true);
        if self.opts.dry_run {
            if symlink {
                self.dry_run_changes.symlinks += 1;
            } else {
                self.dry_run_changes.specials += 1;
            }
            self.emit_trace(
                if symlink {
                    "create_symlink"
                } else {
                    "create_special"
                },
                rel,
                if symlink { "symlink" } else { "special" },
                None,
                "metadata_differs",
            );
            if self.opts.itemize {
                self.progress.println(&self.opts.itemized(
                    Update::Local,
                    source,
                    Some(destination),
                    rel,
                    false,
                ));
            } else if self.opts.verbose > 0 {
                self.progress.println(&format!(
                    "replace {} {} (requested metadata differs)",
                    kind_label(source.kind),
                    self.opts.display_target(path)
                ));
            }
            return;
        }
        let shown = display(path);
        let itemized = (self.opts.itemize && differs).then(|| {
            self.opts
                .itemized(Update::Local, source, Some(destination), rel, false)
        });
        ops.names.push(QueuedLeafOp {
            itemized,
            kept_itemized: (symlink && self.opts.itemize && differs).then(|| {
                self.opts
                    .itemized(Update::Attributes, source, Some(destination), rel, false)
            }),
            atime_differs,
            dst_rel: rel.to_vec(),
            action: if symlink {
                "create_symlink"
            } else {
                "create_special"
            },
            kind: if symlink { "symlink" } else { "special" },
            name: format!("{shown} (metadata)"),
        });
        // The receiver leaves an entry that already holds this metadata as
        // it is, as when only a link's access time needed restoring and it
        // did not change.
        let condition = target_identity(destination);
        ops.ops.push(if symlink {
            Op::Symlink {
                path: path.clone(),
                target: source.link.clone().unwrap_or_default(),
                condition,
                meta,
                flags,
            }
        } else {
            Op::Mknod {
                path: path.clone(),
                mode: source.mode,
                rdev: source.rdev,
                condition,
                meta,
                flags,
            }
        });
    }

    /// Queue the creation or replacement of a mapped symlink or special file
    /// unless the destination already matches.
    fn plan_link_or_special(
        &mut self,
        leaf: Planned,
        dst_entry: Option<Entry>,
        leaf_ops: &mut LeafOps,
    ) {
        let opts = self.opts;
        let Planned {
            src,
            dst: dst_path,
            dst_rel,
            e,
            ..
        } = leaf;
        let symlink = e.kind == Kind::Symlink;
        let (action, kind) = if symlink {
            ("create_symlink", "symlink")
        } else {
            ("create_special", "special")
        };
        let itself = |found: &&Entry| {
            opts.moving && (opts.is_itself(&e, found) || opts.is_itself_relinked(&e, found))
        };
        if let Some(found) = dst_entry.as_ref().filter(itself) {
            self.skip_itself(&relative_name(&src, &dst_rel), &e, found);
            return;
        }
        if self.skip_existing(&dst_entry) {
            if dst_entry.is_some() {
                self.note_kept(&dst_path, "destination exists");
            }
            self.progress.files_excluded.fetch_add(1, Relaxed);
            return;
        }
        if self.refuse_directory_target(&dst_path, &dst_rel, e.kind, dst_entry.as_ref()) {
            return;
        }
        if opts.if_exists == Some(crate::cli::IfExists::UpdateIfOlder)
            && dst_entry
                .as_ref()
                .is_some_and(|d| (d.mtime, d.mtime_nsec) > (e.mtime, e.mtime_nsec))
        {
            self.note_kept(&dst_path, "destination is newer");
            self.progress.files_excluded.fetch_add(1, Relaxed);
            return;
        }
        // A special file has no target, so this is empty for one.
        let target = e.link.clone().unwrap_or_default();
        let same = dst_entry.as_ref().is_some_and(|d| {
            d.kind == e.kind
                && if symlink {
                    d.link.as_deref() == Some(&target[..])
                } else {
                    d.rdev == e.rdev
                }
        });
        if dst_entry.is_some()
            && (opts.if_exists == Some(crate::cli::IfExists::Error)
                || (!same && opts.if_exists == Some(crate::cli::IfExists::ErrorIfDifferent)))
        {
            self.existing_conflict(
                &dst_path,
                &dst_rel,
                if same {
                    "destination already exists"
                } else {
                    "destination contents differ"
                },
            );
            return;
        }
        if same {
            self.plan_explicit_leaf_metadata(
                &dst_path,
                &dst_rel,
                &e,
                dst_entry.as_ref().unwrap(),
                leaf_ops,
            );
            return;
        }
        // How messages show the entry after its path: a symlink's target.
        let arrow = || {
            if symlink {
                format!(" -> {}", display(&target))
            } else {
                String::new()
            }
        };
        self.note_directory_change(&dst_path, true);
        if opts.dry_run {
            if symlink {
                self.dry_run_changes.symlinks += 1;
            } else {
                self.dry_run_changes.specials += 1;
            }
            if dst_entry.as_ref().is_some_and(|d| d.kind != e.kind) {
                self.dry_run_changes.type_replacements += 1;
            }
            self.emit_trace(
                action,
                &dst_rel,
                kind,
                None,
                match &dst_entry {
                    None => "destination_missing",
                    Some(d) if d.kind != e.kind => "type_differs",
                    Some(_) => "content_differs",
                },
            );
            if opts.itemize {
                self.progress.println(&opts.itemized(
                    Update::Local,
                    &e,
                    dst_entry.as_ref(),
                    &dst_rel,
                    false,
                ));
            } else if opts.verbose > 0 {
                let shown = opts.display_target(&dst_path);
                let label = kind_label(e.kind);
                let arrow = arrow();
                let action = match &dst_entry {
                    None => format!("create {label} {shown}{arrow} (destination missing)"),
                    Some(d) if d.kind != e.kind => format!(
                        "replace with {label} {shown}{arrow} (destination is {})",
                        kind_label(d.kind)
                    ),
                    Some(_) => format!(
                        "update {label} {shown}{arrow} ({})",
                        if symlink {
                            "target differs"
                        } else {
                            "device identity differs"
                        }
                    ),
                };
                self.progress.println(&action);
            }
            return;
        }
        leaf_ops.names.push(QueuedLeafOp {
            dst_rel: dst_rel.clone(),
            action,
            kind,
            name: if opts.verbose > 0 && !opts.rsync_creation {
                format!("{}{}", opts.display_target(&dst_path), arrow())
            } else if symlink {
                relative_name(&src, &dst_rel) + &arrow()
            } else {
                relative_name(&src, &dst_rel)
            },
            kept_itemized: None,
            atime_differs: false,
            itemized: opts
                .itemize
                .then(|| opts.itemized(Update::Local, &e, dst_entry.as_ref(), &dst_rel, false)),
        });
        let condition = self.leaf_condition_for(&dst_path, dst_entry.as_ref());
        let meta = opts.metadata_for(&dst_rel, &e);
        let flags = opts.flags_for(&dst_rel);
        // The entry gets its metadata before it is published.
        leaf_ops.ops.push(if symlink {
            Op::Symlink {
                path: dst_path.clone(),
                target,
                condition,
                meta,
                flags: flags & !flags::MODE,
            }
        } else {
            // Without a mode to apply, the node takes the source's
            // permission bits as creating it limits them, and none of its
            // special bits.
            Op::Mknod {
                path: dst_path.clone(),
                mode: if flags & flags::MODE == 0 {
                    e.mode & !0o7000
                } else {
                    e.mode
                },
                rdev: e.rdev,
                condition,
                meta,
                flags,
            }
        });
    }

    /// Decide from its stat what happens to each mapped directory, and keep
    /// the ones to create or update.
    fn filter_dirs(
        &mut self,
        dirs: Vec<(PathBytes, PathBytes, Entry)>,
        stats: Vec<LookedUp>,
        dst_root: &[u8],
    ) -> Result<Vec<PlannedDir>> {
        let opts = self.opts;
        let mut planned: Vec<PlannedDir> = Vec::new();
        for ((p, dst_rel, e), st) in dirs.into_iter().zip(stats) {
            if self.under_blocked_directory(&p) {
                continue;
            }
            let st = match st {
                LookedUp::Found(entry) => Some(entry),
                LookedUp::Absent => None,
                // Nothing in it is looked at, either.
                LookedUp::Unread(error) => {
                    self.fail_unread_destination(&p, &dst_rel, Kind::Dir, &error);
                    self.blocked_directory_paths.insert(p);
                    continue;
                }
            };
            let is_dir = matches!(st, Some(ref d) if d.kind == Kind::Dir);

            // --existing creates nothing. A non-directory at the path (a
            // file, a symlink even to a directory — in-tree symlinks are
            // never traversed) counts as missing: we won't
            // replace it and won't write through it, and since entries
            // come parent-first, everything below is skipped too.
            // --ignore-existing never touches what exists either: an
            // existing non-directory where a directory maps stays, and the
            // mapped directory with its whole subtree is skipped, visibly
            // (rsync would unlink the file; see docs/rsync-compat.md).
            let conflict = opts.ignore_existing && !is_dir && st.is_some();
            if conflict
                || (opts.existing && !is_dir)
                || ((opts.existing || opts.ignore_existing) && self.under_missing_dir(&p, dst_root))
            {
                if conflict && !opts.quiet {
                    self.progress.eprintln(&format!(
                        "syq: keeping existing {}; skipping the directory mapped onto it",
                        display(&p)
                    ));
                }
                self.missing_dirs.insert(p);
                continue;
            }
            if st.as_ref().is_some_and(|d| d.kind != Kind::Dir) {
                self.fail_directory_type_change(&p, &dst_rel, Kind::Dir);
                self.blocked_directory_paths.insert(p);
                continue;
            }
            // Removing a child changes its parent's mtime. Use the pre-prune
            // time for both --copy-if and metadata repair on that same directory.
            let mut st = st;
            if !self.deletes.original_times.is_empty() {
                if let (Some(d), Some(original)) = (&mut st, self.deletes.original_times.get(&p)) {
                    if (d.dev, d.ino) == (original.dev, original.ino) {
                        (d.mtime, d.mtime_nsec) = original.mtime;
                    }
                }
            }
            if opts.expressions.update.is_some() && !self.implicit_dirs.contains(&p) {
                let source = crate::expression::file_from_entry(&e);
                let destination = st
                    .as_ref()
                    .map(crate::expression::file_from_entry)
                    .unwrap_or_default();
                let source_path = self
                    .directory_expression_sources
                    .get(&p)
                    .map(Vec::as_slice)
                    .unwrap_or(&e.path);
                if !opts
                    .expressions
                    .permits(
                        &source,
                        source_path,
                        &destination,
                        crate::expression::source_path(&p, &dst_rel),
                    )
                    .with_context(|| format!("directory {}", display(&p)))?
                {
                    self.unselected_dirs.insert(p.clone());
                }
            }
            planned.push((p, dst_rel, e, st));
        }
        Ok(planned)
    }

    /// The mode a directory's final metadata gives it, when that sets one.
    fn final_directory_mode(&self, dst_rel: &[u8], entry: &Entry) -> u32 {
        self.opts
            .mapping_metadata
            .get(dst_rel)
            .and_then(|metadata| metadata.mode)
            .unwrap_or(entry.mode)
            & 0o7777
    }

    /// The mode a new directory is created with. With its mode pending it
    /// gets its final bits, which grant no one more than the finished copy;
    /// its owner and group follow before anything is published into it (see
    /// `early_directory_metadata`). While an ACL is pending it is private
    /// instead, since entries inherited from a default ACL could reach its
    /// contents. Containers and implicit parents receive no later metadata,
    /// so their creation mode is final. Without a mode to apply, a directory
    /// takes the source's permission bits as creating it limits them, with
    /// owner access until it is filled (see `defer_directory_metadata`).
    fn new_directory_mode(&self, path: &[u8], dst_rel: &[u8], entry: &Entry) -> u32 {
        let flags = self.opts.flags_for(dst_rel);
        if self.unselected_dirs.contains(path) {
            0o777
        } else if self.implicit_dirs.contains(path) {
            entry.mode
        } else if crate::fsops::has_acl(entry.inode_metadata.as_deref()) {
            0o700
        } else if flags & flags::MODE != 0 {
            self.final_directory_mode(dst_rel, entry)
        } else {
            entry.mode & 0o777
        }
    }

    /// Metadata for this batch's directories as soon as they exist, before
    /// anything is created inside them, as rsync does.
    ///
    /// An existing directory that allows more than its final mode is
    /// narrowed to it, retaining its existing owner access, and takes
    /// its final group and owner, unless the receiver cannot set that group
    /// (`Opts::receiver_keeps`); nothing is widened early. A new directory
    /// takes its final group and owner in the request that creates it. Its
    /// receiver creates it private when its starting group may differ, then
    /// gives it its creation mode; otherwise its creation mode is already no
    /// wider than final. A private destination root takes its final group,
    /// owner and mode, with owner access, unless its ACL is still pending.
    /// The rest of the final metadata follows at the end, which also reports
    /// any failure here.
    fn early_directory_metadata(&mut self, planned: &[PlannedDir]) -> Result<EarlyMetadata> {
        let opts = self.opts;
        let mut early = EarlyMetadata::default();
        for (path, dst_rel, entry, destination) in planned {
            // An unselected private root takes no source metadata, so it
            // has nothing to protect: give it its default mode right away.
            if self.unselected_dirs.contains(path)
                && path == &self.dst_root
                && self.private_root.is_some()
                && self.created_dirs.contains(path)
            {
                early.root_default = self
                    .private_root
                    .filter(|_| destination.as_ref().is_some_and(|d| d.kind == Kind::Dir));
                continue;
            }
            if self.implicit_dirs.contains(path) || self.unselected_dirs.contains(path) {
                continue;
            }
            let existing = match destination {
                Some(d) if d.kind == Kind::Dir => Some(d),
                Some(_) => continue,
                None => None,
            };
            let created = existing.is_none() || self.created_dirs.contains(path);
            if !created && opts.preserve_existing_directory_metadata {
                continue;
            }
            let flags = if created {
                opts.flags_for(dst_rel)
            } else {
                opts.matching_flags_for(dst_rel)
            };
            let meta = opts.metadata_for(dst_rel, entry);
            if !created && opts.done_ahead.has_given(path, &meta, flags) {
                continue;
            }
            let mut early_flags = crate::fsops::ahead::early_ownership(&meta, flags, existing);
            let found = existing.filter(|_| !created && early_flags != 0);
            if found.is_some_and(|d| opts.receiver_keeps(early_flags, entry, d)) {
                early_flags = 0;
            }
            let private_root = created && path == &self.dst_root && self.private_root.is_some();
            let acl = crate::fsops::has_acl(entry.inode_metadata.as_deref());
            let mut mode = 0;
            if let Some(d) = existing {
                let current = d.mode & 0o7777;
                if private_root {
                    if acl {
                        // It waits privately for its ACL.
                    } else if flags & flags::MODE != 0 {
                        let last = self.final_directory_mode(dst_rel, entry);
                        mode = crate::fsops::ahead::private_root_mode(last, d);
                        early_flags |= flags::MODE;
                    } else if flags & flags::GROUP != 0 {
                        // After its group change it is open, with owner
                        // access, as creating it would have left it: from its
                        // source for `syq rsync`, which narrows it at the
                        // end, and as `mkdir` would for native cp.
                        early.root_default = if opts.rsync_creation {
                            Some((entry.mode & 0o777) | 0o700)
                        } else {
                            self.private_root
                        };
                    }
                } else if flags & flags::MODE != 0 {
                    let wanted = if created && acl {
                        0o700
                    } else {
                        self.final_directory_mode(dst_rel, entry)
                    };
                    if current & 0o077 & !wanted != 0 {
                        // Existing owner access is widened only through the
                        // explicit preparation phase, which records restoration.
                        mode = (current & 0o7700) | (current & wanted & 0o077);
                        early_flags |= flags::MODE;
                    }
                }
            }
            if early_flags == 0 {
                continue;
            }
            let mut op =
                crate::fsops::ahead::early_change(path.clone(), mode, &meta, early_flags, existing);
            if let (Op::SetMeta { condition, .. }, None) = (&mut op, existing) {
                *condition = self.metadata_condition_for(path);
            }
            // A private root changes group only after this batch's
            // subdirectories have inherited its starting group, as they would
            // have from a root created with its default mode.
            if existing.is_some() && !private_root {
                early.existing.push(op);
            } else {
                early.created.push(op);
            }
        }
        Ok(early)
    }

    /// Treat the destination root as an existing directory after its
    /// creation found another process had created it since it was found
    /// missing: it gets no new root's metadata, what it holds is looked up
    /// before anything is written, and it is widened for its owner as any
    /// existing directory is.
    pub(super) fn adopt_existing_root(&mut self, root: &[u8], selection: &DirectoryAnchor) {
        self.created_dirs.remove(&self.dst_root);
        self.itemize_new_root = false;
        self.private_root = None;
        self.destination_root_known_missing = false;
        self.destination_children_known_missing = false;
        // The file system was looked up without it.
        self.numbered_device = None;
        // The root was missing, so the copy creates what goes into it.
        self.container_access =
            selected_container_access(self.widen_container, root, selection, 0o300);
    }

    /// Give a private destination root whose final metadata sets no mode the
    /// mode creating it from `proposed` would have given it, after its group
    /// change. The receiver chooses it, as for a directory created that way,
    /// keeping the setgid bit only if that change left it, so its
    /// subdirectories inherit what they would have.
    fn open_private_root(&mut self, proposed: u32) -> Result<()> {
        let root = self.dst_root.clone();
        let condition = self.metadata_condition_for(&root);
        self.apply(vec![Op::SetMeta {
            path: root,
            meta: Meta {
                mode: proposed,
                uid: 0,
                gid: 0,
                mtime: 0,
                mtime_nsec: 0,
                inode_metadata: None,
            },
            flags: flags::RECEIVER_MODE,
            condition,
            directory: true,
        }])?;
        Ok(())
    }

    /// Create missing directories. A failed placement-root condition prevents
    /// operations below it. Existing directory access is prepared separately.
    ///
    /// The new directories go in requests sent back to back
    /// (`directory_stream`), each with the early metadata of the
    /// directories it creates. A directory waits for an earlier request's
    /// reply only where the receiver needs it to (`DirectoryQueue`). On a
    /// network destination, where every creation waits on the network,
    /// requests start small and grow (`Pacing`), and a leaf of `leaves` is
    /// planned, its file handed to workers, once the request creating the
    /// nearest new directory above it has been answered: that directory, and
    /// so every one above it, then already has its creation mode, group and
    /// owner. Leaves below no new directory are planned first. A leaf
    /// directly in a directory whose early metadata goes with the last
    /// request, a private root, waits for everything else. Elsewhere requests
    /// are as large as their bytes allow, and the caller plans the leaves
    /// once every directory exists.
    fn create_directories(
        &mut self,
        planned: &[PlannedDir],
        dst_root: &[u8],
        leaves: Vec<(MappedLeaf, LookedUp)>,
        leaf_ops: &mut LeafOps,
        joined: bool,
    ) -> Result<bool> {
        let Some(NewDirectories {
            mkdirs,
            created_metadata,
            root_default,
        }) = self.prepare_new_directories(planned)?
        else {
            return Ok(false);
        };
        if root_default.is_none() && self.opts.done_ahead.has_made(&mkdirs, &created_metadata) {
            let targets = mkdir_targets(&mkdirs);
            self.record_new_directories(
                &targets,
                vec![None; targets.len()],
                dst_root,
                crate::results::ReceiverListing::Listed,
            )?;
            if !leaves.is_empty() {
                self.plan_leaves(leaves, dst_root, leaf_ops)?;
                (self.start_streaming)(None);
            }
            return Ok(!self.sched.is_aborted());
        }
        let index: std::collections::HashMap<&[u8], usize> = mkdirs
            .iter()
            .enumerate()
            .map(|(i, op)| (apply_path(op), i))
            .collect();
        let mut own_metadata: Vec<Vec<Op>> = (0..mkdirs.len()).map(|_| Vec::new()).collect();
        let mut last_metadata = Vec::new();
        for op in created_metadata {
            match index.get(apply_path(&op)) {
                Some(&i) => own_metadata[i].push(op),
                None => last_metadata.push(op),
            }
        }
        let mut held_directories: std::collections::HashSet<PathBytes> = last_metadata
            .iter()
            .map(|op| apply_path(op).to_vec())
            .collect();
        if root_default.is_some() {
            held_directories.insert(self.dst_root.clone());
            // The last request then follows the creations.
            self.behind_creations = LookupBehind::None;
        }
        let mut waiting: Vec<Vec<(MappedLeaf, LookedUp)>> =
            (0..mkdirs.len()).map(|_| Vec::new()).collect();
        let mut ready = Vec::new();
        let mut last = Vec::new();
        for leaf in leaves {
            match super::directory_stream::nearest_ancestor(&leaf.0.dst, &index) {
                Some(i) => waiting[i].push(leaf),
                None if super::directory_stream::parent_of(&leaf.0.dst)
                    .is_some_and(|parent| held_directories.contains(parent)) =>
                {
                    last.push(leaf)
                }
                None => ready.push(leaf),
            }
        }
        drop(index);
        // The files still to queue once their directories exist.
        let mut pending = super::directory_stream::Anticipated {
            trickling: !self.directory_pacing.link_bound(),
            ..Default::default()
        };
        for (leaf, _) in waiting.iter().flatten().chain(&last) {
            if leaf.e.kind == Kind::File {
                pending.add(leaf.e.size);
            }
        }
        if !ready.is_empty() {
            self.plan_leaves(ready, dst_root, leaf_ops)?;
            (self.start_streaming)((!mkdirs.is_empty()).then_some(pending));
        }
        let sizes: Vec<(usize, usize)> = mkdirs
            .iter()
            .zip(&own_metadata)
            .map(|(op, metadata)| {
                (
                    op.size_hint() + metadata.iter().map(Op::size_hint).sum::<usize>(),
                    crate::proto::failed_path_hint(apply_path(op))
                        + metadata.iter().map(failed_metadata_hint).sum::<usize>(),
                )
            })
            .collect();
        let queue = {
            let paths: Vec<&[u8]> = mkdirs.iter().map(apply_path).collect();
            // A restricted receiver keeping what exists (`--if-exists=keep`,
            // which signs the `Skip` existing-object policy) creates every
            // directory only where nothing is, and looks each one up first,
            // which fails while its new parent is in the same request.
            let all_no_replace =
                self.opts.restricted_receiver && self.opts.preserve_existing_directory_metadata;
            let no_replace: Vec<bool> = mkdirs
                .iter()
                .map(|op| all_no_replace || op_condition(op) != TargetCondition::Any)
                .collect();
            super::directory_stream::DirectoryQueue::new(&paths, &no_replace)
        };
        let source_starts = if joined {
            let below = |i: usize| destination_entry(apply_path(&mkdirs[i]), dst_root);
            let source = |i: usize| below(i).split(|&byte| byte == b'/').next();
            (1..mkdirs.len())
                .filter(|&i| source(i) != source(i - 1))
                .collect()
        } else {
            Vec::new()
        };
        let mut stream = DirectoryStream {
            queue,
            source_starts,
            mkdirs: mkdirs.into_iter().map(Some).collect(),
            own_metadata,
            last_metadata,
            sizes,
            in_flight: std::collections::VecDeque::new(),
            stopped: false,
            failed_guarded: Vec::new(),
            skipped: Vec::new(),
            held: false,
        };
        if stream.queue.is_empty() && !stream.last_metadata.is_empty() {
            // Nothing to create: a private root's metadata goes by itself.
            self.apply(std::mem::take(&mut stream.last_metadata))?;
        }
        if !stream.queue.is_empty() {
            // The creations make them stale, and their replies would take
            // the room the creations' replies need (`REQUESTS_IN_FLIGHT`).
            self.withdraw_early_lookups();
        }
        let outcome =
            self.run_directory_stream(&mut stream, &mut waiting, &mut pending, dst_root, leaf_ops);
        // However the stream ended, record what the requests already sent did.
        while let Some(request) = stream.in_flight.pop_front() {
            let Ok(response) = self.dst.take_reply(request.pending) else {
                break;
            };
            if let Ok(mut errs) = self.applied(response, request.count) {
                errs.truncate(request.targets.len());
                let _ = self.record_new_directories(
                    &request.targets,
                    errs,
                    dst_root,
                    crate::results::ReceiverListing::Listed,
                );
            }
        }
        outcome?;
        if stream.stopped || self.sched.is_aborted() {
            // The copy was cancelled: nothing more is created or planned.
            return Ok(false);
        }
        if let Some(proposed) = root_default {
            self.open_private_root(proposed)?;
        }
        if !last.is_empty() {
            self.plan_leaves(last, dst_root, leaf_ops)?;
            (self.start_streaming)(None);
        }
        Ok(true)
    }

    /// Send directory requests while fewer than `REQUESTS_IN_FLIGHT` are
    /// unanswered, unless the stream has stopped or the copy was cancelled.
    fn send_directory_requests(
        &mut self,
        stream: &mut DirectoryStream,
        dst_root: &[u8],
    ) -> Result<()> {
        use super::directory_stream::REQUESTS_IN_FLIGHT;
        while !stream.stopped
            && stream.in_flight.len() < REQUESTS_IN_FLIGHT
            && !stream.queue.is_empty()
        {
            if self.sched.is_aborted() {
                stream.stopped = true;
                break;
            }
            let growth = if self.stream_directories {
                self.directory_pacing.growth()
            } else {
                usize::MAX
            };
            let mut chosen = stream.queue.next(
                growth,
                &stream.sizes,
                (
                    crate::proto::METADATA_BATCH_BYTES,
                    crate::proto::METADATA_REPLY_BYTES,
                ),
            );
            if chosen.is_empty() {
                // What is left waits for a request in flight. Without one it
                // would never be sent, and its files never copied.
                anyhow::ensure!(
                    !stream.in_flight.is_empty(),
                    "directory creation waits for no request"
                );
                stream.held = true;
                break;
            }
            // The queue chooses parents across the whole request first.
            // Keep that order within each tree, but put the trees back in
            // argument order so failures (including ENOSPC) are reported
            // in the same order as for separate requests.
            if !stream.source_starts.is_empty() {
                chosen.sort_by_key(|i| stream.source_starts.partition_point(|start| start <= i));
            }
            // Nothing at or beneath a directory whose no-replace creation
            // failed is created: it holds what was there.
            let (chosen, skipped): (Vec<usize>, Vec<usize>) = chosen.into_iter().partition(|&i| {
                !super::directory_stream::beneath_any(
                    apply_path(stream.mkdirs[i].as_ref().expect("not yet sent")),
                    &stream.failed_guarded,
                )
            });
            if !skipped.is_empty() {
                let ops: Vec<Op> = skipped
                    .iter()
                    .map(|&i| {
                        stream.mkdirs[i]
                            .take()
                            .expect("each directory is created once")
                    })
                    .collect();
                for &i in &skipped {
                    stream.own_metadata[i].clear();
                }
                let targets = mkdir_targets(&ops);
                let error = WireError::from(
                    "operation skipped because the no-replace creation it depends on failed",
                );
                self.record_new_directories(
                    &targets,
                    vec![Some(error); targets.len()],
                    dst_root,
                    // The receiver never saw these.
                    crate::results::ReceiverListing::Unlisted,
                )?;
                stream.queue.answered(&skipped);
                stream.skipped.extend(skipped);
            }
            let mut ops: Vec<Op> = chosen
                .iter()
                .map(|&i| {
                    stream.mkdirs[i]
                        .take()
                        .expect("each directory is created once")
                })
                .collect();
            let targets = mkdir_targets(&ops);
            for &i in &chosen {
                ops.append(&mut stream.own_metadata[i]);
            }
            if stream.queue.is_empty() {
                // A private root changes group only after this batch's
                // subdirectories have inherited its starting group. Its one
                // operation is not in the reply's budget: the other half of
                // the frame holds its failure.
                ops.append(&mut stream.last_metadata);
            }
            if ops.is_empty() {
                continue;
            }
            let count = ops.len();
            // Tests count the directories each request creates.
            #[cfg(debug_assertions)]
            crate::fsops::record_test_event(
                "SYQ_TEST_DIRECTORY_REQUESTS",
                format_args!("{}", targets.len()),
            )?;
            // Held back on purpose, it reached the receiver after the
            // previous reply: that is no sign of a slow link.
            let after_hold = std::mem::take(&mut stream.held);
            let sent = std::time::Instant::now();
            let pending = self.dst.send_pending(Request::Apply { ops })?;
            stream.in_flight.push_back(SentDirectories {
                pending,
                sent,
                after_hold,
                chosen,
                targets,
                count,
            });
        }
        if stream.queue.is_empty()
            && !stream.stopped
            && (1..REQUESTS_IN_FLIGHT).contains(&stream.in_flight.len())
        {
            self.look_up_behind()?;
        }
        Ok(())
    }

    /// Take each directory request's reply in turn, keeping the next ones in
    /// flight, and plan the leaves whose directories it created.
    fn run_directory_stream(
        &mut self,
        stream: &mut DirectoryStream,
        waiting: &mut [Vec<(MappedLeaf, LookedUp)>],
        pending: &mut super::directory_stream::Anticipated,
        dst_root: &[u8],
        leaf_ops: &mut LeafOps,
    ) -> Result<()> {
        let mut previous = None;
        self.send_directory_requests(stream, dst_root)?;
        loop {
            // The leaves below skipped directories are planned as before:
            // their files fail without their directories.
            let skipped = std::mem::take(&mut stream.skipped);
            self.release_leaves(skipped, waiting, pending, dst_root, leaf_ops)?;
            let Some(request) = stream.in_flight.pop_front() else {
                break;
            };
            let (response, arrival) = self.dst.take_reply_with_arrival(request.pending)?;
            if self.stream_directories {
                let compared = if request.after_hold { None } else { previous };
                self.directory_pacing
                    .observe(request.sent, arrival, compared);
                previous = Some(arrival);
            }
            let mut errs = self.applied(response, request.count)?;
            // Failed early metadata is retried, and reported, at the end.
            errs.truncate(request.targets.len());
            stream.queue.answered(&request.chosen);
            // A failed creation the queue holds as no-replace, which under
            // `--if-exists=keep` includes those sent to be created as usual,
            // has nothing beneath it sent.
            for ((&index, (path, _)), error) in
                request.chosen.iter().zip(&request.targets).zip(&errs)
            {
                if error.is_some() && stream.queue.no_replace(index) {
                    stream.failed_guarded.push(path.clone());
                }
            }
            if let Err(error) = self.record_new_directories(
                &request.targets,
                errs,
                dst_root,
                crate::results::ReceiverListing::Listed,
            ) {
                stream.stopped = true;
                return Err(error);
            }
            self.send_directory_requests(stream, dst_root)?;
            self.release_leaves(request.chosen, waiting, pending, dst_root, leaf_ops)?;
        }
        Ok(())
    }

    /// Plan the leaves waiting on the directories `chosen`, now created or
    /// skipped, and let workers start on their files.
    fn release_leaves(
        &mut self,
        chosen: Vec<usize>,
        waiting: &mut [Vec<(MappedLeaf, LookedUp)>],
        pending: &mut super::directory_stream::Anticipated,
        dst_root: &[u8],
        leaf_ops: &mut LeafOps,
    ) -> Result<()> {
        if chosen.is_empty() || self.sched.is_aborted() {
            return Ok(());
        }
        let leaves: Vec<_> = chosen
            .into_iter()
            .flat_map(|i| std::mem::take(&mut waiting[i]))
            .collect();
        let released = !leaves.is_empty();
        for (leaf, _) in &leaves {
            if leaf.e.kind == Kind::File {
                pending.remove(leaf.e.size);
            }
        }
        self.plan_leaves(leaves, dst_root, leaf_ops)?;
        if released {
            pending.trickling = !self.directory_pacing.link_bound();
            (self.start_streaming)(Some(*pending));
        }
        Ok(())
    }

    /// The early metadata of `planned`'s directories, applied to the ones
    /// that exist, and the creations of the rest. A new exact target is
    /// created first, by itself. None when that fails and nothing below it
    /// may be changed.
    fn prepare_new_directories(
        &mut self,
        planned: &[PlannedDir],
    ) -> Result<Option<NewDirectories>> {
        let opts = self.opts;
        if !self.opts.access_limited.lock().unwrap().is_empty() {
            for (path, _, _, st) in planned {
                if !matches!(st, Some(d) if d.kind == Kind::Dir) {
                    self.note_directory_change(path, true);
                }
            }
        }
        let mut early = self.early_directory_metadata(planned)?;
        // Narrow existing directories before publishing anything inside them.
        for ops in reply_sized(
            std::mem::take(&mut early.existing),
            usize::MAX,
            failed_metadata_hint,
        ) {
            self.apply(ops)?;
        }
        let mut new_dirs: Vec<Op> = planned
            .iter()
            .filter(|(path, _, _, st)| {
                let root_must_be_new =
                    self.exact_condition == TargetCondition::Absent && path == &self.dst_root;
                root_must_be_new || !matches!(st, Some(d) if d.kind == Kind::Dir)
            })
            .map(|(p, dst_rel, e, st)| Op::Mkdir {
                path: p.clone(),
                mode: self.new_directory_mode(p, dst_rel, e),
                condition: if opts.restricted_receiver
                    && st.is_none()
                    && self.implicit_dirs.contains(p)
                {
                    TargetCondition::Absent
                } else {
                    self.exact_condition_for(p)
                },
            })
            .collect();
        if let Some(root_index) = new_dirs.iter().position(|op| {
            matches!(
                op,
                Op::Mkdir {
                    path,
                    condition: TargetCondition::Absent,
                    ..
                } if path == &self.dst_root
            )
        }) {
            // Establish the new authority directory by itself. Every
            // descendant operation after this point carries the
            // identity returned by that atomic mkdir.
            let root_op = new_dirs.remove(root_index);
            // Its group comes with it, before anything is created inside it.
            let mut ops = vec![root_op];
            if let Some(index) = early
                .created
                .iter()
                .position(|op| matches!(op, Op::SetMeta { path, .. } if path == &self.dst_root))
            {
                ops.push(early.created.remove(index));
            }
            let (error, created) = match self.opts.done_ahead.made_target(&ops) {
                TargetAhead::Made((dev, ino)) | TargetAhead::Stayed((dev, ino)) => {
                    (None, Ok(Some(TargetCondition::Matches { dev, ino })))
                }
                // Before anything else is written there.
                TargetAhead::Lost => (None, Err(self.target_changed())),
                TargetAhead::NotMade => self.create_target(ops)?,
            };
            self.emit_directory_result(
                &self.dst_root,
                b"",
                error.as_ref(),
                crate::results::ReceiverListing::Listed,
            );
            if let Some(error) = error {
                let os_kind = wire_os_kind(&error);
                self.progress.entry_error_classified(
                    &format!(
                        "syq: {}",
                        // Creating it changes the directory it goes into.
                        self.opts
                            .wire_error_message_needing(&error, crate::cli::WidenDirs::All)
                    ),
                    Some("io"),
                    os_kind,
                    Some((b"", crate::results::ReceiverListing::Listed)),
                );
                if capacity_os_kind(os_kind) {
                    return Err(endpoint_error(error)).context("apply destination changes");
                }
                self.collision = true;
                return Ok(None);
            }
            self.created_dirs.insert(self.dst_root.clone());
            self.progress.directories_created.fetch_add(1, Relaxed);
            // With -i, run_transfer listed the new root before planning.
            if opts.verbose > 0 && !opts.itemize {
                self.progress
                    .println(&format!("{}/", display(&self.dst_root)));
            }
            let created =
                created?.context("new exact target was not a directory after creation")?;
            self.exact_condition = created;
            self.mutation_root_condition = created;
        }
        Ok(Some(NewDirectories {
            mkdirs: new_dirs,
            created_metadata: std::mem::take(&mut early.created),
            root_default: early.root_default.take(),
        }))
    }

    /// Create the destination root, which must be new, with the first of these
    /// operations. The error of that, and the identity of what is there after, or why
    /// that is not known.
    fn create_target(
        &mut self,
        ops: Vec<Op>,
    ) -> Result<(Option<WireError>, Result<Option<TargetCondition>>)> {
        let count = ops.len();
        let applied = self.dst.send_pending(Request::Apply { ops })?;
        // A plain lookup, as in `inspect_mutation_root`.
        let found = self.dst.send_pending(Request::PruneLookup {
            paths: vec![self.dst_root.clone()],
        });
        let applied = self.dst.take_reply(applied)?;
        let found = found.and_then(|found| stat_reply(self.dst.take_reply(found)?));
        let error = self.applied(applied, count)?.into_iter().next().flatten();
        let created = found.map(|mut found| {
            let created = found.pop().flatten();
            let created = created.filter(|entry| entry.kind == Kind::Dir);
            created.as_ref().map(target_identity)
        });
        Ok((error, created))
    }

    /// Report the outcome of one request's directory creations, `targets`,
    /// whose errors are `errs`, and stop on a lack of space. `listing` says
    /// whether the receiver lists their failures itself: not those this
    /// planner skipped without sending.
    fn record_new_directories(
        &mut self,
        targets: &[(PathBytes, TargetCondition)],
        errs: Vec<Option<WireError>>,
        dst_root: &[u8],
        listing: crate::results::ReceiverListing,
    ) -> Result<()> {
        let opts = self.opts;
        let capacity_error = first_capacity_error(errs.iter().flatten());
        let mut failed = 0;
        for ((name, condition), err) in targets.iter().zip(errs) {
            let dst_rel = destination_entry(name, dst_root);
            if err.is_none() {
                self.created_dirs.insert(name.clone());
            }
            if let Some(err) = &err {
                failed += 1;
                self.progress.entry_error_classified(
                    &format!("syq: {}", self.opts.wire_error_message_at(err, name)),
                    Some("io"),
                    wire_os_kind(err),
                    Some((dst_rel, listing)),
                );
                if name == &self.dst_root && *condition != TargetCondition::Any {
                    self.collision = true;
                }
            } else if opts.itemize {
                self.progress.println(&itemize::new_directory(dst_rel));
            } else if opts.verbose > 0 {
                self.progress.println(&opts.display_directory(name));
            }
            self.emit_directory_result(name, dst_rel, err.as_ref(), listing);
        }
        self.progress
            .directories_created
            .fetch_add((targets.len() - failed) as u64, Relaxed);
        if let Some(error) = capacity_error {
            return Err(endpoint_error(error)).context("apply destination changes");
        }
        Ok(())
    }

    fn emit_directory_result(
        &self,
        name: &[u8],
        dst_rel: &[u8],
        error: Option<&WireError>,
        listing: crate::results::ReceiverListing,
    ) {
        let Some(results) = self.progress.results_writer() else {
            return;
        };
        // An implicit --mapping ancestor has no source and is not independently
        // retryable: the entries beneath it carry the actionable retry records.
        let implicit = self.implicit_dirs.contains(name);
        let src = if implicit {
            None
        } else {
            self.mapping_source_rel(dst_rel)
        };
        results.emit_operation_listed(
            &crate::results::OperationRecord {
                action: "create_directory",
                dst: dst_rel,
                src: src.as_deref(),
                kind: "dir",
                disposition: if error.is_none() {
                    "succeeded"
                } else {
                    "failed"
                },
                bytes: None,
                attempts: None,
                retryable: error.map(|_| if implicit { "no" } else { "unknown" }),
                class: error.map(|_| "io"),
                os_kind: error.and_then(wire_os_kind),
                message: error.map(WireError::as_str),
            },
            None,
            listing,
        );
    }

    fn directory_metadata_changes(
        &self,
        p: &PathBytes,
        dst_rel: &[u8],
        e: &Entry,
        d: &Entry,
    ) -> Option<MetadataChanges> {
        let opts = self.opts;
        if opts.preserve_existing_directory_metadata
            || self.unselected_dirs.contains(p)
            || self.implicit_dirs.contains(p)
        {
            return None;
        }
        let changed = opts.metadata_fix_flags(dst_rel, e, d);
        // Directories also compare inode metadata and times to the precision
        // the receiving filesystem keeps, independent of the file quick check.
        let other = metadata_differs(
            &opts.metadata_for(dst_rel, e),
            &d.meta(),
            opts.matching_flags_for(dst_rel) & !flags::OWNERSHIP,
            opts.two_second_mtimes(),
        );
        (changed != 0 || other).then_some(MetadataChanges {
            flags: changed,
            other,
        })
    }

    /// Reuse the preview's map to identify directory metadata changes
    /// when finalization confirms them. A path can occur in several batches.
    fn itemize_existing_directories(&mut self, planned: &[PlannedDir], dst_root: &[u8]) {
        // Quiet copies still need the confirmed count for structured results.
        if !self.opts.itemize
            && ((self.opts.quiet && self.progress.results_writer().is_none())
                || (self.opts.matching_flags == 0
                    && self.opts.mapping_metadata.is_empty()
                    && !self.opts.inode_preservation.any()))
        {
            return;
        }
        for (p, dst_rel, e, destination) in planned {
            if let Some(d) = destination.as_ref().filter(|d| d.kind == Kind::Dir) {
                if self.created_dirs.contains(p) {
                    continue;
                }
                // A scan can observe permissions granted just for this
                // copy. Use the same inode's original mode for reporting
                // only. The final metadata request still uses the scan.
                let mut original;
                let d = if let Some(saved) = self
                    .directory_restorations
                    .get(p)
                    .filter(|m| (m.dev, m.ino) == (d.dev, d.ino))
                {
                    original = d.clone();
                    original.mode = (d.mode & !0o7777) | (saved.mode & 0o7777);
                    // On Linux chmod also changed the access ACL's owner
                    // entry. Compare it as it was before widening.
                    if let Some(inode) = &mut original.inode_metadata {
                        inode.resolve_mode(original.mode);
                    }
                    &original
                } else {
                    d
                };
                if let Some(changes) = self.directory_metadata_changes(p, dst_rel, e, d) {
                    self.dry_run_changes
                        .metadata_directories
                        .insert(p.clone(), changes);
                    if !self.opts.itemize {
                        continue;
                    }
                    self.progress.println(&self.opts.itemized(
                        Update::Attributes,
                        e,
                        Some(d),
                        destination_entry(p, dst_root),
                        false,
                    ));
                }
            }
        }
    }

    /// Record what a live run would do to this batch's directories.
    fn trace_dry_run_dirs(&mut self, planned: &[PlannedDir], dst_root: &[u8]) {
        let opts = self.opts;
        for (p, dst_rel, e, destination) in planned {
            match destination {
                None => {
                    // The insert doubles as a dedupe: an explicit
                    // directory entry that upgrades a synthesized
                    // ancestor from an earlier chunk plans the same
                    // path again, and a live run's stat would filter
                    // it while a dry run has nothing to stat. The
                    // trace itself is deferred (see
                    // directory_creates).
                    if self.dry_run_changes.directories.insert(p.clone()) {
                        self.note_directory_change(p, true);
                        self.dry_run_changes
                            .directory_creates
                            .push((p.clone(), "destination_missing"));
                        if opts.itemize {
                            self.progress
                                .println(&itemize::new_directory(destination_entry(p, dst_root)));
                        } else if opts.verbose > 0 {
                            self.progress.println(&format!(
                                "create directory {} (destination missing)",
                                opts.display_directory(p)
                            ));
                        }
                    }
                }
                Some(d) => {
                    let Some(changes) = self.directory_metadata_changes(p, dst_rel, e, d) else {
                        continue;
                    };
                    self.dry_run_changes
                        .metadata_directories
                        .insert(p.clone(), changes);
                    // Only selected directories reach this point. For an
                    // exact destination the root is itself an entry.
                    self.emit_metadata_trace(
                        "create_directory",
                        destination_entry(p, dst_root),
                        "dir",
                        changes.preview(opts),
                    );
                    if opts.itemize {
                        self.progress.println(&opts.itemized(
                            Update::Attributes,
                            e,
                            Some(d),
                            destination_entry(p, dst_root),
                            false,
                        ));
                    } else if opts.verbose > 0 {
                        self.progress.println(&changes.preview(opts).line(
                            &opts.display_directory(p),
                            "directory",
                            opts,
                        ));
                    }
                }
            }
        }
    }

    /// Queue the final metadata of this batch's directories, applied once
    /// their contents are written.
    fn defer_directory_metadata(&mut self, planned: &[PlannedDir]) -> Result<()> {
        let opts = self.opts;
        for (p, dst_rel, e, s) in planned {
            if self.unselected_dirs.contains(p) {
                // Existing containers keep their metadata. A new private root
                // receives the mode it would normally have been created with.
                if let Some(proposed) = self.private_root.filter(|_| p == &self.dst_root) {
                    self.deferred.push((
                        p.clone(),
                        Meta {
                            // Its final mode keeps the setgid bit it inherited.
                            mode: proposed | 0o2000,
                            uid: 0,
                            gid: 0,
                            mtime: 0,
                            mtime_nsec: 0,
                            inode_metadata: None,
                        },
                        flags::RECEIVER_MODE,
                        p.iter().filter(|&&c| c == b'/').count(),
                        self.metadata_condition_for(p),
                    ));
                }
                continue;
            }
            if self.implicit_dirs.contains(p) {
                continue;
            }
            if opts.preserve_existing_directory_metadata && !self.created_dirs.contains(p) {
                continue;
            }
            // Nothing in it changes, either.
            if s.as_ref().is_some_and(super::compared::is_like) {
                if let Some(changes) = self.dry_run_changes.metadata_directories.remove(p) {
                    let outcome = MetadataOutcome {
                        changed: 0,
                        kept: changes.flags,
                    };
                    let report = changes.directory(outcome);
                    report.settled(opts, self.progress, || opts.display_directory(p));
                }
                continue;
            }
            // A directory the copy could not create has had its failure
            // reported; there is nothing to give metadata to.
            if !matches!(s, Some(d) if d.kind == Kind::Dir) && !self.created_dirs.contains(p) {
                continue;
            }
            let depth = p.iter().filter(|&&c| c == b'/').count();
            let created = self.created_dirs.contains(p);
            let current = s
                .as_ref()
                .filter(|_| !created)
                .map(|current| current.mtime());
            let (mut meta, mut flags) =
                final_directory_metadata(opts, dst_rel, e, current, created);
            // A new private root receives the mode its creation would have given
            // it.
            if flags & flags::MODE == 0 && self.created_dirs.contains(p) {
                if let Some(default) = self.private_root.filter(|_| p == &self.dst_root) {
                    // Under `syq rsync` a private root takes its source's
                    // mode as a new directory does. Its final mode keeps
                    // the setgid bit it inherited.
                    let proposed = if opts.rsync_creation {
                        e.mode & 0o777
                    } else {
                        default
                    };
                    meta.mode = proposed | 0o2000;
                    flags |= flags::RECEIVER_MODE;
                }
            }
            // An existing directory's final metadata goes only to the
            // directory the scan found there, where the receiving filesystem
            // keeps inode numbers (`fsops::set_meta_rooted`). One this copy
            // created is held only to being a directory
            // (`Op::SetMeta::directory`).
            let condition = match (self.metadata_condition_for(p), s) {
                (TargetCondition::Any, Some(found))
                    if found.kind == Kind::Dir && !self.created_dirs.contains(p) =>
                {
                    TargetCondition::Matches {
                        dev: found.dev,
                        ino: found.ino,
                    }
                }
                (condition, _) => condition,
            };
            if p == &self.dst_root {
                self.selected_root_metadata = true;
            }
            self.deferred
                .push((p.clone(), meta, flags, depth, condition));
        }
        Ok(())
    }

    /// Apply metadata corrections for files whose content is already current.
    fn flush_meta_fixes(&mut self, meta_fixes: Vec<MetaFix>) -> Result<()> {
        if meta_fixes.is_empty() {
            return Ok(());
        }
        let (ops, entries): (Vec<_>, Vec<_>) = meta_fixes
            .into_iter()
            .map(|fix| (fix.op, (fix.dst_rel, fix.kind, fix.replacement)))
            .unzip();
        let results = self.apply_results(ops)?;
        let capacity_error = first_capacity_error(results.iter().filter_map(|r| r.as_ref().err()));
        // The files to replace are queued together, after the reply.
        let _burst = self.sched.file_burst();
        for ((dst, kind, replacement), result) in entries.into_iter().zip(results) {
            match (result, replacement) {
                (Ok(Applied::Metadata(outcome)), Some(replacement)) => {
                    MetadataReport::confirmed(outcome, replacement.inode_changed).settled(
                        self.opts,
                        self.progress,
                        || self.opts.display_target(&replacement.dst),
                    );
                    let Replacement {
                        source: (src_path, source),
                        entry,
                        destination,
                        ..
                    } = *replacement;
                    self.opts
                        .settled_source_file(&src_path, &source, &entry, Some(&destination));
                    if self.opts.itemize {
                        self.progress.println(&self.opts.itemized(
                            Update::Attributes,
                            &entry,
                            Some(&destination),
                            &dst,
                            false,
                        ));
                    }
                }
                (Ok(_), None) => {}
                (Ok(Applied::Done), Some(_)) => bail!("receiver omitted file metadata outcome"),
                // The receiver will not change this file's metadata in
                // place: it is copied as a changed file and replaced.
                (Err(error), Some(replacement))
                    if crate::fsops::vouch::is_replace_required_wire(&error) =>
                {
                    let reason = crate::fsops::vouch::replace_reason_wire(&error);
                    let Replacement {
                        source,
                        dst,
                        dst_rel,
                        entry,
                        destination,
                        ..
                    } = *replacement;
                    self.progress.files_unchanged.fetch_sub(1, Relaxed);
                    self.progress.bytes_unchanged.fetch_sub(entry.size, Relaxed);
                    self.progress
                        .bytes_in_unchanged_files
                        .fetch_sub(entry.size, Relaxed);
                    self.enqueue_with(
                        source,
                        dst,
                        dst_rel,
                        entry,
                        Some(destination),
                        (reason, false, false),
                    );
                }
                (Err(error), _) => self.report_metadata_failure(Some(&dst), kind, &error),
            }
        }
        if let Some(error) = capacity_error {
            return Err(endpoint_error(error)).context("apply destination changes");
        }
        Ok(())
    }

    pub(super) fn report_metadata_failure(
        &self,
        dst: Option<&[u8]>,
        kind: DeclaredKind,
        error: &WireError,
    ) {
        let os_kind = wire_os_kind(error);
        // The receiver's reply to a metadata change.
        let listing = crate::results::ReceiverListing::Listed;
        self.progress.entry_error_classified(
            &format!("syq: {}", self.opts.wire_error_message(error)),
            Some("io"),
            os_kind,
            dst.map(|dst| (dst, listing)),
        );
        if let Some(dst) = dst {
            self.emit_entry_failed(
                FailedEntry {
                    dst,
                    src: self.mapping_source_rel(dst).as_deref(),
                    kind: Some(kind),
                },
                "unknown",
                "io",
                os_kind,
                error.as_str(),
                listing,
            );
        }
    }

    /// Apply the queued symlink and special-file operations and report each
    /// item's outcome.
    fn flush_leaf_ops(&mut self, ops: Vec<Op>, op_names: &[QueuedLeafOp]) -> Result<()> {
        if ops.is_empty() {
            return Ok(());
        }
        let opts = self.opts;
        let conditions: Vec<TargetCondition> = ops.iter().map(op_condition).collect();
        let paths: Vec<PathBytes> = ops.iter().map(|op| apply_path(op).to_vec()).collect();
        let results = self.apply_results(ops)?;
        let capacity_error = first_capacity_error(results.iter().filter_map(|r| r.as_ref().err()));
        // One op per item: the creation, which carries its metadata.
        for (i, queued) in op_names.iter().enumerate() {
            let error = results[i].as_ref().err();
            if self.kept_by_policy(&paths[i], conditions[i], error) {
                self.progress.kept_existing.fetch_add(1, Relaxed);
                self.progress.files_excluded.fetch_add(1, Relaxed);
                if !opts.quiet {
                    self.progress.eprintln(&format!(
                        "syq: {}: {}",
                        display(&queued.dst_rel),
                        opts.kept_note()
                    ));
                }
                continue;
            }
            if let Ok(Applied::Metadata(outcome)) = results[i] {
                // A retained link is not a creation. Only a difference
                // visible before reading the destination counts as a repair.
                MetadataReport::confirmed(outcome, queued.atime_differs).settled(
                    opts,
                    self.progress,
                    || opts.display_target(&paths[i]),
                );
                if let Some(line) = &queued.kept_itemized {
                    self.progress.println(line);
                }
                continue;
            }
            let os_kind = error.and_then(wire_os_kind);
            if let Some(e) = error {
                let path = join(&self.dst_root, &queued.dst_rel);
                self.progress.entry_error_classified(
                    &format!("syq: {}", self.opts.wire_error_message_at(e, &path)),
                    Some("io"),
                    os_kind,
                    Some((&queued.dst_rel, crate::results::ReceiverListing::Listed)),
                );
            } else {
                // Counted only once the operation settles: a fatal
                // unwind between queueing and applying must not leave
                // phantom creations in the terminal aggregates.
                match queued.action {
                    "create_symlink" => {
                        self.progress.symlinks_created.fetch_add(1, Relaxed);
                    }
                    _ => {
                        self.progress.specials_created.fetch_add(1, Relaxed);
                    }
                }
                if let Some(line) = &queued.itemized {
                    self.progress.println(line);
                } else if opts.verbose > 0 && !opts.itemize {
                    self.progress.println(&queued.name);
                }
            }
            if let Some(results) = self.progress.results_writer() {
                results.emit_operation_listed(
                    &crate::results::OperationRecord {
                        action: queued.action,
                        dst: &queued.dst_rel,
                        src: self.mapping_source_rel(&queued.dst_rel).as_deref(),
                        kind: queued.kind,
                        disposition: if error.is_none() {
                            "succeeded"
                        } else {
                            "failed"
                        },
                        bytes: None,
                        attempts: None,
                        retryable: error.is_some().then_some("unknown"),
                        class: error.is_some().then_some("io"),
                        os_kind,
                        message: error.map(WireError::as_str),
                    },
                    None,
                    // The receiver lists its failures itself.
                    crate::results::ReceiverListing::Listed,
                );
            }
        }
        if let Some(error) = capacity_error {
            return Err(endpoint_error(error)).context("apply destination changes");
        }
        Ok(())
    }

    /// Did the receiver refuse a change because another writer took a
    /// name under `--if-exists=keep` or changed it under `--only-existing`?
    pub(super) fn kept_by_policy(
        &self,
        path: &[u8],
        condition: TargetCondition,
        error: Option<&WireError>,
    ) -> bool {
        error.is_some_and(crate::fsops::is_condition_not_met_wire)
            && self.policy_condition(path, condition)
    }

    /// Have the next scan of `src` hand on what there is memory for.
    pub(super) fn set_scan_batches(&self, src: &mut dyn Conn) {
        use crate::scan::Batching;
        // Existing remote trees still need large batches and overlapping
        // lookups even when we retire completed jobs between batches.
        let batches = match self.sched.scan_batches() {
            Batching::Normal => return,
            _ if self.batch_lookups_configured() => Batching::Remote,
            local => local,
        };
        src.set_scan_batches(batches);
    }

    /// Whether this copy looks each batch's destinations up in one request
    /// as the batch arrives (`inspect_destination_batch`).
    pub(super) fn batch_lookups_configured(&self) -> bool {
        self.opts.dst_remote
            && !self.looks_up_in_steps()
            && self.buffer.is_none()
            && !self.destination_children_known_missing
    }

    /// `batch_lookups_configured`, once the directory the copy goes into is
    /// accessible.
    pub(super) fn looks_up_batches(&self) -> bool {
        self.batch_lookups_configured() && self.container_access.is_none()
    }

    /// Look the batch's destinations up in one request, or take the reply
    /// to `early`, the same request sent before the batch's turn.
    fn inspect_destination_batch(
        &mut self,
        mapped: &mut Mapped,
        early: Option<super::early_lookups::EarlyLookup>,
    ) -> Result<()> {
        // Keep the remote receiver's combined metadata lookup, but wait for
        // container access first: an inaccessible child must not be cached as
        // absent before apply_mapped makes its container searchable.
        if !self.looks_up_batches() {
            if let Some(early) = early {
                self.discard_early_lookup(early);
            }
            return Ok(());
        }
        self.look_up_batch(mapped, early)
    }

    /// The same without these conditions. What a comparison has told (`compared`) is not
    /// asked again.
    fn look_up_batch(
        &mut self,
        mapped: &mut Mapped,
        early: Option<super::early_lookups::EarlyLookup>,
    ) -> Result<()> {
        let directories = mapped.dirs.iter().map(|(path, _, e)| (path, e));
        let others = mapped
            .others
            .iter()
            .map(|planned| (&planned.dst, &planned.e));
        let known_dirs = self.compared_entries(directories.clone());
        let known_others = self.compared_entries(others.clone());
        let directories = unknown(&known_dirs, directories);
        let others = unknown(&known_others, others);
        let response = match early.and_then(|early| self.early_reply(early, &directories, &others))
        {
            Some(response) => Some(response),
            None if directories.is_empty() && others.is_empty() => None,
            None => {
                let directories: Vec<_> = directories.iter().copied().cloned().collect();
                let others: Vec<_> = others.iter().copied().cloned().collect();
                Some(match self.known_reply(&directories, &others) {
                    Some(known) => known,
                    None => {
                        let request = batch_lookup(self.opts, &directories, &others);
                        let Some(request) = request else {
                            return Ok(());
                        };
                        self.count_batch_lookup();
                        self.dst.call(request)?
                    }
                })
            }
        };
        let (asked_dirs, asked_others) = (directories.len(), others.len());
        let asked = match response {
            Some(response) => self.batch_stats(response, asked_dirs, asked_others)?,
            None => Some(BatchStats {
                dirs: Vec::new(),
                others: Some(Vec::new()),
            }),
        };
        if let Some(asked) = asked {
            mapped.dir_stats = Some(fill_in(known_dirs, asked.dirs));
            let others = asked.others;
            mapped.other_stats = others.map(|asked| fill_in(known_others, asked));
        }
        Ok(())
    }

    /// What the receiver has found at `dst`, where this entry of the only source goes,
    /// when it compared directories.
    fn known(&self, dst: &[u8], source: &Entry) -> Option<Known<'_>> {
        let compared = self.compared.as_ref()?;
        // No request of a preview changes anything.
        let sent = (!self.opts.dry_run).then(|| self.other_requests());
        compared.known(dst, source, sent)
    }

    /// Whether that still counts after other requests.
    fn stays_known(&self, dst: &[u8], source: &Entry) -> bool {
        let compared = self.compared.as_ref();
        compared.is_some_and(|it| it.known(dst, source, Some(u64::MAX)).is_some())
    }

    pub(super) fn is_known(&self, dst: &[u8], source: &Entry) -> bool {
        self.known(dst, source).is_some()
    }

    fn compared_entry(&self, dst: &[u8], source: &Entry) -> Option<Option<Entry>> {
        Some(match self.known(dst, source)? {
            Known::Like(owner) => Some(super::compared::like(source, owner)),
            Known::LookedUp(found) => found.cloned(),
        })
    }

    /// The same for each of these. Empty if nothing was compared, as mostly.
    fn compared_entries<'e>(
        &self,
        places: impl Iterator<Item = (&'e PathBytes, &'e Entry)>,
    ) -> Vec<Compared> {
        let places = places.filter(|_| self.compared.is_some());
        places
            .map(|(dst, source)| self.compared_entry(dst, source))
            .collect()
    }

    fn looks_up_in_steps(&self) -> bool {
        self.opts.looks_up_in_steps()
            || self.opts.inode_preservation.any() && self.early_lookups.rich_batch_deferred
    }

    fn batch_stats(
        &mut self,
        response: Response,
        directories: usize,
        others: usize,
    ) -> Result<Option<BatchStats>> {
        let what = match self.opts.expressions.update {
            Some(_) => "inspect destination for --copy-if",
            None => "plan destination batch",
        };
        let (response, unread) = LookedUp::take_apart(response);
        // As for an error below.
        if self.opts.dry_run && !unread.is_empty() {
            return Ok(None);
        }
        let all = |found: Vec<Option<Entry>>| found.into_iter().map(LookedUp::from).collect();
        match ok(response, what) {
            Ok(Response::BatchPlan {
                directories: mut dir_stats,
                others: _,
            }) if self.opts.dry_run && dir_stats.len() == directories + others => {
                let others = dir_stats.split_off(directories);
                let found = dir_stats.iter().chain(&others).flatten();
                self.progress.observe_destination_devices(found);
                Ok(Some(BatchStats {
                    dirs: all(dir_stats),
                    others: Some(all(others)),
                }))
            }
            // The batch then asks again for what matters, and reports what it
            // cannot look up.
            Err(_) if self.opts.dry_run => Ok(None),
            Ok(Response::BatchPlan {
                directories: dir_stats,
                others: other_stats,
            }) if dir_stats.len() == directories
                && other_stats
                    .as_ref()
                    .is_none_or(|stats| stats.len() == others) =>
            {
                self.progress.observe_destination_devices(
                    dir_stats
                        .iter()
                        .flatten()
                        .chain(other_stats.iter().flatten().flatten()),
                );
                // They have the numbers of the request, which names directories first.
                let first = directories as u32;
                let (of_dirs, mut of_others): (Vec<_>, Vec<_>) =
                    unread.into_iter().partition(|(index, _)| *index < first);
                of_others.iter_mut().for_each(|(index, _)| *index -= first);
                let others = match other_stats {
                    Some(found) => Some(LookedUp::all(found, of_others)?),
                    None => None,
                };
                Ok(Some(BatchStats {
                    dirs: LookedUp::all(dir_stats, of_dirs)?,
                    others,
                }))
            }
            Ok(Response::BatchPlanDeferred) => {
                // A long link target can fill an ordinary reply. The next
                // batch can still use early lookups.
                self.early_lookups.rich_batch_deferred = self.opts.inode_preservation.any();
                #[cfg(debug_assertions)]
                let _ = crate::fsops::record_test_event(
                    "SYQ_TEST_DESTINATION_LOOKUPS",
                    format_args!("deferred"),
                );
                Ok(None)
            }
            Ok(other) => bail!("unexpected response {other:?}"),
            Err(error) => Err(error),
        }
    }

    pub(super) fn entry_is_payload(&self, entry: &Entry) -> bool {
        match entry.kind {
            Kind::Dir => self.opts.recursive || self.keep_dirs,
            Kind::File => true,
            Kind::Symlink => self.opts.links,
            Kind::Fifo | Kind::Socket | Kind::CharDev | Kind::BlockDev => self.opts.devices,
            Kind::Other => false,
        }
    }

    /// --mapping: the manifest source path (base-relative) for a destination,
    /// so `--results` records round-trip as retry mapping entries. None
    /// outside mapping mode, where no base-relative source spelling exists.
    pub(super) fn mapping_source_rel(&self, dst_rel: &[u8]) -> Option<PathBytes> {
        if !self.mapping_mode {
            return None;
        }
        Some(
            self.src_overrides
                .get(dst_rel)
                .cloned()
                .unwrap_or_else(|| dst_rel.to_vec()),
        )
    }

    pub(super) fn refuse_directory_target(
        &self,
        dst: &[u8],
        dst_rel: &[u8],
        kind: Kind,
        entry: Option<&Entry>,
    ) -> bool {
        if !entry.is_some_and(|entry| entry.kind == Kind::Dir) {
            return false;
        }
        self.fail_directory_type_change(dst, dst_rel, kind);
        true
    }

    /// Report something that is left out, with all that it holds, as the receiver could not
    /// look at what is there.
    fn fail_unread_destination(&self, dst: &[u8], rel: &[u8], kind: Kind, error: &WireError) {
        let target = self.opts.display_target(dst);
        let message = format!("syq: cannot inspect destination {target}: {error}");
        let os_kind = wire_os_kind(error);
        self.progress
            .error_classified(&message, Some("io"), os_kind);
        self.emit_entry_failed(
            FailedEntry {
                dst: rel,
                src: self.mapping_source_rel(rel).as_deref(),
                kind: Some(declared_kind(kind)),
            },
            "unknown",
            "io",
            os_kind,
            &message,
            crate::results::ReceiverListing::Unlisted,
        );
    }

    pub(super) fn fail_directory_type_change(&self, dst: &[u8], dst_rel: &[u8], kind: Kind) {
        let message = if kind == Kind::Dir {
            format!(
                "syq: cannot replace non-directory {} with a directory",
                self.opts.display_target(dst)
            )
        } else {
            format!(
                "syq: cannot replace directory {} with a non-directory",
                self.opts.display_target(dst)
            )
        };
        self.progress
            .error_classified(&message, Some("conflict"), None);
        self.emit_entry_failed(
            FailedEntry {
                dst: dst_rel,
                src: self.mapping_source_rel(dst_rel).as_deref(),
                kind: Some(declared_kind(kind)),
            },
            "no",
            "conflict",
            None,
            &message,
            crate::results::ReceiverListing::Unlisted,
        );
    }

    /// Whether `dst` lies beneath a directory whose conflict was already
    /// reported (`fail_directory_type_change`): it is then neither scheduled
    /// nor reported as a separate failed copy.
    pub(super) fn under_blocked_directory(&self, dst: &[u8]) -> bool {
        Self::under_any(&self.blocked_directory_paths, dst, &self.dst_root)
    }

    /// A mapping entry that failed before any job existed (missing source,
    /// declared-kind mismatch): the error was already counted; this emits the
    /// per-entry result record retry tooling filters on.
    pub(super) fn emit_mapping_entry_failed(
        &self,
        entry: &ManifestEntry,
        retryable: &'static str,
        class: &'static str,
        os_kind: Option<&'static str>,
        message: &str,
    ) {
        self.emit_entry_failed(
            FailedEntry {
                dst: &entry.dst,
                src: Some(&entry.src),
                kind: entry.kind,
            },
            retryable,
            class,
            os_kind,
            message,
            crate::results::ReceiverListing::Unlisted,
        );
    }

    pub(super) fn emit_entry_failed(
        &self,
        entry: FailedEntry<'_>,
        retryable: &'static str,
        class: &'static str,
        os_kind: Option<&'static str>,
        message: &str,
        listing: crate::results::ReceiverListing,
    ) {
        // Dry runs are trace-only: the error record and terminal accounting
        // still reflect the failure.
        if self.opts.dry_run {
            return;
        }
        if let Some(results) = self.progress.results_writer() {
            let (action, kind) = match entry.kind {
                Some(DeclaredKind::Dir) => ("create_directory", "dir"),
                Some(DeclaredKind::Symlink) => ("create_symlink", "symlink"),
                Some(DeclaredKind::Special) => ("create_special", "special"),
                _ => ("transfer_file", "file"),
            };
            results.emit_operation_listed(
                &crate::results::OperationRecord {
                    action,
                    dst: entry.dst,
                    src: entry.src,
                    kind,
                    disposition: "failed",
                    bytes: None,
                    attempts: None,
                    retryable: Some(retryable),
                    class: Some(class),
                    os_kind,
                    message: Some(message),
                },
                self.opts.expected_for(entry.dst),
                listing,
            );
        }
    }

    /// Dry run: one intended mutation, from the same decision point that
    /// prints the -v explanation, so human and machine reasons cannot
    /// diverge.
    pub(super) fn emit_trace(
        &self,
        action: &'static str,
        dst_rel: &[u8],
        kind: &'static str,
        bytes: Option<u64>,
        reason: &'static str,
    ) {
        self.emit_trace_with_src(action, dst_rel, kind, bytes, reason, true);
    }

    pub(super) fn emit_trace_with_src(
        &self,
        action: &'static str,
        dst_rel: &[u8],
        kind: &'static str,
        bytes: Option<u64>,
        reason: &'static str,
        with_src: bool,
    ) {
        if let Some(results) = self.progress.results_writer() {
            let src = with_src.then(|| self.mapping_source_rel(dst_rel)).flatten();
            results.emit_trace(&crate::results::TraceRecord {
                action,
                dst: dst_rel,
                src: src.as_deref(),
                kind,
                bytes,
                reason,
                ownership_conditional: false,
            });
        }
    }

    pub(super) fn emit_metadata_trace(
        &self,
        action: &'static str,
        dst: &[u8],
        kind: &'static str,
        report: MetadataReport,
    ) {
        if !report.may_change() {
            return;
        }
        if let Some(results) = self.progress.results_writer() {
            results.emit_trace(&crate::results::TraceRecord {
                action,
                dst,
                src: self.mapping_source_rel(dst).as_deref(),
                kind,
                bytes: None,
                reason: "metadata_differs",
                ownership_conditional: report.unconfirmed,
            });
        }
    }

    /// --existing: is some directory between the destination root and `dst`
    /// one we decided not to create?
    pub(super) fn under_missing_dir(&self, dst: &[u8], dst_root: &[u8]) -> bool {
        Self::under_any(&self.missing_dirs, dst, dst_root)
    }

    /// Is `dst`, or a directory between the destination root and it, in `set`?
    pub(super) fn under_any(
        set: &std::collections::HashSet<PathBytes>,
        dst: &[u8],
        dst_root: &[u8],
    ) -> bool {
        if set.is_empty() {
            return false;
        }
        // The root itself may be the missing one (e.g. a symlink to a
        // directory elsewhere, which we must neither replace nor write through).
        if set.contains(dst_root) {
            return true;
        }
        let mut end = dst.len();
        while let Some(i) = dst[..end].iter().rposition(|&c| c == b'/') {
            if i <= dst_root.len() {
                break;
            }
            if set.contains(&dst[..i]) {
                return true;
            }
            end = i;
        }
        false
    }

    /// Compare the actual destination directory with the opened snapshots.
    /// A second mount can give a directory other parents, so `plan_deletes`
    /// also checks each directory it walks against the snapshot roots.
    fn refuse_pruning_snapshots(&mut self, root: &[u8]) -> Result<()> {
        if !self.opts.delete || self.snapshot_directories.is_empty() {
            return Ok(());
        }
        let Some(entry) = inspect_placement_target(&mut *self.dst, root)? else {
            return Ok(());
        };
        let pruned = (entry.dev, entry.ino);
        for (directory, snapshot) in self
            .opts
            .snapshots
            .link_dest
            .iter()
            .zip(&self.snapshot_directories)
        {
            if snapshot.identity == pruned || snapshot.ancestors.contains(&pruned) {
                bail!(
                    "--prune would remove --link-dest directory {} inside {}",
                    directory.display(),
                    display(root)
                );
            }
        }
        Ok(())
    }

    pub(super) fn enqueue(&mut self, leaf: Planned, dst_entry: Option<Entry>) -> usize {
        self.enqueue_with(
            (leaf.src, leaf.source),
            leaf.dst,
            leaf.dst_rel,
            leaf.e,
            dst_entry,
            (None, false, false),
        )
    }

    /// Whether the directory that `dst` goes into was not there, or was empty, when
    /// this copy began.
    fn goes_into_new_directory(&self, dst: &[u8]) -> bool {
        // A missing target itself says nothing about the directory that it is in.
        if self.destination_children_known_missing && dst != self.dst_root {
            return true;
        }
        let parent = dst.iter().rposition(|byte| *byte == b'/');
        self.created_dirs.contains(&dst[..parent.unwrap_or(0)])
    }

    /// `enqueue`, replacing an existing destination file whatever its
    /// contents when `refused` says why, as when the receiver refused to
    /// change its metadata in place. With `copy_whole`, the file is known
    /// to differ from its destination, as one whose source changed, after
    /// its size and time were found to match, in a way they do not show: it
    /// is copied whole, where it is when `--in-place=update` allows, without
    /// a comparison. `retry` queues it as a worker queues a file whose
    /// source changed: as its second attempt.
    pub(super) fn enqueue_with(
        &mut self,
        source_path: (PathBytes, RegisteredPath),
        dst: PathBytes,
        rel_bytes: PathBytes,
        entry: Entry,
        dst_entry: Option<Entry>,
        (refused, copy_whole, retry): (Option<crate::proto::ReplaceReason>, bool, bool),
    ) -> usize {
        let (src, source) = source_path;
        let target_condition = self.leaf_condition_for(&dst, dst_entry.as_ref());
        let policy_condition = self.policy_condition(&dst, target_condition);
        // `--in-place=new` writes only a file the copy creates at its name:
        // an existing one is staged and replaces it, as without the option.
        // `--in-place=update` also writes an existing regular file at its
        // name, when the receiver can vouch for it.
        let src_rel = self.mapping_source_rel(&rel_bytes);
        // One that the receiver has replaced already needs no decision.
        let done = self.opts.done_ahead.has(&dst, &entry);
        let replace = dst_entry
            .as_ref()
            .filter(|_| !done)
            .is_some_and(|destination| {
                refused.is_some() || self.must_replace((&dst, &rel_bytes), &entry, destination)
            });
        let in_place_refusal = self.update_refusal_for(
            (&dst, &rel_bytes),
            &entry,
            dst_entry.as_ref(),
            replace,
            refused,
        );
        let inplace = self.in_place_allowed(&dst, target_condition)
            && match dst_entry.as_ref() {
                None => true,
                Some(destination) => {
                    self.opts.inplace_update
                        && destination.kind == Kind::File
                        && in_place_refusal.is_none()
                }
            };
        let scanned = match &dst_entry {
            Some(d) if d.kind == Kind::File => {
                crate::proto::ScannedDestination::File(d.mode & 0o7777)
            }
            _ => crate::proto::ScannedDestination::Absent,
        };
        let no_partials = dst_entry.is_none()
            && entry.size >= crate::fsops::RESUMABLE_PARTIAL_MIN
            && self.goes_into_new_directory(&dst);
        self.progress.files_total.fetch_add(1, Relaxed);
        self.progress.bytes_total.fetch_add(entry.size, Relaxed);
        let paths = JobPaths::new(
            &mut self.job_roots,
            JobPathSpellings {
                rel: relative_name(&src, &rel_bytes),
                src,
                source,
                dst,
                rel_bytes,
                src_rel,
            },
        );
        self.sched.push_file(FileJob {
            dst_entry,
            data: FileJobData {
                comparison: RangeComparison::Off,
                compared: copy_whole,
                compare_per_file: false,
                no_partials,
                replace,
                recompared: 0,
                paths,
                entry: entry.into(),
                policy_condition,
                target_condition,
                attempt: u32::from(retry),
                inplace,
                wrote_in_place: false,
                not_cloned: false,
                in_place_refusal,
                scanned,
            },
        })
    }

    /// Whether `condition`, at `path`, comes from the existing-file policy
    /// rather than the placement (`FileJobData::policy_condition`).
    pub(super) fn policy_condition(&self, path: &[u8], condition: TargetCondition) -> bool {
        self.exact_condition_for(path) == TargetCondition::Any
            && match condition {
                TargetCondition::Absent => {
                    self.opts.ignore_existing && !self.opts.protects_existing_contents()
                }
                TargetCondition::Matches { .. } => self.opts.existing,
                _ => false,
            }
    }

    /// The condition a leaf at `path` is created or replaced under. A
    /// placement condition comes first. A new leaf under the error policies
    /// or `--if-exists=keep` is created without replacing anything: a name
    /// that appears in the meantime is kept. An existing leaf under
    /// `--only-existing` names the object the scan found; a file's
    /// publication renames over whatever the name holds by then
    /// (`fsops::publish_partial_rooted`), while other changes are held to
    /// it. A restricted receiver holds its grant's copies to the same
    /// policies itself. `Args::publishes_conditionally` knows when there is one.
    pub(super) fn leaf_condition_for(
        &self,
        path: &[u8],
        destination: Option<&Entry>,
    ) -> TargetCondition {
        let placement = self.exact_condition_for(path);
        if placement != TargetCondition::Any {
            return placement;
        }
        let conditions = crate::checks::enabled(crate::checks::Check::ExistingFileConditions);
        match destination {
            None if self.opts.protects_existing_contents() => TargetCondition::Absent,
            None if self.opts.ignore_existing && conditions => TargetCondition::Absent,
            Some(existing) if self.opts.existing && conditions => TargetCondition::Matches {
                dev: existing.dev,
                ino: existing.ino,
            },
            _ => TargetCondition::Any,
        }
    }

    fn existing_conflict(&self, path: &[u8], rel: &[u8], reason: &str) {
        let message = format!(
            "{reason}: {} (--if-exists={})",
            self.opts.display_target(path),
            self.opts.if_exists.unwrap().as_str()
        );
        self.report_existing_conflict(rel, &message);
    }

    fn report_existing_conflict(&self, rel: &[u8], message: &str) {
        self.progress
            .error_classified(&format!("syq: {message}"), Some("conflict"), None);
        if !self.opts.dry_run {
            self.emit_entry_failed(
                FailedEntry {
                    dst: rel,
                    src: self.mapping_source_rel(rel).as_deref(),
                    kind: None,
                },
                "no",
                "conflict",
                None,
                message,
                crate::results::ReceiverListing::Unlisted,
            );
        }
    }

    fn note_kept(&self, path: &[u8], reason: &str) {
        self.progress.kept_existing.fetch_add(1, Relaxed);
        if self.opts.verbose > 0 && !self.opts.rsync_creation {
            self.progress.println(&format!(
                "keep {} ({reason})",
                self.opts.display_target(path)
            ));
        }
    }

    /// --ignore-existing / --existing for a leaf, given what's on the destination.
    pub(super) fn skip_existing(&self, dst_entry: &Option<Entry>) -> bool {
        (self.opts.ignore_existing && dst_entry.is_some())
            || (self.opts.existing && dst_entry.is_none())
    }

    /// Walk every destination directory the sources map onto and record what
    /// isn't claimed by a source entry. The same ignore patterns apply,
    /// anchored at the same roots, so an ignored path is out of scope on both
    /// sides and never deleted — and a directory holding one can't be deleted
    /// either, which is decided here (not by a failing rmdir) so -n and the
    /// real run agree. Partials are recorded separately: whether one is
    /// garbage depends on how its file fares this run. An extra in a directory
    /// the copy reads, seen through a second mount, fails the whole plan.
    fn plan_deletes(
        &mut self,
        before: bool,
        original_times: &mut std::collections::HashMap<PathBytes, DirectoryTime>,
    ) -> Result<()> {
        // The receiver may have looked as it prepared the destination.
        let sent = self.dst.requests_sent().filter(|_| !before);
        let (mut listed, own) = match self.opts.done_ahead.take_listed(sent) {
            Some(super::ahead::Listed::Nothing) => {
                self.delete_roots.clear();
                return Ok(());
            }
            Some(super::ahead::Listed::Others(listed, own)) => {
                // What the sources do not claim after all would look as if it was extra.
                let seen = self.dst_seen.full();
                match own.iter().all(|path| seen.contains_key(path)) {
                    true => (listed, own),
                    false => Default::default(),
                }
            }
            None => Default::default(),
        };
        let save_times = before
            && !self.opts.dry_run
            && (self.opts.matching_flags & flags::TIMES != 0
                || self.opts.expressions.uses_destination_mtime());
        let mut roots = std::mem::take(&mut self.delete_roots);
        roots.sort();
        roots.dedup();
        // The others would be scanned together, before these.
        if !roots.iter().all(|root| listed.contains_key(root)) {
            listed = Default::default();
        }
        let mut directories = Directories::default();
        if let TargetCondition::Matches { dev, ino }
        | TargetCondition::MatchesFingerprint { dev, ino, .. } = self.mutation_root_condition
        {
            directories.note((dev, ino), &self.dst_root);
        }
        // Sorting costs more than a few linear scans. Larger root sets share
        // one index; focused timings cover this crossover.
        let sorted_claims = (roots.len() >= 32).then(|| {
            let mut paths: Vec<_> = self.dst_seen.full().keys().collect();
            paths.sort_unstable();
            paths
        });
        let mut directories_read = self.source_directories.take().unwrap_or_default();
        directories_read.extend(self.snapshot_directories.iter().map(|root| root.identity));
        // Destination paths of these directories.
        let mut source_paths = std::collections::HashSet::new();
        // Destination-only directories a removal may find without access.
        let mut access_candidates = Vec::new();
        // --delete-excluded: walk without the patterns, so ignored paths
        // are ordinary unclaimed extras (and nothing is protected).
        let ignore = if self.opts.delete_excluded {
            Vec::new()
        } else {
            self.opts.ignore.clone()
        };
        // A native copy that may widen directories enters owned
        // destination-only directories it cannot list, then walks beneath
        // them; rsync leaves them unlisted, as rsync does. Anchored ignore
        // patterns apply from the root, so with those the whole root is
        // walked again instead.
        let enter =
            self.opts.widen_dirs == crate::cli::WidenDirs::All && self.opts.widens_inside_copy();
        let subtrees = ignore
            .iter()
            .all(|pattern| ignore_pattern_is_unanchored(pattern));
        // Every root is walked with its own --ignore anchoring. A root nested in
        // another one (`syq rsync --delete a b/ dst`: dst/a inside dst) is left
        // to its own walk, so its patterns apply and nothing is deleted twice.
        // All of them, no more than there are sources, are looked up and walked
        // together. But what a walk found only holds until something is changed,
        // and entering directories changes them. Then each is walked once the
        // one before it has been judged.
        let mut groups = roots.chunks(if enter { 1 } else { roots.len().max(1) });
        let mut walks = std::collections::VecDeque::new();
        let mut failure = None;
        let mut incomplete = None;
        loop {
            let Some(mut found_beneath) = walks.pop_front() else {
                if let Some(error) = failure {
                    return Err(error);
                }
                let Some(group) = groups.next() else {
                    break;
                };
                // If one fails, those before it are still judged, in order:
                // finding that one leads back into a source ends the copy.
                let mut there = Vec::with_capacity(group.len());
                let mut asked = None;
                // Not there yet (a dry run into a new destination): nothing to delete.
                match group {
                    _ if group.iter().all(|root| listed.contains_key(root)) => {
                        there.extend(group);
                    }
                    // On another machine, its walk needn't wait for the answer.
                    [root] if self.opts.dst_remote => {
                        asked = Some(self.dst.send_pending(Request::StatMany {
                            paths: vec![root.clone()],
                            sources: None,
                            follow: false,
                        })?);
                        there.push(root);
                    }
                    _ => match stat_many(&mut *self.dst, group.to_vec(), false) {
                        Ok(found) => {
                            let found = group.iter().zip(found);
                            there.extend(found.filter_map(|(root, entry)| entry.map(|_| root)));
                        }
                        Err(error) if group.len() == 1 || self.dst.is_dead() => return Err(error),
                        Err(_) => {
                            for root in group {
                                match stat_one(&mut *self.dst, root, false) {
                                    Ok(entry) => there.extend(entry.map(|_| root)),
                                    Err(error) => {
                                        failure = Some(error);
                                        break;
                                    }
                                }
                            }
                        }
                    },
                }
                if asked.is_none() && !there.iter().all(|&root| listed.contains_key(root)) {
                    let scans = there.iter().map(|&root| (root.clone(), None));
                    self.dst.queue_scans(scans.collect(), (&ignore, true))?;
                }
                for root in there {
                    let seen = self.dst_seen.full();
                    let mut walk = DeleteWalk::new(root, &roots, seen, sorted_claims.as_deref());
                    let times = save_times.then_some(&mut *original_times);
                    if listed.contains_key(root) {
                        walk.find(&own);
                    }
                    let scanned = walk.scan(
                        (&mut *self.dst, listed.remove(root)),
                        root,
                        &ignore,
                        &directories_read,
                        &mut source_paths,
                        &mut directories,
                        times,
                    );
                    if scanned.is_err() && self.dst.is_dead() {
                        return scanned;
                    }
                    if let Some(asked) = asked.take() {
                        let found = stat_reply(self.dst.take_reply(asked)?)?;
                        if found.iter().all(Option::is_none) {
                            break;
                        }
                    }
                    if let Err(error) = scanned {
                        failure = Some(error);
                        break;
                    }
                    let complete = !enter || walk.warnings.is_empty();
                    if complete && walk.walk.entries.is_empty() {
                        // Only candidates need them, and no more will come.
                        walk.walk.unmatched = Default::default();
                    }
                    walk.walk.unmatched.shrink_to_fit();
                    walks.push_back(walk);
                }
                continue;
            };
            let root = found_beneath.root.clone();
            let mut found = Deletes::default();
            let mut partial_parents = std::collections::HashMap::new();
            let mut alias_parents = std::collections::HashSet::new();
            let mut attempted = std::collections::HashSet::new();
            while enter && !found_beneath.warnings.is_empty() {
                let DeleteWalk { walk, warnings, .. } = &mut found_beneath;
                // Shielded entries stay; nothing beneath them is entered.
                walk.finish_scan(&root);
                // Entering a directory takes owner read and search.
                let unreadable: Vec<_> = walk
                    .entries
                    .iter()
                    .filter_map(|extra| extra.directory_without(0o500))
                    .filter(|(path, _)| attempted.insert((*path).clone()))
                    .map(|(path, entry)| (path.clone(), directory_fingerprint(entry)))
                    .collect();
                let candidates: Vec<PathBytes> =
                    unreadable.iter().map(|(path, _)| path.clone()).collect();
                if unreadable.is_empty()
                    || widen_directory_batch(
                        &mut *self.dst,
                        self.opts,
                        self.progress,
                        &mut self.directory_restorations,
                        unreadable,
                        0o500,
                    )? == 0
                {
                    break;
                }
                let widened: Vec<PathBytes> = candidates
                    .into_iter()
                    .filter(|path| self.directory_restorations.contains_key(path))
                    .collect();
                let bases = if subtrees {
                    // Walking beneath them again answers their warnings.
                    warnings.retain(|(base, warning)| {
                        !warning.path.as_ref().is_some_and(|path| {
                            let path = join(base, path);
                            widened.iter().any(|directory| {
                                path == *directory || path_is_inside(&path, directory)
                            })
                        })
                    });
                    widened
                } else {
                    let seen = self.dst_seen.full();
                    found_beneath = DeleteWalk::new(&root, &roots, seen, sorted_claims.as_deref());
                    vec![root.clone()]
                };
                for base in bases {
                    let times = save_times.then_some(&mut *original_times);
                    found_beneath.scan(
                        (&mut *self.dst, None),
                        &base,
                        &ignore,
                        &directories_read,
                        &mut source_paths,
                        &mut directories,
                        times,
                    )?;
                }
            }
            let DeleteWalk {
                mut walk,
                protected,
                warnings,
                ..
            } = found_beneath;
            // Only `all` enters a destination-only directory pruning cannot
            // read, so one the receiving account owns names that mode.
            let unlisted: std::collections::HashMap<&[u8], &Entry> =
                if warnings.is_empty() || self.opts.entering_hint().is_none() {
                    Default::default()
                } else {
                    walk.entries
                        .iter()
                        .filter_map(|extra| extra.directory_without(0o500))
                        .map(|(path, entry)| (path.as_slice(), entry))
                        .collect()
                };
            for (base, warning) in warnings {
                self.delete_walk_failed = true;
                let directory = warning.path.as_ref().map(|path| join(&base, path));
                let owned = match directory
                    .as_deref()
                    .and_then(|directory| unlisted.get(directory))
                {
                    Some(entry) => receiver_owns(&mut *self.dst, &mut self.receiver_uid, entry)?,
                    None => false,
                };
                let hint = match self.opts.entering_hint().filter(|_| owned) {
                    Some(hint) => format!("; {}", self.opts.said_once(hint)),
                    None => String::new(),
                };
                // A preview names the directory it could not inspect.
                let message = match directory.filter(|_| self.opts.dry_run) {
                    Some(directory) => format!(
                        "syq: {}: not inspected: {}{hint}",
                        self.opts.display_target(&directory),
                        warning.error
                    ),
                    None => format!("syq: delete: {warning}{hint}"),
                };
                self.progress
                    .error_classified(&message, Some("io"), wire_os_kind(&warning.error));
            }
            if self.delete_walk_failed {
                return Ok(());
            }
            walk.finish_scan(&root);
            // There is nothing for an alias to protect when no candidates
            // remain, including dry runs whose claimed files do not exist yet.
            if walk.entries.is_empty() {
                continue;
            }
            let completed = directories.complete(&mut *self.dst, &self.dst_root, walk.seen);
            // What any claim leads to stays then, whatever its name is here.
            walk.reaches_all = completed.is_err() || directories.have_others_in(&walk, &root);
            if directories.unnumbered {
                walk.unmatched = walk.seen.keys().collect();
            }
            if walk.reaches_all {
                // It can be a source's own file that a claim leads to and so keeps.
                for extra in &walk.entries {
                    refuse_pruning_source(&source_paths, &root, &extra.path)?;
                }
            }
            if let Err(error) = completed {
                // Nor may that hide what the other walks find of a source.
                incomplete.get_or_insert(error);
                continue;
            }
            if self.opts.may_suggest_directory_access() {
                access_candidates.extend(
                    walk.entries
                        .iter()
                        .filter_map(|extra| extra.directory_without(0o300))
                        .map(|(path, entry)| (path.clone(), entry.clone())),
                );
            }
            // Destination-only directories whose entries a removal needs to
            // change but whose owner lacks write or search permission. One
            // already widened to be entered has a new change time, so only
            // its identity is required.
            let unwritable: std::collections::HashMap<PathBytes, TargetCondition> =
                if self.opts.widens_inside_copy() {
                    walk.entries
                        .iter()
                        .filter_map(|extra| extra.directory_without(0o300))
                        .map(|(path, entry)| {
                            let condition = if self.directory_restorations.contains_key(path) {
                                target_identity(entry)
                            } else {
                                directory_fingerprint(entry)
                            };
                            (path.clone(), condition)
                        })
                        .collect()
                } else {
                    std::collections::HashMap::new()
                };
            let aliases = lookup_prune_aliases(&mut *self.dst, &walk)?;
            let mut shielded = walk.shielded;
            let recovery_parents = walk.recovery_parents;
            for entry in walk.entries {
                let full = entry.path;
                let entry_path =
                    &full[root.len() + usize::from(!root.is_empty() && !root.ends_with(b"/"))..];
                let entry_kind = entry.kind;
                if Planner::under_any(&shielded, &full, &root) {
                    continue;
                }
                let claimed = aliases.get(&(entry.dev, entry.ino));
                if claimed.is_some() {
                    // An ambiguous hard link may live in an otherwise extra
                    // directory. Keep its ancestors as well as the link.
                    alias_parents.extend(ancestor_prefixes(&full).map(<[u8]>::to_vec));
                }
                match claimed {
                    Some(Claim::Dir) => continue,
                    Some(_) => {
                        if entry_kind == Kind::Dir {
                            shielded.insert(full);
                        }
                        continue;
                    }
                    None => {}
                }
                let name = entry_path
                    .rsplit(|&c| c == b'/')
                    .next()
                    .unwrap_or(entry_path);
                let name = OsStr::from_bytes(name);
                let is_leftover = match entry_kind {
                    Kind::File => crate::fsops::is_resumable_partial_name(name),
                    Kind::Dir => crate::fsops::is_stage_directory_name(name),
                    _ => false,
                };
                if is_leftover {
                    let shown = self.opts.display_target(&full);
                    if self.opts.verbose > 0 {
                        self.progress.eprintln(&format!(
                                    "syq: not deleting {shown}: its name matches syq's partial-file format; use syq clean-partials after copies stop"
                                ));
                    }
                    for prefix in ancestor_prefixes(&full) {
                        partial_parents
                            .entry(prefix.to_vec())
                            .or_insert_with(|| shown.clone());
                    }
                    if entry_kind == Kind::Dir {
                        shielded.insert(full);
                    }
                } else {
                    if entry_kind == Kind::Dir {
                        let depth = full.iter().filter(|&&c| c == b'/').count();
                        found.dirs.entry(depth).or_default().push((full, "dir"));
                    } else {
                        let kind = match entry_kind {
                            Kind::Symlink => "symlink",
                            Kind::Fifo | Kind::Socket | Kind::CharDev | Kind::BlockDev => "special",
                            _ => "file",
                        };
                        found.leaves.push((full, kind));
                    }
                }
            }

            let mut access = std::collections::BTreeMap::new();
            let mut needs_access = |path: &[u8], parent: bool| {
                let path = if parent {
                    parent_path(path)
                } else {
                    path.to_vec()
                };
                if let Some(condition) = unwritable.get(&path) {
                    access.insert(path, *condition);
                }
            };
            for (path, ..) in &found.leaves {
                refuse_pruning_source(&source_paths, &root, path)?;
                needs_access(path, true);
            }
            self.deletes.leaves.append(&mut found.leaves);
            for (d, v) in found.dirs {
                for (path, kind) in v {
                    let shown = || self.opts.display_directory(&path);
                    if let Some(partial) = partial_parents.get(&path) {
                        self.progress.eprintln(&format!(
                            "syq: not deleting {}: it holds partial {partial}; use syq clean-partials after copies stop", shown()
                        ));
                    } else if recovery_parents.contains(&path) {
                        self.progress.eprintln(&format!(
                            "syq: not deleting {}: it holds replacement recovery data",
                            shown()
                        ));
                    } else if alias_parents.contains(&path) {
                        self.progress.eprintln(&format!(
                            "syq: not deleting {}: it holds a possible filename alias",
                            shown()
                        ));
                    } else if protected.contains(&path) {
                        self.progress.eprintln(&format!(
                            "syq: not deleting {}: it holds ignored paths",
                            shown()
                        ));
                    } else {
                        refuse_pruning_source(&source_paths, &root, &path)?;
                        needs_access(&path, false);
                        needs_access(&path, true);
                        self.deletes.dirs.entry(d).or_default().push((path, kind));
                    }
                }
            }
            self.deletes.access.extend(access);
        }
        if let Some(error) = incomplete {
            return Err(error);
        }
        if !access_candidates.is_empty() {
            // Walked directories are listable, so none is reported here as
            // uninspected; the rest are noted before their first removal.
            // `rsync` empties destination-only directories, as rsync does.
            self.check_directory_access(access_candidates, crate::cli::WidenDirs::Rsync)?;
        }
        Ok(())
    }

    /// Emit the dry run's deferred create_directory traces, after the whole
    /// scan has settled which directories are implicit and which mapping
    /// entries claimed them — so a directory synthesized in one chunk and
    /// upgraded by an explicit entry in a later one still traces with that
    /// entry's `src`.
    pub(super) fn flush_dry_directory_traces(&mut self) {
        let creates = std::mem::take(&mut self.dry_run_changes.directory_creates);
        for (path, reason) in creates {
            // Container creation is handled before planning. An entry at
            // the destination itself is the selected --as directory.
            self.emit_trace_with_src(
                "create_directory",
                destination_entry(&path, &self.dst_root),
                "dir",
                None,
                reason,
                !self.implicit_dirs.contains(&path),
            );
        }
    }

    /// Timing belongs to the copy planner. Both modes require a complete,
    /// valid selection; only the default can also wait for successful copies.
    pub(super) fn prune(
        &mut self,
        overlap_unsearchable: bool,
        before: bool,
    ) -> Result<(u64, DeletePlan)> {
        let reason = if self.scan_warned {
            Some(("source scan reported errors", "source scan errors"))
        } else if overlap_unsearchable {
            Some((
                "source ancestry could not be checked",
                "source ancestry could not be checked",
            ))
        } else if self.progress.errors.load(Relaxed) != 0 {
            Some(("copy reported errors", "copy errors"))
        } else {
            None
        };
        if let Some((message, reason)) = reason {
            self.progress
                .eprintln(&format!("syq: {message}; skipping deletions"));
            return Ok((0, DeletePlan::Skipped(reason)));
        }
        if before && self.destination_root_known_missing {
            return Ok((0, DeletePlan::Planned(0)));
        }
        let mut original_times = std::collections::HashMap::new();
        match self
            .assert_mutation_root_since()
            .and_then(|()| self.plan_deletes(before, &mut original_times))
        {
            Ok(()) if self.delete_walk_failed => {
                self.progress
                    .eprintln("syq: destination walk reported errors; skipping deletions");
                Ok((0, DeletePlan::Skipped("destination walk errors")))
            }
            Ok(()) => {
                let planned = DeletePlan::Planned(self.deletes.len());
                if self.deletes.len() == 0 {
                    self.assert_mutation_root_since()?;
                } else {
                    self.assert_mutation_root()?;
                }
                Ok((self.run_deletes(original_times)?, planned))
            }
            Err(error) => {
                let overlap = error.is::<CopyProblem>();
                if overlap && before {
                    // Nothing is written yet, and a copy into a directory it
                    // reads could overwrite its source.
                    return Err(error);
                }
                self.progress.note_lost_server(&error);
                self.progress.error_classified(
                    &format!("syq: delete: {error:#}"),
                    overlap.then_some("conflict"),
                    None,
                );
                Ok((0, DeletePlan::Skipped("destination planning failed")))
            }
        }
    }

    /// Keep rsync listings relative to the transfer root, including -v.
    /// Native listings name the whole destination.
    fn print_deletion(&self, path: &[u8], directory: bool, blocked: bool) {
        if self.opts.itemize {
            if !blocked {
                self.progress.println(&itemize::deleting(
                    destination_entry(path, &self.dst_root),
                    directory,
                ));
            }
        } else if self.opts.verbose > 0 {
            let shown = if self.opts.rsync_creation {
                let mut relative = display(destination_entry(path, &self.dst_root));
                if directory {
                    relative.push('/');
                }
                relative
            } else if directory {
                self.opts.display_directory(path)
            } else {
                self.opts.display_target(path)
            };
            self.progress.println(&if blocked {
                format!("would delete {shown} (blocked)")
            } else if self.opts.dry_run {
                format!("delete {shown} (destination only)")
            } else {
                format!("deleting {shown}")
            });
        }
    }

    /// Delete leaves first, then directories deepest first. Returns the
    /// number of entries removed (or that would be, with -n).
    fn run_deletes(
        &mut self,
        mut original_times: std::collections::HashMap<PathBytes, DirectoryTime>,
    ) -> Result<u64> {
        let opts = self.opts;
        let leaves = std::mem::take(&mut self.deletes.leaves);
        let dirs = std::mem::take(&mut self.deletes.dirs);
        let mut access = std::mem::take(&mut self.deletes.access);
        let planned = leaves.len() as u64 + dirs.values().map(|v| v.len() as u64).sum::<u64>();
        self.progress.deletions_planned.store(planned, Relaxed);
        if planned == 0 {
            return Ok(0);
        }
        if let Some(max) = opts.max_delete {
            if planned > max {
                let count = count_label(planned, "deletion", "deletions");
                let message = if opts.max_delete_from_approver {
                    format!(
                        "syq: {count} planned, more than the {max} the approving machine allows; deleting nothing (its --max-delete and --max-entries both limit pruning; raise them there with `syq persist receive on`)"
                    )
                } else {
                    format!("syq: {count} planned, more than --max-delete {max}; deleting nothing")
                };
                self.progress.eprintln(&message);
                let blocked = leaves.iter().chain(dirs.values().flatten());
                if opts.dry_run {
                    let results = self.progress.results_writer();
                    if opts.verbose > 0 || results.is_some() {
                        for (p, kind) in blocked {
                            if opts.verbose > 0 {
                                self.print_deletion(p, *kind == "dir", true);
                            }
                            if let Some(writer) = results {
                                if let Some(dst) = strip_dst_root(p, &self.dst_root) {
                                    writer.emit_blocked_deletion(dst, kind);
                                }
                            }
                        }
                    }
                } else if let Some(results) = self.progress.results_writer() {
                    for (p, kind) in blocked {
                        let Some(dst_rel) = strip_dst_root(p, &self.dst_root) else {
                            continue;
                        };
                        // This copy's own limit blocked it; no receiver saw it.
                        results.emit_operation(&crate::results::OperationRecord {
                            action: "delete",
                            dst: dst_rel,
                            src: None,
                            kind,
                            disposition: "blocked",
                            bytes: None,
                            attempts: None,
                            retryable: Some("no"),
                            class: Some("safety_limit"),
                            os_kind: None,
                            message: Some(&message),
                        });
                    }
                }
                self.max_delete_hit = true;
                self.progress.deletions_blocked.store(planned, Relaxed);
                return Ok(0);
            }
        }
        if !opts.dry_run && !access.is_empty() {
            // Parents first; a removed directory's saved mode is dropped below.
            access.sort_by_key(|(path, _)| path.iter().filter(|&&c| c == b'/').count());
            access.dedup_by(|a, b| a.0 == b.0);
            // Removing an entry takes owner write and search.
            self.widen_directories(access, 0o300)?;
        }
        let by_parent = |items| crate::deletion::spread(items, |(path, _): &Removal| path);
        let mut levels = vec![(by_parent(leaves), false)];
        levels.extend(
            dirs.into_values()
                .rev()
                .map(|items| (by_parent(items), true)),
        );
        if opts.dry_run {
            for (items, directories) in &levels {
                self.note_removals(items);
                for (path, kind) in items {
                    self.progress.deletions_completed.fetch_add(1, Relaxed);
                    if let Some(dst_rel) = strip_dst_root(path, &self.dst_root) {
                        self.emit_trace("delete", dst_rel, kind, None, "destination_only");
                    }
                    self.print_deletion(path, *directories, false);
                }
            }
            return Ok(planned);
        }
        self.remove_levels(&levels, &mut original_times)
    }

    fn note_removals(&mut self, items: &[Removal]) {
        for (path, ..) in items {
            self.note_directory_change(path, true);
        }
    }

    /// Remove each level's entries, directories if it says so, before those of
    /// the next. Which ones is settled, and the receiver finishes one batch
    /// before it starts the next, so the batches needn't wait for each other's
    /// replies. They are reported in order, as if they did. Returns how many
    /// entries were removed.
    fn remove_levels(
        &mut self,
        levels: &[(Vec<Removal>, bool)],
        original_times: &mut std::collections::HashMap<PathBytes, DirectoryTime>,
    ) -> Result<u64> {
        self.withdraw_early_lookups();
        // On this machine there is hardly anything to wait for, and an
        // interruption should leave little on its way.
        let most = if self.opts.dst_remote {
            super::hardlinks::requests_in_flight(&*self.dst)
        } else {
            1
        };
        let batches = levels.iter().enumerate().flat_map(|(level, (items, _))| {
            let hint = |(path, _): &Removal| crate::proto::failed_path_hint(path);
            reply_sized_slices(items, REMOVALS_PER_BATCH, hint).map(move |items| (level, items))
        });
        let mut batches = batches.peekable();
        let mut in_flight = std::collections::VecDeque::new();
        let mut unanswered = 0;
        let mut noted = None;
        let mut failure = None;
        let mut removed = 0;
        let (mut tried_last, mut behind) = (false, None);
        loop {
            while failure.is_none() && unanswered < most {
                let request = next_removals(&mut batches, most > 1);
                if request.is_empty() {
                    break;
                }
                #[cfg(debug_assertions)]
                crate::fsops::record_test_event(
                    "SYQ_TEST_REMOVAL_REQUESTS",
                    format_args!(
                        "{} {} {unanswered}",
                        request.len(),
                        request.iter().map(|(_, items)| items.len()).sum::<usize>()
                    ),
                )?;
                let applies = request.iter().map(|&(level, items)| {
                    let paths = items.iter().map(|(path, _)| path.clone());
                    if levels[level].1 {
                        paths.map(|path| Op::Rmdir { path }).collect()
                    } else {
                        // Never Remove: that recurses into a directory
                        // that appeared here since the walk.
                        paths.map(|path| Op::Unlink { path }).collect()
                    }
                });
                match self.dst.send_applies(applies.collect()) {
                    Ok(replies) => {
                        unanswered += 1;
                        let last = replies.len() - 1;
                        let sent = replies.into_iter().zip(request).enumerate();
                        in_flight.extend(sent.map(|(i, (reply, batch))| (reply, batch, i == last)));
                    }
                    // What was sent before may have been answered.
                    Err(error) => failure = Some(error),
                }
            }
            // Only the directories are left after that, whatever comes of it.
            let all_sent = failure.is_none() && batches.peek().is_none() && unanswered < most;
            if all_sent && !std::mem::replace(&mut tried_last, true) && most > 1 {
                if let Some(ops) = self.last_metadata() {
                    #[cfg(debug_assertions)]
                    crate::fsops::record_test_event(
                        "SYQ_TEST_DIRECTORY_METADATA_REQUESTS",
                        format_args!("{} {unanswered}", ops.len()),
                    )?;
                    // The receiver does not apply it either if it refuses one of
                    // the requests before.
                    match self.dst.send_applies(vec![ops]) {
                        Ok(mut reply) => behind = reply.pop(),
                        Err(error) => failure = Some(error),
                    }
                }
            }
            let Some((reply, (level, items), last)) = in_flight.pop_front() else {
                if let Some(error) = failure {
                    return Err(error);
                }
                if let (Some(reply), Some(sent)) = (behind, self.dst.requests_sent()) {
                    self.behind_removals = Some((sent, self.dst.take_reply(reply)?));
                }
                return Ok(removed);
            };
            let (whole_level, directories) = &levels[level];
            if noted.replace(level) != Some(level) {
                self.note_removals(whole_level);
            }
            let mut refused = false;
            let errors = self.dst.take_reply(reply).and_then(|response| {
                refused = matches!(response, Response::Err(_) | Response::EndpointError(_));
                self.applied(response, items.len())
            });
            let errors = match errors {
                Ok(errors) => errors,
                Err(error) => {
                    // The receiver went no further (`Request::Applies`). What
                    // comes next needs a connection without these replies.
                    let unapplied = |reply| {
                        let reply = self.dst.take_reply(reply);
                        matches!(
                            reply,
                            Ok(Response::NotApplied
                                | Response::Err(_)
                                | Response::EndpointError(_))
                        )
                    };
                    let rest = in_flight.into_iter().map(|(reply, ..)| reply);
                    let mut rest = rest.chain(behind);
                    let in_step = refused && rest.all(unapplied);
                    if !in_step && !self.dst.is_dead() {
                        self.dst.abandon();
                    }
                    return Err(failure.unwrap_or(error));
                }
            };
            unanswered -= usize::from(last);
            for (removal, error) in items.iter().zip(errors) {
                removed += u64::from(error.is_none());
                self.removal_answered(removal, *directories, error, original_times);
            }
        }
    }

    /// Report one removal, which failed with `error` if that is given.
    fn removal_answered(
        &mut self,
        (path, kind): &Removal,
        directory: bool,
        error: Option<WireError>,
        original_times: &mut std::collections::HashMap<PathBytes, DirectoryTime>,
    ) {
        let opts = self.opts;
        let os_kind = error.as_ref().and_then(wire_os_kind);
        let message = error.map(|error| opts.wire_error_message_at(&error, path));
        if let Some(message) = &message {
            self.progress.entry_error_classified(
                &format!("syq: delete {}: {message}", opts.display_target(path)),
                Some("io"),
                os_kind,
                Some((
                    destination_entry(path, &self.dst_root),
                    crate::results::ReceiverListing::Listed,
                )),
            );
        } else {
            if !original_times.is_empty() {
                let parent = parent_path(path);
                if let Some(time) = original_times.remove(&parent) {
                    self.deletes.original_times.insert(parent, time);
                }
            }
            if directory {
                self.directory_restorations.remove(path);
            }
            self.progress.deletions_completed.fetch_add(1, Relaxed);
            self.print_deletion(path, directory, false);
        }
        let Some(results) = self.progress.results_writer() else {
            return;
        };
        let Some(dst_rel) = strip_dst_root(path, &self.dst_root) else {
            return;
        };
        let failed = message.is_some();
        results.emit_operation_listed(
            &crate::results::OperationRecord {
                action: "delete",
                dst: dst_rel,
                src: None,
                kind,
                disposition: if failed { "failed" } else { "succeeded" },
                bytes: None,
                attempts: None,
                retryable: failed.then_some("unknown"),
                class: failed.then_some("io"),
                os_kind,
                message: message.as_deref(),
            },
            None,
            // The receiver lists its failures itself.
            crate::results::ReceiverListing::Listed,
        );
    }

    /// Destination stats for a fresh tree: every descendant is absent. The
    /// root keeps its lookup so an existing empty root's metadata is
    /// preserved, unless it was missing at preflight: then it is absent until
    /// this copy creates it, after which the mutation-root identity check has
    /// already observed it this batch. Earlier batches may have created a
    /// shared directory; inspect it again so creation accounting and
    /// metadata decisions see that state.
    fn stat_fresh_descendants<'p>(
        &mut self,
        root_entry: Option<&Entry>,
        paths: impl Iterator<Item = &'p PathBytes> + Clone,
    ) -> Result<Vec<LookedUp>> {
        let mut stats = vec![LookedUp::Absent; paths.clone().count()];
        let mut positions = Vec::new();
        let mut inspect = Vec::new();
        for (index, path) in paths.enumerate() {
            if path == &self.dst_root {
                match root_entry {
                    Some(root) => stats[index] = LookedUp::Found(root.clone()),
                    None if self.destination_root_known_missing => {}
                    None => {
                        positions.push(index);
                        inspect.push(path.clone());
                    }
                }
            } else if self.created_dirs.contains(path) {
                positions.push(index);
                inspect.push(path.clone());
            }
        }
        if !inspect.is_empty() {
            for (index, entry) in positions.into_iter().zip(self.stat_many(inspect)?) {
                stats[index] = entry;
            }
        }
        Ok(stats)
    }

    pub(super) fn stat_many(&mut self, mut paths: Vec<PathBytes>) -> Result<Vec<LookedUp>> {
        let strict_preview = self.opts.strict_preview();
        let preserve = self.opts.inode_preservation.any();
        let all = |found: Vec<Option<Entry>>| found.into_iter().map(LookedUp::from).collect();
        let entries: Vec<LookedUp> = if self.opts.expressions.update.is_some() {
            // This existing endpoint operation distinguishes absence from an
            // unreadable path, unlike ordinary planning stats. It has the same
            // destination-observation authority and needs no wire extension.
            let lookup = if preserve {
                paths.clone()
            } else {
                std::mem::take(&mut paths)
            };
            let inspected = if strict_preview {
                self.inspect_preview(lookup)?
            } else {
                inspect_destination_paths(
                    &mut *self.dst,
                    lookup,
                    "inspect destination for --copy-if",
                )?
            };
            if preserve && inspected.iter().any(Option::is_some) {
                // Strict lookup supplies expression fields. Rich preservation
                // still uses the existing metadata capture request.
                let captured = stat_many(&mut *self.dst, paths, false)?;
                anyhow::ensure!(
                    captured.len() == inspected.len(),
                    "destination stat count changed"
                );
                for (before, after) in inspected.iter().zip(&captured) {
                    if let Some(before) = before {
                        anyhow::ensure!(
                            after.as_ref().is_some_and(|after| (
                                before.dev,
                                before.ino,
                                before.ctime,
                                before.ctime_nsec
                            ) == (
                                after.dev,
                                after.ino,
                                after.ctime,
                                after.ctime_nsec
                            )),
                            "destination changed while reading metadata for --copy-if"
                        );
                    }
                }
                all(captured)
            } else {
                all(inspected)
            }
        } else if strict_preview && preserve {
            // One rich lookup, as an ordinary preview makes. Only the paths it
            // did not find need the strict one, to tell a denial from absence.
            let mut captured = look_up_many(&mut *self.dst, paths.clone())?;
            let missing: Vec<usize> = (0..captured.len())
                .filter(|&index| captured[index].found().is_none())
                .collect();
            if !missing.is_empty() {
                let inspected = self
                    .inspect_preview(missing.iter().map(|&index| paths[index].clone()).collect())?;
                for (&index, entry) in missing.iter().zip(inspected) {
                    captured[index] = entry.into();
                }
            }
            captured
        } else if strict_preview {
            // Previews never change permissions, so a denied lookup stays an
            // error rather than a missing file.
            all(self.inspect_preview(paths)?)
        } else {
            look_up_many(&mut *self.dst, paths)?
        };
        self.progress
            .observe_destination_devices(entries.iter().filter_map(LookedUp::found));
        Ok(entries)
    }

    /// Strict lookups for a preview. A denied directory does not end it: it
    /// is reported once as not inspected and its contents are skipped, as
    /// rsync reports a path it cannot stat and goes on.
    fn inspect_preview(&mut self, paths: Vec<PathBytes>) -> Result<Vec<Option<Entry>>> {
        // Inside a directory this preview found missing nothing exists.
        let mut results = vec![None; paths.len()];
        let needed: Vec<usize> = (0..paths.len())
            .filter(|&index| {
                !self
                    .dry_run_changes
                    .directories
                    .contains(&parent_path(&paths[index]))
            })
            .collect();
        if needed.is_empty() {
            return Ok(results);
        }
        let lookups: Vec<PathBytes> = if needed.len() == paths.len() {
            paths
        } else {
            needed.iter().map(|&index| paths[index].clone()).collect()
        };
        let reported = &mut self.access_reported;
        let progress = self.progress;
        let entries = inspect_tolerating_denials(
            &mut *self.dst,
            &lookups,
            &self.dst_root,
            &mut self.blocked_directory_paths,
            &mut |directory, error| {
                if reported.insert(directory.to_vec()) {
                    progress.error_classified(
                        &format!("syq: {}: not inspected: {error:#}", display(directory)),
                        Some("io"),
                        Some("permission_denied"),
                    );
                }
            },
        )?;
        for (index, entry) in needed.into_iter().zip(entries) {
            results[index] = entry;
        }
        Ok(results)
    }

    /// Avoid querying descendants of a directory conflict. The planner skips
    /// these entries; inspecting them could traverse an obstructing symlink.
    pub(super) fn stat_many_with_dry_run_overlay(
        &mut self,
        paths: Vec<PathBytes>,
        dst_root: &[u8],
    ) -> Result<Vec<LookedUp>> {
        if !self.opts.dry_run || self.blocked_directory_paths.is_empty() {
            return self.stat_many(paths);
        }
        let mut visible = Vec::new();
        let mut indexes = Vec::new();
        let mut results = vec![LookedUp::Absent; paths.len()];
        for (index, path) in paths.into_iter().enumerate() {
            if !Self::under_any(&self.blocked_directory_paths, &path, dst_root) {
                indexes.push(index);
                visible.push(path);
            }
        }
        for (index, entry) in indexes.into_iter().zip(self.stat_many(visible)?) {
            results[index] = entry;
        }
        Ok(results)
    }

    /// What is there for these directories, which is `known` if they have been
    /// looked up. For a preview go through them parent-depth first, hiding
    /// descendants of obstructing leaves. The planner reports the parent
    /// conflict and skips its subtree without following an intermediate symlink.
    pub(super) fn stat_directories_with_dry_run_overlay(
        &mut self,
        dirs: &[(PathBytes, PathBytes, Entry)],
        known: Option<Vec<LookedUp>>,
        dst_root: &[u8],
    ) -> Result<Vec<LookedUp>> {
        if !self.opts.dry_run {
            return match known {
                Some(known) => Ok(known),
                None => self.stat_many(dirs.iter().map(|(path, _, _)| path.clone()).collect()),
            };
        }
        let existing = self.opts.existing;
        let ignore_existing = self.opts.ignore_existing;
        let mut blocked = self.blocked_directory_paths.clone();
        let mut missing = self.missing_dirs.clone();
        let mut by_depth: std::collections::BTreeMap<usize, Vec<usize>> =
            std::collections::BTreeMap::new();
        for (index, (_, dst_rel, _)) in dirs.iter().enumerate() {
            let depth = if dst_rel.is_empty() {
                0
            } else {
                1 + dst_rel.iter().filter(|&&byte| byte == b'/').count()
            };
            by_depth.entry(depth).or_default().push(index);
        }

        let mut results = vec![LookedUp::Absent; dirs.len()];
        for indexes in by_depth.into_values() {
            let mut visible_indexes = Vec::new();
            for &index in &indexes {
                let path = &dirs[index].0;
                let hidden_by_conflict = Self::under_any(&blocked, path, dst_root);
                let hidden_by_option =
                    (existing || ignore_existing) && Self::under_any(&missing, path, dst_root);
                if !hidden_by_conflict && !hidden_by_option {
                    visible_indexes.push(index);
                }
            }
            let visible = visible_indexes.iter();
            let found = match &known {
                Some(known) => visible.map(|&index| known[index].clone()).collect(),
                None => self.stat_many(visible.map(|&index| dirs[index].0.clone()).collect())?,
            };
            for (index, entry) in visible_indexes.into_iter().zip(found) {
                results[index] = entry;
            }
            // Directories found uninspectable by those lookups hide theirs.
            blocked.extend(self.blocked_directory_paths.iter().cloned());
            // A directory this preview cannot search hides its contents.
            let candidates = indexes
                .iter()
                .filter_map(|&index| {
                    results[index]
                        .found()
                        .filter(|entry| entry.kind == Kind::Dir && entry.mode & 0o300 != 0o300)
                        .map(|entry| (dirs[index].0.clone(), entry.clone()))
                })
                .collect::<Vec<_>>();
            if !candidates.is_empty() {
                for path in self.check_directory_access(candidates, crate::cli::WidenDirs::Rsync)? {
                    blocked.insert(path.clone());
                    self.blocked_directory_paths.insert(path);
                }
            }
            for index in indexes {
                let path = &dirs[index].0;
                // What is in it is not looked at, either.
                if let LookedUp::Unread(_) = results[index] {
                    blocked.insert(path.clone());
                    continue;
                }
                let entry = results[index].found();
                let is_dir = entry.is_some_and(|item| item.kind == Kind::Dir);
                let conflict = ignore_existing && !is_dir && entry.is_some();
                if conflict
                    || (existing && !is_dir)
                    || ((existing || ignore_existing) && Self::under_any(&missing, path, dst_root))
                {
                    missing.insert(path.clone());
                } else if entry.is_some_and(|item| item.kind != Kind::Dir) {
                    blocked.insert(path.clone());
                }
            }
        }
        Ok(results)
    }

    pub(super) fn apply(&mut self, ops: Vec<Op>) -> Result<Vec<Option<WireError>>> {
        Ok(self
            .apply_results(ops)?
            .into_iter()
            .map(Result::err)
            .collect())
    }

    pub(super) fn apply_results(&mut self, ops: Vec<Op>) -> Result<Vec<ApplyResult>> {
        let mut results = Vec::with_capacity(ops.len());
        for ops in request_sized(ops) {
            let count = ops.len();
            let response = self.dst.call(Request::Apply { ops })?;
            results.extend(self.applied_results(response, count)?);
        }
        Ok(results)
    }

    /// The outcome of each of an `Apply` request's `count` operations.
    pub(super) fn applied(
        &self,
        response: Response,
        count: usize,
    ) -> Result<Vec<Option<WireError>>> {
        Ok(self
            .applied_results(response, count)?
            .into_iter()
            .map(Result::err)
            .collect())
    }

    fn applied_results(&self, response: Response, count: usize) -> Result<Vec<ApplyResult>> {
        match response {
            // A restricted receiver refuses a request whole when it would
            // break the grant, a limit say, and lists that refusal itself:
            // its operations fail as one, and the copy goes on to end its
            // results.
            Response::Err(error) if self.opts.restricted_receiver => {
                Ok(vec![Err(WireError::from(error)); count])
            }
            response => match ok(response, "apply")? {
                Response::Applied(v) if v.len() == count => Ok(v),
                Response::Applied(v) => {
                    bail!("receiver returned {} results for {count} changes", v.len())
                }
                other => bail!("unexpected response {other:?}"),
            },
        }
    }

    /// Whether the receiving account owns `entry`, root needing no access
    /// changes. The receiver is asked its account once, only after a
    /// directory needing access has been found.
    fn receiver_owns(&mut self, entry: &Entry) -> Result<bool> {
        receiver_owns(&mut *self.dst, &mut self.receiver_uid, entry)
    }

    /// The receiving account's user ID, asked once.
    fn receiver_uid(&mut self) -> Result<u32> {
        self.announce_before_asking(self.receiver_uid.is_none());
        receiver_uid(&mut *self.dst, &mut self.receiver_uid)
    }

    /// Deciding about a leaf is about to wait for the destination's answer,
    /// when `asking`. That can happen while the leaf's files are queued as a
    /// burst (`plan_leaves`): the files queued so far get their workers
    /// first, rather than wait for the reply too.
    fn announce_before_asking(&self, asking: bool) {
        if asking {
            self.sched.announce_queued_files();
        }
    }

    /// Whether the existing file `destination` must be replaced rather than
    /// kept for `source`, so that the copy replaces it from the start and
    /// reads it at most once, as a donor: keeping it would change its
    /// metadata, and the receiver cannot vouch for that (`fsops::vouch`),
    /// or it is to get new names as a hard-link representative and its
    /// owner is not one the receiver accepts. This predicts the receiver's
    /// decision from the scan; the receiver decides for itself, and a file
    /// it refuses is replaced then (`Worker::replacing`).
    pub(super) fn must_replace(
        &mut self,
        (dst, rel): (&[u8], &[u8]),
        source: &Entry,
        destination: &Entry,
    ) -> bool {
        if destination.kind != Kind::File {
            return false;
        }
        if !self.opts.snapshots.link_dest.is_empty()
            && destination.nlink > 1
            && source
                .inode_metadata
                .as_deref()
                .and_then(|m| m.atime)
                .is_some_and(|time| time != destination.atime)
        {
            // Restoring access time on a shared snapshot would change the donor too.
            return true;
        }
        let representative = self.opts.hardlinks && source.nlink > 1;
        // Access times are restored in place on any file: a file that was
        // only read is not replaced for them.
        let changes = self.opts.metadata_fix_flags(rel, source, destination) != 0
            || self
                .opts
                .inode_metadata_differs_besides_atime(rel, source, destination);
        if !changes && !representative {
            return false;
        }
        self.ask_about_receiver(dst);
        // Without the receiving account the receiver decides alone.
        let Ok(uid) = self.receiver_uid() else {
            return false;
        };
        let new_file = self.new_file_owner(dst);
        // An exact-file preview may know the file has to be replaced
        // even when its grant excludes the parent ownership query.
        if changes
            && (new_file.is_some() || (self.opts.dry_run && dst == self.dst_root))
            && (destination.nlink != 1
                || !self.opts.destination_link_counts_trusted.load(Relaxed)
                || self.preview_untrusted_links(dst, destination.dev, new_file))
        {
            return true;
        }
        let Some(new_file) = new_file else {
            return false;
        };
        let meta = self.opts.metadata_for(rel, source);
        let flags = self.opts.flags_for(rel);
        // Owned as the files the receiver creates there show, or, for root,
        // already by the owner and group the file ends with. Where the
        // receiver does not know whom its files show, nothing is owned.
        // A preview, which cannot learn it by creating a file anyone could
        // see, predicts with the receiving account instead.
        let owner = new_file.owner.or(self.opts.dry_run.then_some(uid));
        // Root needs it only for a hard-link representative: working out the
        // group a new file would get reads its folder.
        let owned = (representative || uid != 0)
            && owner.is_some_and(|created| {
                if uid != 0 {
                    destination.uid == created
                } else {
                    destination.uid
                        == if flags & flags::OWNER != 0 {
                            meta.uid
                        } else {
                            created
                        }
                        && if flags & flags::GROUP != 0 {
                            destination.gid == meta.gid
                        } else {
                            !self.new_file_group_may_differ(dst, destination.gid, new_file)
                        }
                }
            });
        if representative && !owned {
            return true;
        }
        // Root decides by the change: another owner or group replaces the
        // file; what its owner could change themselves goes in place.
        let refused_owner = if uid == 0 {
            (flags & flags::OWNER != 0 && destination.uid != meta.uid)
                || (flags & flags::GROUP != 0 && destination.gid != meta.gid)
        } else {
            !owned
        };
        changes
            && (refused_owner
                || (flags & flags::MODE != 0 && meta.mode & 0o6000 & !destination.mode != 0)
                || meta.inode_metadata.as_deref().is_some_and(|inode| {
                    inode.privileged_attributes_differ(destination.inode_metadata.as_deref())
                }))
    }

    /// Whether the file at `dst`, published under `target_condition`, may
    /// be written at its name: `--in-place` is on, and nothing requires it
    /// to be staged. A file that must be new (an --as-new file, or a new
    /// file the error policies protect) is staged and published without
    /// replacing anything, so readers see no partial file and a retry
    /// finishes what an interrupted attempt left.
    fn in_place_allowed(&self, dst: &[u8], target_condition: TargetCondition) -> bool {
        self.opts.inplace
            && match target_condition {
                TargetCondition::Any => true,
                // `--in-place=update` writes only the file the scan found
                // under `--only-existing` (`InPlaceUpdate::only`); a new
                // file's in-place write would create one.
                TargetCondition::Matches { .. } => self.opts.inplace_update,
                TargetCondition::Absent | TargetCondition::MatchesFingerprint { .. } => false,
            }
            && !(self.opts.new_target && dst == self.dst_root)
    }

    /// Under `--in-place=update`, why the existing regular file
    /// `destination` at `dst` is replaced rather than updated in place:
    /// `refused`, the receiver's reason when it refused already, or else
    /// `in_place_update_refusal`, or else, when `replace` (`must_replace`)
    /// says so for a hard-link representative, its owner. `None` for any
    /// other destination, a file that must be staged anyway, or when
    /// nothing stops it.
    pub(super) fn update_refusal_for(
        &mut self,
        (dst, rel): (&[u8], &[u8]),
        source: &Entry,
        destination: Option<&Entry>,
        replace: bool,
        refused: Option<crate::proto::ReplaceReason>,
    ) -> Option<crate::proto::ReplaceReason> {
        let destination = destination.filter(|destination| destination.kind == Kind::File)?;
        if !self.opts.inplace_update
            || !self.in_place_allowed(dst, self.leaf_condition_for(dst, Some(destination)))
        {
            return None;
        }
        refused
            .or_else(|| self.in_place_update_refusal((dst, rel), source, destination))
            .or(replace.then_some(crate::proto::ReplaceReason::Owner))
    }

    /// Under `--in-place=update`, why the receiver would replace the
    /// existing regular file `destination` rather than write `source` into
    /// it in place (`fsops::vouch::update_refusal`), as far as the scan
    /// shows; `None` when it would update it, or when the option is off.
    /// The receiver checks again for itself, and finds what the scan cannot
    /// show: an ACL the copy does not copy, a file capability, a file that
    /// will not open for writing.
    pub(super) fn in_place_update_refusal(
        &mut self,
        (dst, rel): (&[u8], &[u8]),
        source: &Entry,
        destination: &Entry,
    ) -> Option<crate::proto::ReplaceReason> {
        use crate::proto::ReplaceReason::*;
        if !self.opts.inplace_update || destination.kind != Kind::File {
            return None;
        }
        if destination.nlink != 1 {
            return Some(OtherNames);
        }
        if !self.opts.destination_link_counts_trusted.load(Relaxed) {
            return Some(UntrustedFilesystem);
        }
        let meta = self.opts.metadata_for(rel, source);
        let flags = self.opts.flags_for(rel);
        // The file must be owned as the files the receiver creates show, or,
        // for root, already by the owner and group it ends with: without -o
        // or -g, those a new file would get (`vouch::owner_vouches`). Its
        // owner could read what is written. Without the receiving account,
        // or whom its files show, the receiver decides alone.
        self.ask_about_receiver(dst);
        let receiver = self.receiver_uid().ok();
        if let Some(uid) = receiver {
            let dry_run = self.opts.dry_run;
            let new_file = self.new_file_owner(dst);
            if self.preview_untrusted_links(dst, destination.dev, new_file) {
                return Some(UntrustedFilesystem);
            }
            let created = new_file.and_then(|new_file| new_file.owner.or(dry_run.then_some(uid)));
            let owner = match (created, new_file) {
                (Some(created), Some(new_file)) if uid == 0 => {
                    let final_owner = if flags & flags::OWNER != 0 {
                        meta.uid
                    } else {
                        created
                    };
                    destination.uid != final_owner
                        || if flags & flags::GROUP != 0 {
                            destination.gid != meta.gid
                        } else {
                            self.new_file_group_may_differ(dst, destination.gid, new_file)
                        }
                }
                (Some(created), _) => destination.uid != created,
                (None, _) => false,
            };
            if owner {
                return Some(Owner);
            }
        }
        let mode = if flags & flags::MODE != 0 {
            meta.mode
        } else {
            destination.mode
        };
        if destination.mode & 0o6000 != 0
            || mode & 0o6000 != 0
            || meta.inode_metadata.as_deref().is_some_and(|inode| {
                inode.privileged_attributes_differ(destination.inode_metadata.as_deref())
            })
        {
            return Some(Privileges);
        }
        if destination.mode & 0o777 & !mode != 0
            || (flags & flags::GROUP != 0
                && destination.gid != meta.gid
                && destination.mode & 0o060 != 0)
            || meta
                .inode_metadata
                .as_deref()
                .is_some_and(|inode| inode.acl_differs(destination.inode_metadata.as_deref()))
        {
            return Some(WiderPermissions);
        }
        // Its own owner cannot open it for writing without owner write
        // permission; root can.
        if receiver.is_some_and(|uid| uid != 0) && destination.mode & 0o200 == 0 {
            return Some(NotWritable);
        }
        None
    }

    /// An existing exact file skips the directory capacity check. A preview
    /// still needs to know if one link means the file has no other names.
    /// Reuse the ownership query, and only its answer for this device.
    fn preview_untrusted_links(
        &mut self,
        dst: &[u8],
        dev: u64,
        new_file: Option<crate::proto::NewFileOwner>,
    ) -> bool {
        if !self.opts.dry_run || dst != self.dst_root {
            return false;
        }
        if !self.opts.restricted_receiver {
            return new_file.is_some_and(|file| file.untrusted_links_on == Some(dev));
        }
        // A signed receiver selects the directory itself. It already
        // reported its filesystem at setup except with --only-existing.
        if !self.opts.existing {
            return false;
        }
        self.announce_before_asking(true);
        let untrusted = destination_filesystem_info(&mut *self.dst, false, None)
            .ok()
            .flatten()
            .is_some_and(|info| info.device == dev && !info.link_counts_trusted);
        if untrusted {
            // Enqueuing the replacement checks this same file again.
            self.opts
                .destination_link_counts_trusted
                .store(false, Relaxed);
        }
        untrusted
    }

    /// Who a file the receiver creates in the destination belongs to,
    /// asked once, of the directory `dst` is in. A preview asks without
    /// letting the receiver create anything anyone could see.
    fn new_file_owner(&mut self, dst: &[u8]) -> Option<crate::proto::NewFileOwner> {
        if self.new_file_owner.is_none() {
            let request = self.new_file_owner_request(dst)?;
            self.announce_before_asking(true);
            let response = self.dst.call(request).ok()?;
            self.new_file_owner = new_file_owner_reply(response);
        }
        self.new_file_owner
    }

    fn new_file_owner_request(&self, dst: &[u8]) -> Option<Request> {
        if self.opts.restricted_receiver && dst == self.dst_root {
            // The grant for an exact file excludes observations of its parent.
            return None;
        }
        Some(Request::NewFileOwner {
            // Exact placement retains the parent, including "." for a bare name.
            path: parent_path(dst),
            probe: !self.opts.dry_run,
            check_link_counts: self.opts.dry_run && dst == self.dst_root,
        })
    }

    /// Ask for the receiving account and for `new_file_owner` in one round
    /// trip, if neither is known yet. What this does not learn is asked again.
    fn ask_about_receiver(&mut self, dst: &[u8]) {
        if self.receiver_uid.is_some() || self.new_file_owner.is_some() {
            return;
        }
        let Some(request) = self.new_file_owner_request(dst) else {
            return;
        };
        self.announce_before_asking(true);
        let Ok(account) = self.dst.send_pending(Request::ReceiverUser) else {
            return;
        };
        let owner = self.dst.send_pending(request);
        if let Ok(Response::ReceiverUser(uid)) = self.dst.take_reply(account) {
            self.receiver_uid = Some(uid);
        }
        if let Ok(response) = owner.and_then(|owner| self.dst.take_reply(owner)) {
            self.new_file_owner = new_file_owner_reply(response);
        }
    }

    /// Whether a file a root receiver creates at `dst` might get a group
    /// other than `group`, as `fsops::apply::group_may_differ` judges it on
    /// the receiver's platform: from its directory's group and, on Linux,
    /// set-group-ID bit, read once per directory, and the receiver's group.
    fn new_file_group_may_differ(
        &mut self,
        dst: &[u8],
        group: u32,
        new_file: crate::proto::NewFileOwner,
    ) -> bool {
        // An exact file is the only destination. Its owner query already
        // inspected the parent, including "." for a bare name.
        let directory = if dst == self.dst_root {
            new_file.parent_group
        } else {
            let Some(parent) = super::directory_stream::parent_of(dst) else {
                return true;
            };
            match self.parent_groups.get(parent) {
                Some(directory) => *directory,
                None => {
                    self.announce_before_asking(true);
                    self.read_parent_groups(parent.to_vec())
                }
            }
        };
        match directory {
            None => true,
            Some((parent_group, _)) if new_file.directory_group => parent_group != group,
            Some((parent_group, parent_mode)) => {
                parent_group != group || (parent_mode & 0o2000 == 0 && new_file.group != group)
            }
        }
    }

    /// Read the group and mode of the directory `parent` into
    /// `parent_groups`, and with it, in the same request, those of the
    /// other directories the leaves being planned may ask about
    /// (`leaf_parents`): a tree of small directories otherwise waits a
    /// round trip for each. A directory that cannot be read counts as
    /// missing, so a file there is replaced. This is a plain lookup, not
    /// the planner's own (`Planner::stat_many`): that one fails as a whole
    /// when a `--copy-if` copy sees an entry change between its two reads,
    /// as these directories do while workers publish into them.
    fn read_parent_groups(&mut self, parent: PathBytes) -> Option<(u32, u32)> {
        let mut parents = std::mem::take(&mut self.leaf_parents);
        parents.push(parent.clone());
        parents.sort_unstable();
        parents.dedup();
        let stats = look_up_many(&mut *self.dst, parents.clone()).unwrap_or_default();
        let mut stats = stats.iter();
        for path in parents {
            let directory = stats
                .next()
                .and_then(LookedUp::found)
                .filter(|entry| entry.kind == Kind::Dir)
                .map(|entry| (entry.gid, entry.mode));
            self.parent_groups.insert(path, directory);
        }
        self.parent_groups.get(&parent).copied().flatten()
    }

    /// Sort existing directories whose owner lacks write or search
    /// permission, using the modes and owners the destination scan already
    /// read. A dry run cannot look inside an owned one without search
    /// permission: it reports it as not inspected and returns it, so its
    /// contents are skipped. Without temporary access, the others are noted
    /// for the first change planned inside them.
    fn check_directory_access(
        &mut self,
        candidates: Vec<(PathBytes, Entry)>,
        needed: crate::cli::WidenDirs,
    ) -> Result<Vec<PathBytes>> {
        let mut uninspected = Vec::new();
        let hint = self.opts.may_suggest_directory_access();
        if !(hint || self.opts.dry_run) {
            return Ok(uninspected);
        }
        for (path, entry) in candidates {
            // Without the hint, only a preview's unsearchable directories matter.
            if entry.kind != Kind::Dir
                || entry.mode & 0o300 == 0o300
                || !hint && entry.mode & 0o100 != 0
                || self.opts.access_limited.lock().unwrap().contains_key(&path)
                || self.access_reported.contains(&path)
                || self.opts.access_noted.lock().unwrap().contains(&path)
                || !self.receiver_owns(&entry)?
            {
                continue;
            }
            if self.opts.dry_run && entry.mode & 0o100 == 0 {
                self.access_reported.insert(path.clone());
                self.progress.error_classified(
                    &format!(
                        "syq: {}: not inspected: you own this directory, but it lacks owner search permission{}",
                        display(&path),
                        match self.opts.hint_for(needed).filter(|_| hint) {
                            Some(hint) => format!("; {}", self.opts.said_once(hint)),
                            None => String::new(),
                        }
                    ),
                    Some("io"),
                    Some("permission_denied"),
                );
                uninspected.push(path);
            } else if hint && self.opts.hint_for(needed).is_some() {
                // A mode that already widens `needed` leaves nothing to name.
                self.opts
                    .access_limited
                    .lock()
                    .unwrap()
                    .insert(path, (entry.mode, needed));
            }
        }
        Ok(uninspected)
    }

    /// Report, once and before the first change planned at `path`, that its
    /// directory is owned but lacks the owner permission the change needs.
    pub(super) fn note_directory_change(&mut self, path: &[u8], replaces_entry: bool) {
        self.opts
            .note_directory_change(self.progress, path, replaces_entry);
    }

    fn prepare_container_access(&mut self) -> Result<()> {
        if let Some((path, condition, access)) = self.container_access.take() {
            self.widen_directories(vec![(path, condition)], access)?;
        }
        Ok(())
    }

    /// The owner permission a directory the copy fills needs: write and
    /// search to change its entries, and read when pruning lists it.
    fn fill_access(&self) -> u32 {
        if self.opts.delete {
            0o700
        } else {
            0o300
        }
    }

    fn prepare_existing_directories(&mut self, mut paths: Vec<PathBytes>) -> Result<()> {
        if !self.opts.widens_inside_copy() {
            return Ok(());
        }
        let fill = self.fill_access();
        self.assert_mutation_root()?;
        // Nothing is changed beneath what could not be looked at, as nothing goes there.
        paths.retain(|path| !self.under_blocked_directory(path));
        let mut unread = std::collections::HashSet::new();
        paths.sort_by(|a, b| {
            a.iter()
                .filter(|&&c| c == b'/')
                .count()
                .cmp(&b.iter().filter(|&&c| c == b'/').count())
                .then(a.cmp(b))
        });
        paths.dedup();
        for depth in paths.chunk_by(|a, b| {
            a.iter().filter(|&&c| c == b'/').count() == b.iter().filter(|&&c| c == b'/').count()
        }) {
            for chunk in depth.chunks(1000) {
                let is_open = |path: &&PathBytes| !Self::under_any(&unread, path, &self.dst_root);
                let chunk: Vec<_> = chunk.iter().filter(is_open).cloned().collect();
                let stats = self.stat_many(chunk.clone())?;
                let directories: Vec<_> = chunk
                    .iter()
                    .zip(stats)
                    .filter_map(|(path, entry)| {
                        // It is reported once it is planned.
                        if let LookedUp::Unread(error) = &entry {
                            unread.insert(path.clone());
                            let unprepared = &mut self.unprepared_directories;
                            unprepared.insert(path.clone(), error.clone());
                        }
                        let entry = entry
                            .found()
                            .filter(|entry| entry.kind == Kind::Dir && entry.mode & fill != fill)?;
                        Some((path.clone(), directory_fingerprint(entry)))
                    })
                    .collect();
                if directories.is_empty() {
                    continue;
                }
                self.widen_directories(directories, fill)?;
            }
        }
        Ok(())
    }

    fn widen_directories(
        &mut self,
        directories: Vec<(PathBytes, TargetCondition)>,
        access: u32,
    ) -> Result<()> {
        widen_directory_batch(
            &mut *self.dst,
            self.opts,
            self.progress,
            &mut self.directory_restorations,
            directories,
            access,
        )
        .map(|_| ())
    }

    pub(super) fn apply_deferred(&mut self, aborted: bool) -> Result<()> {
        if self.directory_restorations.is_empty() && (aborted || self.deferred.is_empty()) {
            return Ok(());
        }
        let quiet = std::mem::replace(&mut self.restorations_attempted, true);
        let sent = self.dst.requests_sent();
        let behind_removals = self.behind_removals.take();
        let behind_removals = behind_removals.filter(|(at, _)| sent == Some(*at));
        let behind_files = self
            .applied_behind_files()
            .or(behind_removals.map(|(_, response)| response))
            .filter(|_| !aborted);
        if behind_files.is_none() {
            self.assert_mutation_root_since()?;
        }
        let mut d = if aborted {
            Vec::new()
        } else {
            std::mem::take(&mut self.deferred)
        };
        d = one_change_each(d);
        // Without -p the receiver restores the modes of the directories it
        // widened itself.
        let restoration_flags = if self.opts.perms {
            flags::MODE
        } else {
            flags::RECEIVER_MODE
        };
        // Keep each saved mode until its restoration succeeds, so that an
        // early error still restores it when the planner is dropped.
        let mut remaining = self.directory_restorations.clone();
        for (path, meta, flags, _, condition) in &mut d {
            if let Some(saved) = remaining.remove(path) {
                if *flags & (flags::MODE | flags::RECEIVER_MODE) == 0 {
                    meta.mode = saved.mode;
                    *flags |= restoration_flags;
                }
                *condition = TargetCondition::Matches {
                    dev: saved.dev,
                    ino: saved.ino,
                };
            }
        }
        for (path, saved) in remaining {
            let depth = path.iter().filter(|&&c| c == b'/').count();
            d.push((
                path,
                Meta {
                    mode: saved.mode,
                    uid: 0,
                    gid: 0,
                    mtime: 0,
                    mtime_nsec: 0,
                    inode_metadata: None,
                },
                restoration_flags,
                depth,
                TargetCondition::Matches {
                    dev: saved.dev,
                    ino: saved.ino,
                },
            ));
        }
        d.retain(|(_, _, flags, _, _)| *flags != 0);
        d.sort_by(|a, b| b.3.cmp(&a.3));
        #[cfg(debug_assertions)]
        if !d.is_empty() {
            crate::fsops::test_race_barrier(
                "SYQ_TEST_DIRECTORY_METADATA_READY_FILE",
                "SYQ_TEST_DIRECTORY_METADATA_CONTINUE_FILE",
                "final directory metadata",
            )?;
        }
        // A scan takes the replies to the lookups it sent early when it
        // ends. One that panicked leaves them unanswered, and this pass then
        // runs as the planner is dropped: their replies are taken first, as
        // with these requests they would be more than the connection lets
        // wait.
        self.withdraw_early_lookups();
        // The receiver runs requests in the order sent, so several can await
        // their replies without a later one's changes overtaking an earlier
        // one's (`directory_metadata_batch_len`).
        let unanswered = self.dst.reply_queue().map_or(1, |replies| {
            replies.min(super::directory_stream::REQUESTS_IN_FLIGHT)
        });
        let mut requests = DirectoryMetadataRequests::new(&d);
        let mut in_flight = std::collections::VecDeque::new();
        if !aborted {
            // It is one request then.
            let is_one = !d.is_empty() && directory_metadata_batch_len(&d) == d.len();
            let ahead = || self.applied_ahead(&d).filter(|_| is_one);
            let early = behind_files.or_else(ahead);
            if let Some(response) = early {
                if let Some((directories, _)) = requests.next() {
                    in_flight.push_back((crate::conn::PendingReply::Ready(response), directories));
                }
            }
        }
        // What ends the pass early. Nothing more is sent, and the requests
        // already sent are still answered: they have changed the directories
        // they name.
        let mut failure = None;
        // A reply was no `Apply` result, so the replies after it may not be
        // their requests'. They are taken, to leave the connection as it
        // was, and not read.
        let mut unmatched = false;
        loop {
            while failure.is_none() && in_flight.len() < unanswered {
                let Some((directories, ops)) = requests.next() else {
                    break;
                };
                // Tests count each request's directories and the requests
                // still unanswered when it is sent.
                #[cfg(debug_assertions)]
                let _ = crate::fsops::record_test_event(
                    "SYQ_TEST_DIRECTORY_METADATA_REQUESTS",
                    format_args!("{} {}", ops.len(), in_flight.len()),
                );
                match self.dst.send_pending(Request::Apply { ops }) {
                    Ok(reply) => in_flight.push_back((reply, directories)),
                    Err(error) => failure = Some(error),
                }
            }
            let Some((reply, directories)) = in_flight.pop_front() else {
                break;
            };
            let response = match self.dst.take_reply(reply) {
                Ok(response) => response,
                // No usable reply came: the connection is lost or out of
                // step, so the replies after it are not waited for.
                Err(error) => return Err(failure.unwrap_or(error)),
            };
            if unmatched {
                continue;
            }
            let results = match self.applied_results(response, directories.len()) {
                Ok(results) => results,
                Err(error) => {
                    failure.get_or_insert(error);
                    unmatched = true;
                    continue;
                }
            };
            let capacity_error =
                first_capacity_error(results.iter().filter_map(|r| r.as_ref().err()));
            for ((path, ..), result) in directories.iter().zip(results) {
                let mut outcome = match result {
                    Ok(Applied::Metadata(outcome)) => outcome,
                    Ok(Applied::Done) => {
                        failure.get_or_insert_with(|| {
                            anyhow::anyhow!("receiver omitted directory metadata outcome")
                        });
                        continue;
                    }
                    Err(error) => {
                        if !quiet {
                            let dst = if self.implicit_dirs.contains(path) {
                                None
                            } else if !aborted
                                && self.selected_root_metadata
                                && path == &self.dst_root
                            {
                                Some(b"".as_slice())
                            } else {
                                strip_dst_root(path, &self.dst_root)
                            };
                            self.report_metadata_failure(dst, DeclaredKind::Dir, &error);
                        }
                        continue;
                    }
                };
                outcome.changed |= self.opts.done_ahead.changed(path);
                self.directory_restorations.remove(path);
                if !aborted {
                    if let Some(changes) = self.dry_run_changes.metadata_directories.remove(path) {
                        changes
                            .directory(outcome)
                            .settled(self.opts, self.progress, || {
                                self.opts.display_directory(path)
                            });
                    }
                }
            }
            if let Some(error) = capacity_error {
                failure.get_or_insert_with(|| {
                    endpoint_error(error).context("apply destination changes")
                });
            }
        }
        failure.map_or(Ok(()), Err)
    }
}

/// Whether lookups of batches report what keeps an entry from being
/// inspected.
pub(super) fn looks_up_strictly(opts: &Opts) -> bool {
    opts.expressions.update.is_some() || opts.strict_preview()
}

/// What a comparison has told of a place, if it has told that.
type Compared = Option<Option<Entry>>;

/// The places that have to be looked up.
fn unknown<'p>(
    known: &[Compared],
    places: impl Iterator<Item = (&'p PathBytes, &'p Entry)>,
) -> Vec<&'p PathBytes> {
    let places = places.enumerate();
    let places = places.filter(|(index, _)| known.get(*index).is_none_or(Option::is_none));
    places.map(|(_, (path, _))| path).collect()
}

/// What is at each place, from what was `known` and what was `found` at the others.
fn fill_in(known: Vec<Compared>, found: Vec<LookedUp>) -> Vec<LookedUp> {
    if known.is_empty() {
        return found;
    }
    let mut found = found.into_iter();
    let mut next = || {
        let found = found.next();
        found.unwrap_or_else(|| LookedUp::Unread("nothing was said about it".into()))
    };
    let known = known.into_iter();
    known
        .map(|known| known.map_or_else(&mut next, LookedUp::from))
        .collect()
}

/// A lookup of a whole batch. The receiver answers for the `others` only if
/// nothing else is in the place of a directory, since replacing that can change
/// what is found. A preview changes nothing, so it asks for everything in the
/// same way.
pub(super) fn batch_lookup(
    opts: &Opts,
    directories: &[PathBytes],
    others: &[PathBytes],
) -> Option<Request> {
    let strict = looks_up_strictly(opts);
    if opts.dry_run {
        return Request::plan_batch(&[directories, others].concat(), &[], strict);
    }
    Request::plan_batch(directories, others, strict)
}

/// Whether an ignore pattern matches the same names from any directory, so a
/// subtree can be walked on its own: it names no path with a `/` other than a
/// trailing one.
fn ignore_pattern_is_unanchored(pattern: &str) -> bool {
    let pattern = pattern.trim();
    let pattern = pattern.strip_prefix('!').unwrap_or(pattern);
    !pattern.trim_end_matches('/').contains('/')
}

/// Strict destination lookups that survive denials. When a batch is denied,
/// its paths are looked up again in halves to find the denied ones; each
/// one's parent directory goes into `blocked` and to `report`, and paths
/// beneath a blocked directory are skipped, reading as absent.
pub(super) fn inspect_tolerating_denials(
    conn: &mut dyn Conn,
    paths: &[PathBytes],
    dst_root: &[u8],
    blocked: &mut std::collections::HashSet<PathBytes>,
    report: &mut dyn FnMut(&[u8], &anyhow::Error),
) -> Result<Vec<Option<Entry>>> {
    let mut results = vec![None; paths.len()];
    let visible: Vec<usize> = (0..paths.len())
        .filter(|&index| !Planner::under_any(blocked, &paths[index], dst_root))
        .collect();
    if visible.is_empty() {
        return Ok(results);
    }
    let batch = visible.iter().map(|&index| paths[index].clone()).collect();
    match inspect_destination_paths(conn, batch, "inspect destination for preview") {
        Ok(entries) => {
            for (&index, entry) in visible.iter().zip(entries) {
                results[index] = entry;
            }
        }
        Err(error) if os_kind_of(&error) == Some("permission_denied") => {
            if let [index] = visible[..] {
                let parent = parent_path(&paths[index]);
                report(&parent, &error);
                blocked.insert(parent);
            } else {
                let (first, second) = visible.split_at(visible.len() / 2);
                for half in [first, second] {
                    let subset: Vec<PathBytes> =
                        half.iter().map(|&index| paths[index].clone()).collect();
                    let entries =
                        inspect_tolerating_denials(conn, &subset, dst_root, blocked, report)?;
                    for (&index, entry) in half.iter().zip(entries) {
                        results[index] = entry;
                    }
                }
            }
        }
        Err(error) => return Err(error),
    }
    Ok(results)
}

/// Whether the receiving account, asked once into `cache`, owns `entry`.
/// Root needs no access changes.
fn receiver_owns(dst: &mut dyn Conn, cache: &mut Option<u32>, entry: &Entry) -> Result<bool> {
    let uid = receiver_uid(dst, cache)?;
    Ok(uid != 0 && uid == entry.uid)
}

/// The receiving account's user ID, asked once into `cache`.
fn receiver_uid(dst: &mut dyn Conn, cache: &mut Option<u32>) -> Result<u32> {
    if let Some(uid) = *cache {
        return Ok(uid);
    }
    let uid = match ok(dst.call(Request::ReceiverUser)?, "receiving account")? {
        Response::ReceiverUser(uid) => uid,
        other => bail!("unexpected receiving account response {other:?}"),
    };
    *cache = Some(uid);
    Ok(uid)
}

/// Temporarily add owner access to `directories` and remember the original
/// modes of those actually changed; returns how many changed. The receiver
/// widens only owned directories, never as root.
pub(super) fn widen_directory_batch(
    dst: &mut dyn Conn,
    opts: &Opts,
    progress: &Progress,
    restorations: &mut std::collections::HashMap<PathBytes, crate::proto::DirectoryMode>,
    directories: Vec<(PathBytes, TargetCondition)>,
    access: u32,
) -> Result<usize> {
    let mut widened = 0;
    // A grant that bars widening the copy's directories leaves only the
    // directory the copy goes into to ask for: the receiver would refuse the
    // whole request for another, and the copy with it.
    let barred = opts.keep_bars_widening();
    let directories: Vec<_> = directories
        .into_iter()
        .filter(|(path, _)| !barred || opts.outer_directory.get() == Some(path))
        .collect();
    // At most 1,000 go together, fewer when their failures, each naming its
    // directory, could overfill the reply.
    for batch in reply_sized(directories, 1000, |(path, _)| {
        crate::proto::failed_path_hint(path)
    }) {
        let names: Vec<_> = batch.iter().map(|(path, _)| path.clone()).collect();
        let response = ok(
            dst.call(Request::WidenDirectories {
                directories: batch,
                // Without -p the receiver restores the modes it saves.
                remember: !opts.perms,
                access,
            })?,
            "prepare directory permissions",
        )?;
        let Response::WidenedDirectories(results) = response else {
            bail!("unexpected directory access response {response:?}");
        };
        anyhow::ensure!(
            results.len() == names.len(),
            "directory access response count mismatch"
        );
        for (path, result) in names.into_iter().zip(results) {
            match result {
                // A directory widened again, for more permission, is
                // restored to the mode it had before the first time.
                Ok(Some(mode)) => {
                    restorations.entry(path).or_insert(mode);
                    widened += 1;
                }
                Ok(None) => {}
                Err(error) => progress.error_classified(
                    &format!(
                        "syq: {}: {}",
                        display(&path),
                        opts.wire_error_message(&error)
                    ),
                    Some("io"),
                    wire_os_kind(&error),
                ),
            }
        }
    }
    Ok(widened)
}

fn directory_fingerprint(entry: &Entry) -> TargetCondition {
    TargetCondition::MatchesFingerprint {
        dev: entry.dev,
        ino: entry.ino,
        ctime: entry.ctime,
        ctime_nsec: entry.ctime_nsec,
    }
}

/// Merge a later directory metadata entry into an earlier one for the same
/// directory, as applying the earlier and then the later would leave it: each
/// field the later one sets replaces the earlier value, and the rest stay.
fn merge_directory_metadata(
    earlier: &mut (PathBytes, Meta, u8, usize, TargetCondition),
    later: &mut (PathBytes, Meta, u8, usize, TargetCondition),
) {
    let (_, meta, flags, _, _) = earlier;
    let (_, later_meta, later_flags, _, _) = later;
    let replaced = |field: u8, required: u8, flags: &mut u8| {
        *flags = *flags & !(field | required) | *later_flags & (field | required);
    };
    if *later_flags & flags::MODE_MASK != 0 {
        meta.mode = later_meta.mode;
        replaced(flags::MODE_MASK, 0, flags);
    }
    if *later_flags & flags::OWNER != 0 {
        meta.uid = later_meta.uid;
        replaced(flags::OWNER, flags::REQUIRE_OWNER, flags);
    }
    if *later_flags & flags::GROUP != 0 {
        meta.gid = later_meta.gid;
        replaced(flags::GROUP, flags::REQUIRE_GROUP, flags);
    }
    if *later_flags & flags::TIMES != 0 {
        meta.mtime = later_meta.mtime;
        meta.mtime_nsec = later_meta.mtime_nsec;
        *flags |= flags::TIMES;
    }
    if let Some(later_inode) = later_meta.inode_metadata.take() {
        match &mut meta.inode_metadata {
            Some(inode) => inode.overlay(*later_inode),
            None => meta.inode_metadata = Some(later_inode),
        }
    }
}

/// A directory's final metadata: its path, the metadata and which of it to
/// set (`flags`), its depth, and the directory it must still be.
type DirectoryMetadata = (PathBytes, Meta, u8, usize, TargetCondition);

/// The most the failure of a directory metadata, file metadata or link
/// operation adds to its reply (`proto::failed_set_meta_hint`): a link's
/// error may name the name it links to as well as its own.
fn failed_metadata_hint(op: &Op) -> usize {
    match op {
        Op::SetMeta { path, meta, .. } | Op::SetFileMetaIfSame { path, meta, .. } => {
            crate::proto::failed_set_meta_hint(path, meta)
        }
        Op::Hardlink { path, source, .. } => {
            crate::proto::failed_path_hint(path) + crate::proto::failed_path_hint(source)
        }
        op => crate::proto::failed_path_hint(apply_path(op)),
    }
}

/// `items` in order, as consecutive parts of at most `most`, each ending
/// before the failures of all its operations (by `hint`) could overfill a
/// reply (`proto::METADATA_REPLY_BYTES`). Each part holds at least one.
fn reply_sized_slices<T>(
    mut items: &[T],
    most: usize,
    hint: impl Fn(&T) -> usize,
) -> impl Iterator<Item = &[T]> {
    std::iter::from_fn(move || {
        if items.is_empty() {
            return None;
        }
        let mut reply = 0usize;
        let len = items
            .iter()
            .take(most)
            .position(|item| {
                reply = reply.saturating_add(hint(item));
                reply > crate::proto::METADATA_REPLY_BYTES
            })
            .map_or(items.len().min(most), |index| index.max(1));
        let (part, rest) = items.split_at(len);
        items = rest;
        Some(part)
    })
}

/// The batches, each with its level, that the next request removes: one, or as
/// many `together` as `REMOVALS_PER_REQUEST` and the size of a request allow.
fn next_removals<'a>(
    batches: &mut std::iter::Peekable<impl Iterator<Item = (usize, &'a [Removal])>>,
    together: bool,
) -> Vec<(usize, &'a [Removal])> {
    let mut request = Vec::new();
    let (mut entries, mut bytes) = (0, 0);
    while let Some(batch) = batches.next_if(|(_, items)| {
        entries += items.len();
        bytes += items.iter().map(|(path, _)| path.len() + 64).sum::<usize>();
        request.is_empty()
            || together
                && entries <= REMOVALS_PER_REQUEST
                && bytes <= crate::proto::METADATA_BATCH_BYTES
    }) {
        request.push(batch);
    }
    request
}

/// `reply_sized_slices` for items to send, moved rather than copied.
fn reply_sized<T>(items: Vec<T>, most: usize, hint: impl Fn(&T) -> usize) -> Vec<Vec<T>> {
    let lengths: Vec<usize> = reply_sized_slices(&items, most, hint)
        .map(<[T]>::len)
        .collect();
    if lengths.len() <= 1 {
        return (!items.is_empty()).then_some(items).into_iter().collect();
    }
    let mut items = items.into_iter();
    lengths
        .into_iter()
        .map(|len| items.by_ref().take(len).collect())
        .collect()
}

/// Split `ops` in halves until each part's request fits the metadata frame
/// budget, keeping their order.
fn request_sized(mut ops: Vec<Op>) -> Vec<Vec<Op>> {
    if ops.len() > 1
        && ops.iter().map(Op::size_hint).sum::<usize>() > crate::proto::METADATA_BATCH_BYTES
    {
        let tail = ops.split_off(ops.len() / 2);
        let mut parts = request_sized(ops);
        parts.extend(request_sized(tail));
        return parts;
    }
    vec![ops]
}

fn new_file_owner_reply(response: Response) -> Option<crate::proto::NewFileOwner> {
    match ok(response, "new file owner").ok()? {
        Response::NewFileOwner(owner) => Some(owner),
        _ => None,
    }
}

/// Metadata or link operations of a kind that each used to go in a request
/// of its own, such as hard-link representatives' checks and links, as the
/// requests they go in: each small enough that the failures of all its
/// operations would fit its reply (`reply_sized`), and its request its
/// frame (`request_sized`).
pub(super) fn metadata_requests(ops: Vec<Op>) -> Vec<Vec<Op>> {
    reply_sized(ops, usize::MAX, failed_metadata_hint)
        .into_iter()
        .flat_map(request_sized)
        .collect()
}

/// The final metadata of a selected directory, whose time is `current` now if
/// that is known, or which was `created` by the copy, but not as a private root.
pub(super) fn final_directory_metadata(
    opts: &Opts,
    dst_rel: &[u8],
    source: &Entry,
    current: Option<(i64, u32)>,
    created: bool,
) -> (Meta, u8) {
    let mut meta = opts.metadata_for(dst_rel, source);
    if !created {
        let flags = opts.matching_flags_for(dst_rel);
        // A child write can disturb a directory time the preview already
        // accepted. Restore that time at its original precision. A mapping's
        // explicit time must still win.
        if let Some(current) = current.filter(|current| {
            flags & flags::TIMES != 0
                && !opts.rsync_creation
                && opts.mtime_matches((meta.mtime, meta.mtime_nsec), *current)
                && opts
                    .mapping_metadata
                    .get(dst_rel)
                    .is_none_or(|m| m.mtime.is_none())
        }) {
            (meta.mtime, meta.mtime_nsec) = current;
        }
        return (meta, flags);
    }
    let mut flags = opts.flags_for(dst_rel);
    // Existing directories need no mode operation unless metadata was
    // requested. Actual temporary changes are merged later. A new directory was
    // created with owner access to fill it; `syq rsync` gives a source without
    // that access its own mode back, limited as its creation limits it, as rsync
    // does. Native cp leaves it the owner access, so a later copy can update it.
    if flags & flags::MODE == 0 && opts.rsync_creation && source.mode & 0o700 != 0o700 {
        meta.mode = source.mode & 0o777;
        flags |= flags::RECEIVER_MODE;
    }
    (meta, flags)
}

/// The final metadata as one change for each directory. Several sources can give
/// one directory metadata, in source order. The receiver applies a batch in
/// parallel, so each directory gets one change that leaves it as applying them
/// in turn would.
fn one_change_each(mut metadata: Vec<DirectoryMetadata>) -> Vec<DirectoryMetadata> {
    metadata.sort_by(|a, b| b.3.cmp(&a.3).then_with(|| a.0.cmp(&b.0)));
    metadata.dedup_by(|later, earlier| {
        later.0 == earlier.0 && {
            merge_directory_metadata(earlier, later);
            true
        }
    });
    metadata
}

/// The final directory metadata still to send, deepest first, as the
/// requests it goes in: each with the directories it changes. Only the
/// metadata of the request being sent is copied.
struct DirectoryMetadataRequests<'a> {
    pending: &'a [DirectoryMetadata],
}

impl<'a> DirectoryMetadataRequests<'a> {
    fn new(pending: &'a [DirectoryMetadata]) -> Self {
        Self { pending }
    }
}

impl<'a> Iterator for DirectoryMetadataRequests<'a> {
    type Item = (&'a [DirectoryMetadata], Vec<Op>);

    fn next(&mut self) -> Option<Self::Item> {
        if self.pending.is_empty() {
            return None;
        }
        let (batch, rest) = self
            .pending
            .split_at(directory_metadata_batch_len(self.pending));
        self.pending = rest;
        let ops = batch
            .iter()
            .map(|(path, meta, flags, _, condition)| Op::SetMeta {
                path: path.clone(),
                meta: meta.clone(),
                flags: *flags,
                condition: *condition,
                directory: true,
            })
            .collect();
        Some((batch, ops))
    }
}

/// Directories whose final metadata goes in one request: as many as one
/// request creates at its largest on a network filesystem
/// (`directory_stream`).
const DIRECTORIES_PER_REQUEST: usize = 4096;

fn directories_per_request() -> usize {
    // Debug tests lower this to exercise multi-request final metadata
    // pipelining without creating tens of thousands of directories.
    #[cfg(debug_assertions)]
    if let Some(limit) = std::env::var("SYQ_TEST_FINAL_METADATA_BATCH")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|&limit| limit > 0)
    {
        return limit.min(DIRECTORIES_PER_REQUEST);
    }
    DIRECTORIES_PER_REQUEST
}

/// How many of `entries`, deepest first, go in the next request.
///
/// Ordinary metadata fills a request, even across directory depths. Only a
/// mode that removes search access needs to wait for deeper operations: it
/// goes in a later request, which the receiver runs once the earlier ones
/// are done.
///
/// A request also ends before its operations pass the request budget
/// (`proto::METADATA_BATCH_BYTES`), which preserved attribute values can
/// fill, and before the failures of all of them could overfill its reply
/// (`proto::METADATA_REPLY_BYTES`). Each failure's error names its
/// directory, so a request of very long paths holds fewer.
fn directory_metadata_batch_len(entries: &[DirectoryMetadata]) -> usize {
    let maximum = entries.len().min(directories_per_request());
    let deepest = entries[0].3;
    let (mut request, mut reply) = (0, 0);
    entries[..maximum]
        .iter()
        .enumerate()
        .position(|(index, (path, meta, flags, depth, _))| {
            request += crate::proto::set_meta_size_hint(path, meta);
            reply += crate::proto::failed_set_meta_hint(path, meta);
            // The first always goes: it is as deep as itself, and a request
            // carries at least one operation.
            (index > 0
                && (request > crate::proto::METADATA_BATCH_BYTES
                    || reply > crate::proto::METADATA_REPLY_BYTES))
                || (*depth < deepest
                    && flags & (flags::MODE | flags::RECEIVER_MODE) != 0
                    && meta.mode & 0o100 == 0)
        })
        .unwrap_or(maximum)
}

/// A destination ancestor directory without selected source metadata: created
/// with receiver defaults (mode through the umask, natural mtime; see
/// `Planner::implicit_dirs`).
pub(super) fn implicit_dir_entry(path: PathBytes) -> Entry {
    Entry {
        path,
        kind: Kind::Dir,
        size: 0,
        mtime: 0,
        mtime_nsec: 0,
        mode: 0o777,
        uid: 0,
        gid: 0,
        rdev: 0,
        dev: 0,
        ino: 0,
        ctime: 0,
        atime: Default::default(),
        inode_metadata: None,
        nlink: 1,
        ctime_nsec: 0,
        link: None,
    }
}

/// Destination operations collected while classifying one batch of leaves.
/// Each entry of `names` owns two consecutive entries of `ops`: the creation
/// and then its metadata.
#[derive(Default)]
struct LeafOps {
    ops: Vec<Op>,
    names: Vec<QueuedLeafOp>,
    // Metadata-only operations retain the same retry identity as content copies.
    meta_fixes: Vec<MetaFix>,
}

/// A metadata-only change to an existing destination entry.
struct MetaFix {
    op: Op,
    dst_rel: PathBytes,
    kind: DeclaredKind,
    /// How to copy a file the receiver will not change in place instead.
    replacement: Option<Box<Replacement>>,
}

/// A planned file copy, kept for a file planned to keep its contents in case
/// the receiver will not change its metadata in place: it is then copied and
/// replaced (`fsops::vouch`).
struct Replacement {
    inode_changed: bool,
    source: (PathBytes, RegisteredPath),
    dst: PathBytes,
    dst_rel: PathBytes,
    entry: Entry,
    destination: Entry,
}

/// A queued symlink/special creation: the display string for -v plus the
/// machine-readable identity `--results` records need.
pub(super) struct QueuedLeafOp {
    pub(super) dst_rel: PathBytes,
    pub(super) action: &'static str,
    pub(super) kind: &'static str,
    pub(super) name: String,
    /// With -i, the line listing it once it succeeds.
    pub(super) itemized: Option<String>,
    /// A link retained by the receiver has an attribute line instead.
    kept_itemized: Option<String>,
    /// Whether the link's access time differed before the target lookup.
    atime_differs: bool,
}

/// A destination path relative to the destination, the destination itself
/// being the empty path.
fn destination_entry<'p>(path: &'p [u8], dst_root: &[u8]) -> &'p [u8] {
    if path == dst_root {
        return b"";
    }
    strip_dst_root(path, dst_root).unwrap_or(path)
}

/// The container-relative spelling, excluding the container itself.
pub(super) fn strip_dst_root<'p>(path: &'p [u8], dst_root: &[u8]) -> Option<&'p [u8]> {
    if path == dst_root {
        return None;
    }
    let rest = path.strip_prefix(dst_root)?;
    Some(rest.strip_prefix(b"/").unwrap_or(rest))
}

fn declared_kind(kind: Kind) -> DeclaredKind {
    match kind {
        Kind::Dir => DeclaredKind::Dir,
        Kind::File => DeclaredKind::File,
        Kind::Symlink => DeclaredKind::Symlink,
        _ => DeclaredKind::Special,
    }
}

/// The condition an operation's creation or replacement is held to.
fn op_condition(op: &Op) -> TargetCondition {
    match op {
        Op::Mkdir { condition, .. }
        | Op::Symlink { condition, .. }
        | Op::Mknod { condition, .. }
        | Op::Hardlink { condition, .. }
        | Op::SetMeta { condition, .. }
        | Op::SetFileMetaIfSame { condition, .. } => *condition,
        Op::Remove { .. } | Op::Rmdir { .. } | Op::Unlink { .. } => TargetCondition::Any,
    }
}

/// The destination path an operation changes.
fn apply_path(op: &Op) -> &[u8] {
    match op {
        Op::Mkdir { path, .. }
        | Op::Symlink { path, .. }
        | Op::Mknod { path, .. }
        | Op::Hardlink { path, .. }
        | Op::SetMeta { path, .. }
        | Op::SetFileMetaIfSame { path, .. }
        | Op::Remove { path }
        | Op::Rmdir { path }
        | Op::Unlink { path } => path,
    }
}

#[cfg(test)]
mod directory_metadata_tests {
    use super::*;

    #[test]
    fn final_metadata_batches_cross_depths_until_search_access_is_removed() {
        let mut entries: Vec<_> = (0..12)
            .rev()
            .map(|depth| {
                (
                    vec![b'd'; depth + 1],
                    Meta {
                        mode: 0o755,
                        uid: 0,
                        gid: 0,
                        mtime: 0,
                        mtime_nsec: 0,
                        inode_metadata: None,
                    },
                    flags::MODE | flags::TIMES,
                    depth,
                    TargetCondition::Any,
                )
            })
            .collect();
        assert_eq!(directory_metadata_batch_len(&entries), 12);
        entries[7].1.mode = 0o600;
        assert_eq!(directory_metadata_batch_len(&entries), 7);
        assert_eq!(directory_metadata_batch_len(&entries[7..]), 5);
        // A time-only update does not change access, regardless of its mode field.
        entries[7].2 = flags::TIMES;
        assert_eq!(directory_metadata_batch_len(&entries), 12);
        entries[7].2 = flags::RECEIVER_MODE;
        assert_eq!(directory_metadata_batch_len(&entries), 7);
    }

    #[test]
    fn final_metadata_too_large_for_one_request_fills_requests_with_its_directories() {
        // Nine directories whose extended attributes together exceed the
        // frame budget, then one at a shallower depth that removes search
        // access.
        let long = crate::proto::METADATA_BATCH_BYTES / 4;
        let entry = |name: u8, len: usize, mode, depth| {
            let attributes = crate::inode_metadata::ExtendedAttributes {
                privileged: false,
                values: vec![(b"user.large".to_vec(), vec![0; len])],
            };
            (
                vec![name],
                Meta {
                    mode,
                    uid: 0,
                    gid: 0,
                    mtime: 0,
                    mtime_nsec: 0,
                    inode_metadata: Some(Box::new(crate::inode_metadata::InodeMetadata {
                        xattrs: Some(attributes),
                        ..Default::default()
                    })),
                },
                flags::MODE,
                depth,
                TargetCondition::Any,
            )
        };
        let mut entries: Vec<DirectoryMetadata> =
            (0..9).map(|name| entry(name, long, 0o755, 2)).collect();
        entries.push(entry(9, 1, 0o600, 1));
        let requests: Vec<_> = DirectoryMetadataRequests::new(&entries).collect();
        let names: Vec<Vec<u8>> = requests
            .iter()
            .map(|(directories, ops)| {
                let paths: Vec<_> = directories.iter().map(|(path, ..)| path).collect();
                let sent: Vec<_> = ops
                    .iter()
                    .map(|op| match op {
                        Op::SetMeta {
                            path,
                            directory: true,
                            ..
                        } => path,
                        other => panic!("unexpected operation {other:?}"),
                    })
                    .collect();
                assert_eq!(paths, sent);
                let request = Request::Apply { ops: ops.clone() };
                assert!(encoded_len(&request) <= crate::proto::METADATA_BATCH_BYTES);
                assert!(fits_its_frame(&request));
                paths.iter().map(|path| path[0]).collect()
            })
            .collect();
        // Three of these directories fill a request's budget. The narrowed
        // directory waits for all of them.
        assert_eq!(
            names,
            [vec![0, 1, 2], vec![3, 4, 5], vec![6, 7, 8], vec![9]]
        );
    }

    fn timed(path: Vec<u8>, depth: usize) -> DirectoryMetadata {
        (
            path,
            Meta {
                mode: 0o755,
                uid: 0,
                gid: 0,
                mtime: 1_500_000_000,
                mtime_nsec: 0,
                inode_metadata: None,
            },
            flags::TIMES,
            depth,
            TargetCondition::Any,
        )
    }

    fn encoded_len<T: serde::Serialize>(message: &T) -> usize {
        postcard::to_extend(message, Vec::new()).unwrap().len()
    }

    /// Whether a connection would send `message`: it is within its frame.
    fn fits_its_frame<T: serde::Serialize + crate::proto::SizeHint>(message: &T) -> bool {
        crate::proto::FrameWriter::new(Vec::new(), false)
            .write_msg(message)
            .is_ok()
    }

    #[test]
    fn a_final_metadata_request_holds_4096_directories_of_ordinary_paths() {
        let mut entries: Vec<DirectoryMetadata> = (0..10_000)
            .map(|index| {
                let path = format!("/destination/tree/g{:03}/d{index:06}", index / 1000);
                timed(path.into_bytes(), 4)
            })
            .collect();
        let lengths = |entries: &[DirectoryMetadata]| -> Vec<usize> {
            DirectoryMetadataRequests::new(entries)
                .map(|(directories, ops)| {
                    assert_eq!(directories.len(), ops.len());
                    ops.len()
                })
                .collect()
        };
        assert_eq!(lengths(&entries), [4096, 4096, 1808]);
        // A shallower directory that loses search access still starts a
        // request of its own, wherever in a request it would have fallen.
        entries[5000] = timed(b"/destination/tree/closed".to_vec(), 3);
        entries[5000].1.mode = 0o600;
        entries[5000].2 = flags::MODE | flags::TIMES;
        assert_eq!(lengths(&entries), [4096, 904, 4096, 904]);
    }

    /// The longest text an error of setting a directory's metadata takes: its
    /// handle could not be opened, which names the directory as the request
    /// does (`shown`) and again beneath the destination root (`beneath`),
    /// with the system's longest description of an error and the receiver's
    /// note on an owned directory's permissions.
    fn longest_error(shown: &[u8], beneath: &[u8]) -> WireError {
        WireError {
            message: format!(
                "open confined metadata handle {}: open confined metadata handle {}: \
                 Attempting to link in too many shared libraries (os error 2147483647); \
                 an owned destination directory lacks the required owner permissions",
                String::from_utf8_lossy(shown),
                String::from_utf8_lossy(beneath)
            ),
            io_kind: Some(crate::proto::WireIoKind::OwnedDirectoryPermissions),
            raw_os_error: Some(i32::MAX),
            condition_not_met: true,
        }
    }

    #[test]
    fn file_metadata_and_link_requests_and_their_replies_fit_their_frames_when_every_file_fails() {
        use crate::proto::{METADATA_BATCH_BYTES, METADATA_REPLY_BYTES};
        // Kept hard-link representatives whose files vanished, and links to
        // them, with the longest paths of non-UTF-8 bytes: the requests'
        // replies, not the requests, decide how many go together
        // (`metadata_requests`).
        let tree = crate::test_support::tempdir().unwrap();
        let mut receiver = crate::fsops::FsOps::rooted_for_test(tree.path());
        let beneath = |index: usize| {
            let mut path = vec![vec![0xff; 255]; 15].join(&b'/');
            path.push(b'/');
            path.extend_from_slice(&[0xff; 247]);
            path.extend_from_slice(format!("{index:08}").as_bytes());
            path
        };
        let meta = timed(Vec::new(), 0).1;
        let checks: Vec<Op> = (0..400)
            .map(|index| Op::SetFileMetaIfSame {
                path: beneath(index),
                condition: TargetCondition::Matches { dev: 1, ino: 1 },
                meta: meta.clone(),
                flags: flags::TIMES | flags::REPORT_IDENTITY,
            })
            .collect();
        let links: Vec<Op> = (0..400)
            .map(|index| Op::Hardlink {
                path: beneath(index),
                source: beneath(index + 400),
                dev: 1,
                ino: 1,
                condition: TargetCondition::Any,
            })
            .collect();
        for ops in [checks, links] {
            let total = ops.len();
            // Sized by their requests alone, all would go in one.
            assert_eq!(request_sized(ops.clone()).len(), 1);
            let requests = metadata_requests(ops);
            assert!(requests.len() > 1);
            let mut sent = 0;
            for ops in requests {
                let request = Request::Apply { ops: ops.clone() };
                assert!(encoded_len(&request) < METADATA_BATCH_BYTES);
                assert!(fits_its_frame(&request));
                let errors = receiver.apply(&ops);
                assert!(errors.iter().all(Result::is_err), "{errors:?}");
                let reply = Response::Applied(errors);
                assert!(encoded_len(&reply) <= METADATA_REPLY_BYTES);
                assert!(fits_its_frame(&reply));
                sent += ops.len();
            }
            assert_eq!(sent, total);
        }
    }

    #[test]
    fn final_metadata_requests_and_their_replies_fit_their_frames_when_every_directory_fails() {
        use crate::proto::{failed_set_meta_hint, METADATA_BATCH_BYTES, METADATA_REPLY_BYTES};
        // The worst case for a reply: paths as long as a system call takes
        // (4,095 bytes below the destination), none of them UTF-8, so that
        // the receiver shows each byte as three, and every operation fails.
        let tree = crate::test_support::tempdir().unwrap();
        let root = tree.path().as_os_str().as_encoded_bytes().to_vec();
        let mut receiver = crate::fsops::FsOps::rooted_for_test(tree.path());
        let beneath = |index: usize| {
            let mut path = vec![vec![0xff; 255]; 15].join(&b'/');
            path.push(b'/');
            path.extend_from_slice(&[0xff; 247]);
            path.extend_from_slice(format!("{index:08}").as_bytes());
            assert_eq!(path.len(), 4095);
            path
        };
        let entries: Vec<DirectoryMetadata> = (0..400)
            .map(|index| timed(join(&root, &beneath(index)), 17))
            .collect();
        let mut sent = 0;
        let mut one_failure = None;
        for (directories, ops) in DirectoryMetadataRequests::new(&entries) {
            // Far fewer than 4,096 go together: about 110, and what is left.
            assert!(ops.len() <= 120, "{}", ops.len());
            assert!(sent > 0 || ops.len() >= 100, "{}", ops.len());
            let request = Request::Apply { ops: ops.clone() };
            assert!(encoded_len(&request) < METADATA_BATCH_BYTES);
            assert!(fits_its_frame(&request));
            // The receiver takes each path beneath its root, as its server
            // maps a request's paths.
            let relative: Vec<Op> = (sent..sent + ops.len())
                .map(|index| Op::SetMeta {
                    path: beneath(index),
                    meta: entries[index].1.clone(),
                    flags: flags::TIMES,
                    condition: TargetCondition::Any,
                    directory: true,
                })
                .collect();
            let errors = receiver.apply(&relative);
            assert_eq!(errors.len(), ops.len());
            let mut longest = Vec::new();
            for (index, ((path, meta, ..), error)) in directories.iter().zip(&errors).enumerate() {
                let allowed = failed_set_meta_hint(path, meta);
                let error = error.as_ref().expect_err("no such directory exists");
                // What the receiver said, and the most it could have said.
                assert!(
                    encoded_len(&Err::<Applied, _>(error)) <= allowed,
                    "{error:?}"
                );
                assert!(error.message.len() > 3 * 4095, "{error:?}");
                let worst = longest_error(path, &beneath(sent + index));
                assert!(encoded_len(&Err::<Applied, _>(&worst)) <= allowed);
                longest.push(Err(worst));
            }
            one_failure = Some(errors[0].clone());
            for reply in [Response::Applied(errors), Response::Applied(longest)] {
                assert!(encoded_len(&reply) <= METADATA_REPLY_BYTES);
                assert!(fits_its_frame(&reply));
            }
            sent += ops.len();
        }
        assert_eq!(sent, entries.len());
        // The number of directories alone would not have kept these replies
        // within their frame: not 4,096 of these failures, nor 1,000.
        let one_failure = one_failure.unwrap();
        for count in [4096, 1000] {
            assert!(!fits_its_frame(&Response::Applied(vec![
                one_failure.clone();
                count
            ])));
        }
    }

    // Linux only: the directories' names are not UTF-8, which APFS refuses,
    // and their paths are longer than macOS takes.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_failed_final_metadata_operation_says_no_more_than_its_request_allowed_for() {
        use crate::proto::failed_set_meta_hint;
        // Directories that exist, at paths near the longest a system call
        // takes, fail in the other ways open to a test: a file has taken
        // the directory's place, or it is not the directory the copy found.
        let tree = crate::test_support::tempdir().unwrap();
        let root = tree.path().as_os_str().as_encoded_bytes().to_vec();
        let mut receiver = crate::fsops::FsOps::rooted_for_test(tree.path());
        let parent = vec![vec![0xff; 255]; 13].join(&b'/');
        let on_disk = |path: &[u8]| {
            use std::os::unix::ffi::OsStrExt;
            tree.path().join(std::ffi::OsStr::from_bytes(path))
        };
        std::fs::create_dir_all(on_disk(&parent)).unwrap();
        let (file, other) = (join(&parent, b"file"), join(&parent, b"other"));
        std::fs::write(on_disk(&file), b"").unwrap();
        std::fs::create_dir(on_disk(&other)).unwrap();
        let meta = timed(Vec::new(), 0).1;
        let op = |path: &[u8], condition| Op::SetMeta {
            path: path.to_vec(),
            meta: meta.clone(),
            flags: flags::TIMES,
            condition,
            directory: true,
        };
        let elsewhere = TargetCondition::Matches { dev: 1, ino: 1 };
        let errors = receiver.apply(&[
            op(&file, TargetCondition::Any),
            op(&other, elsewhere),
            op(&join(&parent, b"missing"), TargetCondition::Any),
        ]);
        let paths = [&file[..], &other[..], &join(&parent, b"missing")[..]].map(<[u8]>::to_vec);
        let said: Vec<&str> = errors
            .iter()
            .zip(&paths)
            .map(|(error, path)| {
                let error = error.as_ref().expect_err("each operation fails");
                let allowed = failed_set_meta_hint(&join(&root, path), &meta);
                assert!(
                    encoded_len(&Err::<Applied, _>(error)) <= allowed,
                    "{error:?}"
                );
                error.message.as_str()
            })
            .collect();
        assert!(said[0].contains("is no longer a directory"), "{said:?}");
        assert!(
            said[1].contains("changed before metadata update"),
            "{said:?}"
        );
        assert!(said[2].contains("No such file or directory"), "{said:?}");
        // An error of preserved attributes names one attribute, of at most
        // 255 bytes, as a list of numbers.
        let attribute = format!(
            "reconcile attribute {:?}: restore permissions after extended attributes: \
             Attempting to link in too many shared libraries (os error 2147483647)",
            [255_u8; 255].as_slice()
        );
        let attributes = |xattrs| crate::inode_metadata::InodeMetadata {
            xattrs,
            ..Default::default()
        };
        let allowed = attributes(Some(crate::inode_metadata::ExtendedAttributes {
            privileged: false,
            values: Vec::new(),
        }))
        .failure_hint();
        assert!(attribute.len() <= allowed, "{}", attribute.len());
        // Preserved times alone cannot name an attribute.
        let times = crate::inode_metadata::InodeMetadata {
            atime: Some(crate::inode_metadata::Timestamp {
                seconds: 1,
                nanoseconds: 0,
            }),
            ..attributes(None)
        };
        assert_eq!(times.failure_hint(), 0);
    }

    // Linux only, as the test above: names that are not UTF-8, at paths
    // longer than macOS takes.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_failed_creation_or_removal_says_no_more_than_its_request_allowed_for() {
        use crate::proto::failed_path_hint;
        // Entries at paths near the longest a system call takes fail to be
        // created or removed in each way a test can bring about.
        let tree = crate::test_support::tempdir().unwrap();
        let root = tree.path().as_os_str().as_encoded_bytes().to_vec();
        let mut receiver = crate::fsops::FsOps::rooted_for_test(tree.path());
        let parent = vec![vec![0xff; 255]; 13].join(&b'/');
        let on_disk = |path: &[u8]| {
            use std::os::unix::ffi::OsStrExt;
            tree.path().join(std::ffi::OsStr::from_bytes(path))
        };
        std::fs::create_dir_all(on_disk(&join(&parent, b"full/inside"))).unwrap();
        std::fs::write(on_disk(&join(&parent, b"file")), b"").unwrap();
        let mkdir = |name: &[u8], condition| Op::Mkdir {
            path: join(&parent, name),
            mode: 0o755,
            condition,
        };
        let ops = [
            // Another directory holds the name of a no-replace creation:
            // its error names the path twice.
            mkdir(b"full", TargetCondition::Absent),
            // A file holds the name.
            mkdir(b"file", TargetCondition::Any),
            // The parent is a file.
            mkdir(b"file/new", TargetCondition::Any),
            // A directory is not empty.
            Op::Rmdir {
                path: join(&parent, b"full"),
            },
            // A directory has taken a file's place.
            Op::Unlink {
                path: join(&parent, b"full"),
            },
            // The parent is a file.
            Op::Rmdir {
                path: join(&parent, b"file/old"),
            },
        ];
        let expected = [
            "appeared before no-replace creation",
            "cannot replace non-directory",
            "Not a directory",
            "Directory not empty",
            "is now a directory",
            "Not a directory",
        ];
        for (op, expected) in ops.iter().zip(expected) {
            let error = receiver.apply(std::slice::from_ref(op)).remove(0);
            let error = error.expect_err("the operation succeeded");
            assert!(error.message.contains(expected), "{error:?}");
            let allowed = failed_path_hint(&join(&root, apply_path(op)));
            assert!(
                encoded_len(&Err::<Applied, _>(&error)) <= allowed,
                "{error:?}"
            );
            assert!(error.message.len() > 3 * 3300, "{error:?}");
        }
        // The no-replace creation's error names the path twice.
        let twice = receiver.apply(&ops[..1]).remove(0).unwrap_err();
        assert!(twice.message.len() > 2 * 3 * 3300, "{twice:?}");
    }

    #[test]
    fn removals_go_1000_at_a_time_or_fewer_when_their_failures_could_overfill_a_reply() {
        let lengths = |path_len: usize| -> Vec<usize> {
            let paths: Vec<PathBytes> = (0..2500)
                .map(|index| {
                    let mut path = vec![0xff; path_len];
                    path.extend_from_slice(format!("{index:05}").as_bytes());
                    path
                })
                .collect();
            reply_sized_slices(&paths, 1000, |path| crate::proto::failed_path_hint(path))
                .map(<[PathBytes]>::len)
                .collect()
        };
        assert_eq!(lengths(50), [1000, 1000, 500]);
        // Three copies of about 9.8 KiB each when the receiver shows them:
        // 141 in 4 MiB.
        let long = lengths(3250);
        assert_eq!(long.iter().sum::<usize>(), 2500);
        assert!(
            long[..long.len() - 1].iter().all(|&len| len == 141),
            "{long:?}"
        );
        // Operations are moved into their requests in order.
        let ops: Vec<Op> = (0..300_u16)
            .map(|index| Op::Unlink {
                path: [vec![0xff; 3250], index.to_be_bytes().to_vec()].concat(),
            })
            .collect();
        let requests = reply_sized(ops.clone(), 1000, |op| {
            crate::proto::failed_path_hint(apply_path(op))
        });
        assert_eq!(
            requests.iter().map(Vec::len).collect::<Vec<_>>(),
            [141, 141, 18]
        );
        let paths = |ops: &[Op]| {
            ops.iter()
                .map(|op| apply_path(op).to_vec())
                .collect::<Vec<_>>()
        };
        assert_eq!(paths(&requests.concat()), paths(&ops));
        // One goes alone, however large.
        assert_eq!(
            reply_sized_slices(&[0, 1], 1000, |_| usize::MAX)
                .map(<[i32]>::len)
                .collect::<Vec<_>>(),
            [1, 1]
        );
    }

    #[test]
    fn a_later_source_replaces_only_the_directory_metadata_it_sets() {
        let meta = |mode, uid, gid, mtime, inode| Meta {
            mode,
            uid,
            gid,
            mtime,
            mtime_nsec: 0,
            inode_metadata: inode,
        };
        let inode = |xattrs: Option<&[u8]>, atime: Option<i64>| {
            Some(Box::new(crate::inode_metadata::InodeMetadata {
                xattrs: xattrs.map(|name| crate::inode_metadata::ExtendedAttributes {
                    privileged: false,
                    values: vec![(name.to_vec(), b"v".to_vec())],
                }),
                atime: atime.map(|seconds| crate::inode_metadata::Timestamp {
                    seconds,
                    nanoseconds: 0,
                }),
                ..Default::default()
            }))
        };
        let entry = |meta, flags| (b"d".to_vec(), meta, flags, 1, TargetCondition::Any);
        // The earlier source sets times, group (required), xattrs and atime;
        // the later one sets mode, group (best effort) and xattrs.
        let mut earlier = entry(
            meta(0o700, 1, 2, 100, inode(Some(b"user.a"), Some(5))),
            flags::TIMES | flags::GROUP | flags::REQUIRE_GROUP,
        );
        let mut later = entry(
            meta(0o751, 3, 4, 200, inode(Some(b"user.b"), None)),
            flags::MODE | flags::GROUP,
        );
        merge_directory_metadata(&mut earlier, &mut later);
        let (_, merged, merged_flags, _, _) = earlier;
        assert_eq!(
            merged_flags,
            flags::TIMES | flags::MODE | flags::GROUP,
            "the later group change keeps its own best-effort requirement"
        );
        assert_eq!(
            (merged.mode, merged.gid, merged.mtime),
            (0o751, 4, 100),
            "mode and group from the later source, times from the earlier"
        );
        let inode = merged.inode_metadata.unwrap();
        assert_eq!(inode.xattrs.unwrap().values[0].0, b"user.b");
        assert_eq!(inode.atime.unwrap().seconds, 5);
    }
}

#[cfg(test)]
mod joined_source_tests {
    use super::*;
    use crate::descriptor_broker::DescriptorSessionSlot;

    #[test]
    fn relative_names_show_the_mapped_path_or_the_source_root_basename() {
        assert_eq!(relative_name(b"src/one", b"mapped/two"), "mapped/two");
        assert_eq!(relative_name(b"src/one", b""), "one");
        assert_eq!(relative_name(b"src/a\nb", b""), r#""a\nb""#);
        assert_eq!(
            relative_name(b"src/one", b"mapped/\xff"),
            r#""mapped/\xFF""#
        );
    }

    fn entry(kind: Kind, ino: u64) -> Entry {
        Entry {
            path: Vec::new(),
            kind,
            size: 0,
            mtime: 0,
            mtime_nsec: 0,
            mode: 0o755,
            uid: 0,
            gid: 0,
            rdev: 0,
            dev: 1,
            ino,
            nlink: 1,
            ctime: 0,
            ctime_nsec: 0,
            link: None,
            atime: Default::default(),
            inode_metadata: None,
        }
    }

    /// A source called `name`: a directory with one in it, or something else.
    fn source(session: &DescriptorSessionSlot, name: &str, kind: Kind) -> Mapped {
        let root = std::fs::File::open("/").unwrap();
        let root = session.register(root).unwrap().root_id();
        let destination = |path: String| (format!("dst/{path}").into_bytes(), path.into_bytes());
        let mut mapped = Mapped {
            name: name.into(),
            directory_expression_sources: Default::default(),
            dst_root: b"dst".to_vec(),
            dirs: Vec::new(),
            others: Vec::new(),
            dir_stats: None,
            other_stats: None,
        };
        let (dst, dst_rel) = destination(name.into());
        if kind == Kind::Dir {
            mapped.dirs.push((dst, dst_rel, entry(kind, 0)));
            let (dst, dst_rel) = destination(format!("{name}/sub"));
            let mut sub = entry(kind, 0);
            sub.path = b"sub".to_vec();
            mapped.dirs.push((dst, dst_rel, sub));
        } else {
            mapped.others.push(MappedLeaf {
                root: Arc::new(LeafRoot {
                    name: name.into(),
                    selection: RegisteredPath::new(root, name.into()).unwrap(),
                }),
                mapped_source: None,
                dst_start: dst.len() - dst_rel.len(),
                dst,
                e: entry(kind, 0),
                contested: false,
            });
        }
        mapped
    }

    #[test]
    fn joined_leaves_keep_their_own_registered_source_and_relative_names() {
        let session = DescriptorSessionSlot::default();
        let mut batch = source(&session, "one", File);
        let mut second = source(&session, "two", File);
        let first_root = batch.others[0].root.selection.root();
        let second_root = second.others[0].root.selection.root();
        assert_ne!(first_root, second_root);
        let leaf = &mut second.others[0];
        leaf.e.path = b"mapped/\xff".to_vec();
        leaf.mapped_source = Some(b"actual/\xfe".as_slice().into());
        leaf.dst = b"dst/two/mapped/\xff".to_vec();
        batch.join(second);
        let mut leaves = batch.others.into_iter();
        let first = leaves.next().unwrap();
        assert_eq!(first.src_name(), b"one");
        let first = first.into_planned();
        assert_eq!(first.src, b"one");
        assert_eq!(first.source.root(), first_root);
        assert_eq!(first.source.relative(), b"one");
        assert_eq!(first.dst_rel, b"one");
        let second = leaves.next().unwrap();
        assert_eq!(second.src_name(), b"actual/\xfe");
        assert_eq!(second.relative_name(), r#""two/mapped/\xFF""#);
        let second = second.into_planned();
        assert_eq!(second.src, b"two/actual/\xfe");
        assert_eq!(second.source.root(), second_root);
        assert_eq!(second.source.relative(), b"two/actual/\xfe");
        assert_eq!(second.dst_rel, b"two/mapped/\xff");
    }

    #[test]
    fn exact_target_has_an_empty_relative_path_and_a_source_basename() {
        let mut leaf = source(&DescriptorSessionSlot::default(), "single", File)
            .others
            .pop()
            .unwrap();
        leaf.dst = b"dst/renamed".to_vec();
        leaf.dst_start = leaf.dst.len();
        assert!(leaf.dst_rel().is_empty());
        assert_eq!(leaf.relative_name(), "single");
        assert_eq!(leaf.into_planned().dst_rel, b"");
    }

    /// What is found for one entry: its kind, inode, number of links and mode.
    type Found = Option<(Kind, u64, u64, u32)>;
    const GONE: [Found; 2] = [None, None];
    /// The inode of the destination itself.
    const INTO: u64 = 9;

    fn directory(ino: u64) -> Found {
        Some((Kind::Dir, ino, 2, 0o755))
    }

    /// One on another file system than the destination.
    fn mounted(ino: u64) -> Found {
        directory(ELSEWHERE + ino)
    }
    const ELSEWHERE: u64 = 1 << 32;

    fn link(ino: u64, links: u64) -> Found {
        Some((Kind::Symlink, ino, links, 0o777))
    }

    /// How many go together of sources that are called this. What is found is,
    /// for a directory, itself, the one in it, and where it has files. Without
    /// any of it, nothing is there.
    fn joined(sources: &[(&str, Kind)], found: &[&[Found]], numbers: bool) -> usize {
        let session = DescriptorSessionSlot::default();
        let mut mapped: Vec<_> = sources
            .iter()
            .map(|(name, kind)| source(&session, name, *kind))
            .collect();
        for (source, found) in mapped.iter_mut().zip(found) {
            let mut found = found.iter().map(|found| {
                found.map(|(kind, ino, nlink, mode)| Entry {
                    dev: 1 + ino / ELSEWHERE,
                    nlink,
                    mode,
                    ..entry(kind, ino % ELSEWHERE)
                })
            });
            let dirs = source.dirs.len();
            let all = |found: Vec<Option<Entry>>| found.into_iter().map(LookedUp::from).collect();
            source.dir_stats = Some(all(found.by_ref().take(dirs).collect()));
            source.other_stats = Some(all(found.collect()));
        }
        independent(&mapped, Some((1, INTO)), numbers)
    }

    use Kind::{Dir, File, Symlink};

    #[test]
    fn sources_that_share_nothing_go_together() {
        // Any names, if each leads to something of its own.
        let any = ["a", "é", "日", "x~1", "z.", "e\u{301}"].map(|name| (name, Dir));
        let own: Vec<_> = (1..7)
            .map(|i| [directory(10 * i), directory(10 * i + 1)])
            .collect();
        let own: Vec<_> = own.iter().map(|found| &found[..]).collect();
        assert_eq!(joined(&any, &own, true), 6);
        let links = ["é", "è", "a"].map(|name| (name, Symlink));
        let found: [&[Found]; 3] = [&[link(1, 1)], &[link(2, 5)], &[link(3, 1)]];
        assert_eq!(joined(&links, &found, true), 3);
        // Ordinary names, also if they are not there, and links of one file.
        let new = [("a", Dir), ("B (1)", Dir), ("c.d", Symlink), ("f", File)];
        for numbers in [false, true] {
            assert_eq!(joined(&new, &[], numbers), 4);
            let found: [&[Found]; 4] = [&GONE, &GONE, &[None], &[None]];
            assert_eq!(joined(&new, &found, numbers), 4);
            let found: [&[Found]; 3] = [&[link(1, 3)], &[link(1, 3)], &[link(1, 3)]];
            let files = [("a", File), ("b", Symlink), ("c", File)];
            assert_eq!(joined(&files, &found, numbers), 3);
        }
        // One new directory with any name next to others that are there, and
        // new files with any names, which are created later.
        let one = [("a", Dir), ("b.", Dir), ("b", Dir)];
        let (a, b) = ([directory(1), None], [directory(2), None]);
        assert_eq!(joined(&one, &[&a, &GONE, &b], true), 3);
        for files in [["é", "è", "a", "日"], ["a.", "a", "A", "~"]] {
            let files = files.map(|name| (name, File));
            assert_eq!(
                joined(&files, &[&[None], &[None], &[None], &[None]], true),
                4
            );
        }
        // Names that only differ in case or accents, of different entries.
        let alike = [("Photo", Dir), ("photo", Dir), ("PHOTO", Dir)];
        let found: [&[Found]; 3] = [&[directory(1), None], &GONE, &[directory(2), None]];
        assert_eq!(joined(&alike, &found, true), 3);
        assert_eq!(joined(&alike, &found, false), 1);
        // New ones with letters of any script.
        for kind in [Dir, Symlink] {
            let new = ["é", "a", "Müller", "日", "本", "İ"].map(|name| (name, kind));
            for numbers in [false, true] {
                assert_eq!(joined(&new, &[], numbers), 6);
            }
        }
    }

    #[test]
    fn sources_that_may_share_something_do_not_go_together() {
        // Something new and a name for it that only differs in case, or in what
        // else a file system can overlook.
        for (kind, other) in [
            (Dir, Dir),
            (Symlink, Symlink),
            (Symlink, File),
            (Dir, File),
            (File, Symlink),
            (File, Dir),
        ] {
            for alike in [["Photo", "photo"], ["é", "e\u{301}"], ["Straße", "STRASSE"]] {
                let names = [("x", Dir), (alike[0], kind), (alike[1], other), ("y", Dir)];
                assert_eq!(joined(&names, &[], true), 2, "{alike:?}");
            }
        }
        // One directory in two places, the sources themselves or in them, or
        // the destination itself.
        let two = [("x", Dir), ("a", Dir), ("b", Dir)];
        let x = [directory(1), directory(2)];
        let a = [directory(3), directory(4)];
        for b in [
            [directory(3), None],
            [directory(5), directory(4)],
            [directory(4), None],
            [directory(INTO), None],
            [directory(5), directory(INTO)],
        ] {
            assert_eq!(joined(&two, &[&x, &a, &b], true), 2);
            assert_eq!(joined(&two, &[&x, &a, &b], false), 2);
        }
        let back = [directory(INTO), directory(4)];
        assert_eq!(joined(&two, &[&back, &x, &GONE], true), 1);
        // The same where one of them has a file.
        let file = [directory(5), directory(6), directory(3)];
        assert_eq!(joined(&two, &[&x, &a, &file], true), 2);
        assert_eq!(joined(&two, &[&file, &x, &a], true), 2);
        // What is on another file system may be on a third one too.
        for other in [[mounted(5), None], [directory(5), mounted(6)]] {
            assert_eq!(joined(&two, &[&x, &a, &other], true), 2);
            assert_eq!(joined(&two, &[&other, &x, &a], true), 1);
        }
        // What is in a directory without permission to search it is unknown.
        let closed = [Some((Dir, 6, 2, 0o655)), None];
        assert_eq!(joined(&two, &[&x, &closed, &a], true), 1);
        assert_eq!(joined(&two, &[&closed, &x, &a], true), 1);
        // One entry by two names, or one file with several.
        for links in [1, 3] {
            let found: [&[Found]; 2] = [&[link(1, links)], &[link(1, links)]];
            for names in [["é", "e\u{301}"], ["a", "b."], ["b.", "a"]] {
                let names = [(names[0], Symlink), (names[1], File)];
                assert_eq!(joined(&names, &found, true), 1, "{names:?}");
            }
        }
        // Unclear names where numbers do not tell what they lead to.
        let found: [&[Found]; 2] = [&[link(1, 1)], &[link(2, 1)]];
        assert_eq!(joined(&[("a", File), ("b.", File)], &found, false), 1);
        assert_eq!(joined(&[("b.", File), ("a", File)], &found, false), 1);
        // Something new that may have the name of something else that is new,
        // which can be a file too.
        for names in [
            ["é", "É"],
            ["a", "é:"],
            ["日．", "本"],
            ["a.", "a"],
            ["LONGNA~1", "b"],
            ["a ", "b"],
            ["a:b", "c"],
        ] {
            for (kind, other) in [(Dir, Dir), (Symlink, Symlink), (Symlink, File), (Dir, File)] {
                let names = [(names[0], kind), (names[1], other)];
                assert_eq!(joined(&names, &[], true), 1, "{names:?}");
                let gone = |kind| if kind == Dir { &GONE[..] } else { &GONE[..1] };
                let found = [gone(kind), gone(other)];
                assert_eq!(joined(&names, &found, true), 1, "{names:?}");
            }
        }
    }
}
