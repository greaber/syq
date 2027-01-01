use super::*;
use crate::proto::NameVerdict;
use crate::rooted::RootMetadata;
use crate::s3::listing::engine::Order;
use crate::s3::prune::{self, Plan};
use crate::s3::spelling::Spelling;
use crate::transfer::CopyFailure;
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;

/// How many objects are looked up at once at most, within the limits for requests.
const LOOKUPS: usize = 256;

pub(super) struct Candidate {
    depth: usize,
    size: u64,
    path: Vec<u8>,
    // An S3 marker retains its trailing slash; local directories do not.
    pub(super) key: Option<String>,
    kind: &'static str,
    identity: Option<(u64, u64)>,
}

impl Candidate {
    fn parent(&self) -> &[u8] {
        self.path
            .iter()
            .rposition(|&b| b == b'/')
            .map_or(&[], |end| &self.path[..end])
    }

    /// A destination object, or directory marker, to delete.
    pub(super) fn object(key: String, size: u64, directory: bool) -> Self {
        let path = key.strip_suffix('/').filter(|_| directory).unwrap_or(&key);
        Self {
            depth: path.bytes().filter(|&b| b == b'/').count(),
            size,
            path: path.as_bytes().to_vec(),
            key: Some(key),
            identity: None,
            kind: if directory { "dir" } else { "file" },
        }
    }
}

/// Claim what the walk `found` where its names ignore case or how letters are
/// composed, and the claim leads there although the walk did not come across it
/// in that spelling.
fn keep_other_spellings(
    plan: &mut Plan,
    root: &Root,
    found: &[Candidate],
    seen: &BTreeSet<Vec<u8>>,
) -> Result<()> {
    let unseen = |path: &&[u8]| !seen.contains(*path);
    if !plan.claimed_paths().any(|path| unseen(&path)) {
        return Ok(());
    }
    let mut alike = crate::transfer::spelling::Alike::new();
    let mut extras: HashMap<u64, Vec<&Candidate>> = HashMap::new();
    // Also what stays for what is in it, but would lose the rest.
    for extra in found.iter().filter(|c| !plan.shields(&c.path)) {
        let number = alike.path(&extra.path);
        extras.entry(number).or_default().push(extra);
    }
    if extras.is_empty() {
        return Ok(());
    }
    let mut same = Vec::new();
    let mut above = HashSet::new();
    for claim in plan.claimed_paths().filter(unseen) {
        // A key does not claim the directories that it is in, but goes there.
        let ends = claim.iter().enumerate().filter(|(_, byte)| **byte == b'/');
        let parents = ends.map(|(end, _)| (&claim[..end], true));
        let parents = parents.filter(|(path, _)| above.insert(*path) && unseen(path));
        for (path, parent) in parents.chain([(claim, false)]) {
            let extras = extras.get(&alike.path(path)).into_iter().flatten();
            let extras = extras.filter(|extra| !parent || extra.kind == "dir");
            let extras: Vec<_> = extras.map(|extra| &extra.path[..]).collect();
            if !extras.is_empty() && claimed_entry(root, path)?.is_some() {
                let shields = plan.shields(path);
                same.extend(extras.into_iter().map(|path| (path, shields)));
            }
        }
    }
    for (path, shields) in same {
        // What is beneath a protected name is protected, too.
        match shields {
            true => plan.protect(path),
            false => plan.claim(path),
        }
    }
    Ok(())
}

/// Whether the walk came across a scope in another spelling as well, and so across all
/// that is in it. Then it also was where no source has it.
fn walked_in_several_spellings(
    scopes: &[Vec<u8>],
    seen: &BTreeSet<Vec<u8>>,
    judge: impl FnMut(Vec<Vec<u8>>) -> Result<NameVerdict>,
) -> Result<bool> {
    let mut alike = crate::transfer::spelling::Alike::new();
    let scopes: HashSet<_> = scopes.iter().map(|path| alike.path(path)).collect();
    let places = seen
        .iter()
        .filter(|path| scopes.contains(&alike.path(path)));
    lookalikes::any_are_one(places, judge)
}

impl Engine {
    /// Delete the destination-only objects that a copy which plans as it
    /// lists found, as [`Self::prune`] deletes those it finds: nothing when
    /// there are more than `--max-delete`, and only records in a dry run.
    pub(super) async fn prune_objects(&self, mut found: Vec<Candidate>) -> Result<()> {
        // Children first, as `deletion_candidates` orders them.
        found.sort_by(|a, b| b.path.cmp(&a.path));
        if !self.admit_deletions(&found)? {
            return Ok(());
        }
        self.refuse_deleting_sources(&found).await?;
        if self.args.dry_run {
            for candidate in found {
                self.check_cancelled()?;
                self.deletion_finished(&candidate, Ok(()));
            }
            return Ok(());
        }
        self.delete_objects(&found).await
    }

    /// The order in which the source is listed, if that is known.
    fn source_order(&self) -> Option<Order> {
        let bucket = self.options.route.source_bucket();
        let bucket = bucket.unwrap_or(&self.options.bucket);
        crate::s3::listing::order(self.source_endpoint(), bucket)
    }
    /// Whether the service does not document it.
    pub(super) fn source_order_is_tested(&self) -> bool {
        self.source_order()
            .is_some_and(|order| order != Order::Documented)
    }

    /// Whether the requests to the source are signed on another machine.
    pub(super) fn signs_source(&self) -> bool {
        self.authorization.is_some() || self.args.storage.source_authorization.is_some()
    }

    /// Look at the source for what is about to be deleted because it was not listed
    /// there. A listing in ranges relies on the order of keys, and could leave something
    /// out if the service has changed that. Asking by name does not depend on it, nor
    /// does listing by directory.
    async fn look_for_sources(
        &self,
        plan: &mut Plan,
        found: &[Candidate],
        local: Option<(&Destination, &Directories)>,
    ) -> Result<()> {
        if plan.listed.is_empty() || found.is_empty() {
            return Ok(());
        }
        // Few are faster to ask for than all are to list.
        let objects: usize = plan.listed.iter().map(|listed| listed.objects).sum();
        let few = found.len() / LOOKUPS <= objects / 1000;
        let root = local.map(|(destination, _)| &*destination.root);
        let missed = match few && self.names_are_exact(found, root)? {
            true => self.ask_for_sources(plan, found).await?,
            false => match self.list_again(plan).await? {
                // That can be new, and need not have a copy.
                Some(key) => {
                    let (left, ..) = self.deletion_candidates(plan, local, None).await?;
                    (left.len() < found.len()).then_some(key)
                }
                None => None,
            },
        };
        let Some(key) = missed else {
            return Ok(());
        };
        bail!(
            "nothing was deleted: the source has {key:?}, but its listing left it out. If it has just been written, run the copy again. Otherwise the listing of this S3 service cannot be relied on. Please report this at https://github.com/greaber/syq/issues"
        )
    }

    /// Whether a copy can only have the name of its source, and a source of that name can
    /// be asked for. Otherwise a service or a file system can take several names for one,
    /// or refuse one.
    fn names_are_exact(&self, found: &[Candidate], root: Option<&Root>) -> Result<bool> {
        let source = self.source_order() == Some(Order::Composed);
        let composed = source || self.spelling == Spelling::Composed;
        let mut known = HashSet::new();
        for candidate in found {
            let path = &candidate.path;
            let plain = path.iter().all(|byte| (b' '..=b'~').contains(byte));
            if !plain || (composed && Spelling::Composed.hides(path)) {
                return Ok(false);
            }
            let Some(root) = root else { continue };
            let ends = path.iter().enumerate().filter(|(_, byte)| **byte == b'/');
            let ends = ends.map(|(end, _)| end).chain([path.len()]);
            for end in ends.filter(|end| known.insert(&path[..*end])) {
                let start = path[..end].iter().rposition(|byte| *byte == b'/');
                let mut flipped = path[..end].to_vec();
                for byte in &mut flipped[start.map_or(0, |slash| slash + 1)..] {
                    *byte ^= u8::from(byte.is_ascii_alphabetic()) << 5;
                }
                if flipped == path[..end] {
                    continue;
                }
                let of = |path| anyhow::Ok(claimed_entry(root, path)?.map(|it| (it.dev, it.ino)));
                let there = of(&flipped)?;
                if there.is_some() && there == of(&path[..end])? {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    async fn ask_for_sources(&self, plan: &Plan, found: &[Candidate]) -> Result<Option<String>> {
        let keys = found.iter().flat_map(|candidate| {
            let marker = if candidate.kind == "dir" { "/" } else { "" };
            plan.sources(&candidate.path).map(move |key| key + marker)
        });
        let lookups = keys.map(|key| async {
            let object = self.source_head(&key, false).await?;
            anyhow::Ok(object.map(|_| key))
        });
        let mut lookups = stream::iter(lookups).buffer_unordered(LOOKUPS);
        while let Some(there) = lookups.try_next().await? {
            self.check_cancelled()?;
            if there.is_some() {
                return Ok(there);
            }
        }
        Ok(None)
    }

    /// List the source without ranges, and have `plan` keep what comes from that. Returns
    /// an object that it did not know of.
    async fn list_again(&self, plan: &mut Plan) -> Result<Option<String>> {
        let bucket = self.options.route.source_bucket();
        let mut missed = None;
        for listed in plan.listed.clone() {
            let objects = client::list_limited(
                self.source_client(),
                self.source_endpoint(),
                bucket.unwrap_or(&self.options.bucket),
                &listed.prefix,
                self.source_listing_concurrency(),
                client::ListOptions {
                    requests: Some(self.source_requests()),
                    without_ranges: true,
                    ..Default::default()
                },
            );
            let contents =
                early_start::Contents::new(self, listed.selection, &listed.prefix, &listed.path);
            for (key, size) in objects.await?.into_objects() {
                self.check_cancelled()?;
                let Some((path, _)) = contents.place(&key, size)? else {
                    continue;
                };
                if !plan.keeps(path.as_bytes()) {
                    plan.protect(path.as_bytes());
                    missed.get_or_insert(key);
                }
            }
        }
        Ok(missed)
    }

    /// Count the planned deletions and hold them to `--max-delete`. Returns
    /// whether to go on and delete: more than the limit are all recorded as
    /// blocked, which fails the copy unless it prunes before copying.
    fn admit_deletions(&self, found: &[Candidate]) -> Result<bool> {
        let count = found.len() as u64;
        self.progress.deletions_planned.store(count, Relaxed);
        if let Some(max) = self.args.max_delete.filter(|&max| count > max) {
            self.progress.deletions_blocked.store(count, Relaxed);
            let blocked = CopyFailure {
                class: "safety_limit",
                retryable: "no",
                os_kind: None,
                message: format!("deleting nothing because the planned count ({count}) exceeds --max-delete {max}"),
            };
            for c in found {
                if self.args.verbose > 0 && !self.args.quiet {
                    self.progress.println(&format!(
                        "would delete {} · blocked",
                        self.display()
                            .destination(&self.args, &c.path, c.kind == "dir"),
                    ));
                }
                self.deletion_record(c, "blocked", Some(&blocked));
            }
            return if self.args.copy_policy.prune_before {
                Ok(false)
            } else {
                Err(prune::Limit.into())
            };
        }
        Ok(true)
    }

    /// Remove destination-only entries. A local destination comes with its
    /// directory access, which widens owned directories pruning must enter
    /// or empty when the option is on.
    pub(super) async fn prune(
        self: &Arc<Self>,
        mut plan: Plan,
        local: Option<(
            &Destination,
            &mut directory_permissions::TemporaryAccess,
            &Directories,
        )>,
    ) -> Result<()> {
        let (destination, mut access) = match local {
            Some((destination, access, dirs)) => (Some((destination, dirs)), Some(access)),
            None => (None, None),
        };
        self.check_cancelled()?;
        if !self.args.delete {
            return Ok(());
        }
        if self.progress.errors.load(Relaxed) != 0 {
            self.progress
                .eprintln("syq: copy or scan reported errors; skipping deletions");
            return Ok(());
        }
        if plan.scopes.is_empty() {
            return Ok(());
        }
        let (found, unwritable, mut before) = match self
            .deletion_candidates(&mut plan, destination, access.as_deref_mut())
            .await
        {
            Ok(found) => found,
            Err(error) => {
                self.check_cancelled()?;
                self.progress.error(&format!("plan deletions: {error:#}"));
                self.progress
                    .eprintln("syq: destination walk reported errors; skipping deletions");
                return Ok(());
            }
        };
        if !self.admit_deletions(&found)? {
            return Ok(());
        }
        self.refuse_deleting_sources(&found).await?;
        self.look_for_sources(&mut plan, &found, destination)
            .await?;
        if destination.is_none() && !self.args.dry_run {
            self.delete_objects(&found).await?;
        } else if self.args.dry_run {
            for candidate in found {
                self.check_cancelled()?;
                self.deletion_finished(&candidate, Ok(()));
            }
        } else {
            let (dst, directories) = destination.unwrap();
            let root = dst.root.clone();
            if let Some(access) = access.as_deref_mut() {
                // Removing an entry needs write and search permission on its
                // directory, and removing a directory needs it empty first.
                let mut needed = BTreeSet::new();
                for candidate in &found {
                    needed.insert(candidate.parent());
                    if candidate.kind == "dir" {
                        needed.insert(&candidate.path[..]);
                    }
                }
                let mut needed: Vec<_> = needed
                    .into_iter()
                    .filter_map(|path| unwritable.get_key_value(path))
                    .collect();
                needed.sort_by_key(|(path, _)| path.iter().filter(|&&c| c == b'/').count());
                for (path, metadata) in needed {
                    access.prepare_for_pruning(
                        &root,
                        path,
                        metadata,
                        directory_permissions::CHANGE,
                    )?;
                }
            }
            let engine = self.clone();
            // Blocking filesystem calls belong off the async executor. Await
            // the worker even on cancellation, as Engine::run drains its work.
            let (removed, pruned) = tokio::task::spawn_blocking(move || {
                let mut found = found;
                let mut removed = Vec::new();
                let mut pruned = HashMap::new();
                found.sort_by_key(|c| std::cmp::Reverse(c.depth));
                let mut deletion =
                    crate::deletion::Batch::with_cancellation(engine.cancelled.clone());
                // Equal-depth entries are independent; finish children before
                // admitting their parents and never remove a tree recursively.
                for level in found.chunk_by(|a, b| a.depth == b.depth) {
                    let selected = crate::deletion::spread(level.iter().collect(), |candidate| {
                        &candidate.path
                    });
                    for chunk in selected.chunks(1000) {
                        engine.check_cancelled()?;
                        let results = deletion.run(
                            chunk
                                .iter()
                                .map(|candidate| {
                                    Ok(crate::deletion::Selected {
                                        root: root.clone(),
                                        path: RelativePath::new(&candidate.path)?,
                                        label: std::path::PathBuf::from(OsStr::from_bytes(
                                            &candidate.path,
                                        )),
                                        directory: candidate.kind == "dir",
                                        size: Some(candidate.size),
                                    })
                                })
                                .collect(),
                        )?;
                        for (candidate, result) in chunk.iter().zip(results) {
                            if result.is_ok() {
                                if candidate.kind == "dir" {
                                    removed.push(candidate.path.clone());
                                }
                                if !before.is_empty() {
                                    if let Some((parent, time)) =
                                        before.remove_entry(candidate.parent())
                                    {
                                        pruned.insert(parent, time);
                                    }
                                }
                            }
                            engine.deletion_finished(
                                candidate,
                                result.map_err(|error| CopyFailure::of(&error, None)),
                            );
                        }
                        engine.check_cancelled()?;
                    }
                }
                Ok::<_, anyhow::Error>((removed, pruned))
            })
            .await??;
            if !pruned.is_empty() {
                let _ = directories.pruned_times.set(pruned);
            }
            if let Some(access) = access {
                for path in removed {
                    access.forget(&path);
                }
            }
        }
        Ok(())
    }

    /// Destination-only entries, and the walked local directories whose owner
    /// lacks write or search permission. With `access`, owned directories the
    /// walk cannot list are widened first. Keep marker times from this walk
    /// when early deletions could change a directory's --copy-if decision.
    async fn deletion_candidates(
        &self,
        plan: &mut Plan,
        local: Option<(&Destination, &Directories)>,
        mut access: Option<&mut directory_permissions::TemporaryAccess>,
    ) -> Result<(
        Vec<Candidate>,
        std::collections::BTreeMap<Vec<u8>, RootMetadata>,
        HashMap<Vec<u8>, DirectoryTime>,
    )> {
        let mut unwritable = std::collections::BTreeMap::new();
        let mut before = HashMap::new();
        let save_times = local.is_some()
            && self.args.copy_policy.prune_before
            && !self.args.dry_run
            && self.args.selection.expressions.uses_destination_mtime();
        let matcher = crate::scan::build_ignore(&self.args.selection.ignore_lines)?;
        // What is claimed, and whether all beneath it stays as well.
        let mut identities = HashMap::new();
        let note = |identities: &mut HashMap<_, bool>, meta: &RootMetadata, shields| {
            *identities.entry((meta.dev, meta.ino)).or_default() |= shields;
        };
        let mut found: Vec<Candidate> = Vec::new();
        let mut seen = BTreeSet::new();
        for scope in plan.scopes.clone() {
            if let Some((dst, directories)) = local {
                let mut stack = vec![scope];
                while let Some(path) = stack.pop() {
                    self.check_cancelled()?;
                    if !seen.insert(path.clone()) {
                        continue;
                    }
                    let rel = RelativePath::new(&path)?;
                    let Some(mut meta) = metadata_optional(&dst.root, &rel)? else {
                        continue;
                    };
                    if plan.keeps(&path) {
                        note(&mut identities, &meta, plan.shields(&path));
                    }
                    if plan.shields(&path) {
                        continue;
                    }
                    let directory = meta.is_dir();
                    if prune::recovery(&path) || plan.ignores(&path, directory, matcher.as_ref()) {
                        self.kept_recovery(&path);
                        plan.protect(&path);
                        // Not that of a file: other links of it are extra.
                        if directory {
                            note(&mut identities, &meta, true);
                        }
                        continue;
                    }
                    if directory {
                        directories.observe_time(&path, meta);
                        if save_times && (path.is_empty() || directories.has_marker(&path)) {
                            before.insert(path.clone(), meta.into());
                        }
                        // Only a directory this walk lists may be widened to
                        // list or empty it.
                        if meta.mode & 0o500 != 0o500 {
                            if let Some(access) = access
                                .as_deref_mut()
                                .filter(|access| access.enters_unreadable())
                            {
                                if access.prepare_for_pruning(
                                    &dst.root,
                                    &path,
                                    &meta,
                                    directory_permissions::LIST,
                                )? {
                                    meta = dst.root.metadata(&rel)?;
                                }
                            }
                        }
                        if meta.mode & 0o300 != 0o300 {
                            unwritable.insert(path.clone(), meta);
                        }
                        for name in dst.root.read_directory(&rel)? {
                            let mut child = path.clone();
                            if !child.is_empty() {
                                child.push(b'/');
                            }
                            child.extend_from_slice(&name);
                            stack.push(child);
                        }
                    }
                    found.push(Candidate {
                        depth: path.iter().filter(|&&b| b == b'/').count(),
                        size: meta.len,
                        path,
                        key: None,
                        identity: Some((meta.dev, meta.ino)),
                        kind: if directory {
                            "dir"
                        } else if meta.is_symlink() {
                            "symlink"
                        } else {
                            "file"
                        },
                    });
                }
            } else {
                let mut prefix = String::from_utf8(scope)?;
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                let spelled = self.spelling.of(&prefix);
                let beneath = |key: &str| self.spelling.of(key).starts_with(&*spelled);
                let listed = match self
                    .upload_keys
                    .get()
                    .filter(|listed| listed.prunes && listed.covers(&prefix))
                {
                    Some(listed) => listed
                        .keys
                        .iter()
                        .filter(|(key, _)| beneath(key))
                        .map(|(key, size)| (key.clone(), *size))
                        .collect(),
                    None => client::list(
                        &self.client,
                        self.options.endpoint.as_deref(),
                        &self.options.bucket,
                        &prefix,
                        self.destination_listing_concurrency(),
                    )
                    .await?
                    .into_objects(),
                };
                for (key, size) in listed {
                    self.check_cancelled()?;
                    anyhow::ensure!(
                        beneath(&key),
                        "S3 listing returned a key outside the requested prefix"
                    );
                    if !seen.insert(key.as_bytes().to_vec()) {
                        continue;
                    }
                    let directory = client::is_directory_marker(&key, size);
                    let path = if directory {
                        key.strip_suffix('/').unwrap()
                    } else {
                        &key
                    };
                    let path = path.as_bytes().to_vec();
                    if prune::recovery(&path) || plan.ignores(&path, directory, matcher.as_ref()) {
                        self.kept_recovery(&path);
                        plan.protect(&path);
                        continue;
                    }
                    // Ignored keys need not be representable as local paths.
                    local::key_path(&path)?;
                    found.push(Candidate {
                        depth: path.iter().filter(|&&b| b == b'/').count(),
                        size,
                        path,
                        key: Some(key),
                        identity: None,
                        kind: if directory { "dir" } else { "file" },
                    });
                }
            }
        }
        // Then nothing can go, and no claim has to be looked up.
        if local.is_some() && found.iter().all(|c| plan.keeps(&c.path)) {
            return Ok((Vec::new(), unwritable, before));
        }
        // The walk can have a directory under a second name, where it is mounted, besides
        // the one that is claimed. What is in it is judged there, and only there.
        let again = found.iter().filter(|c| {
            let known = |identity| identities.contains_key(&identity);
            c.kind == "dir" && c.identity.is_some_and(known) && !plan.keeps(&c.path)
        });
        let again: Vec<_> = again.map(|c| c.path.clone()).collect();
        let mut second = Plan::default();
        for path in &again {
            plan.claim(path);
            second.protect(path);
        }
        found.retain(|c| !second.shields(&c.path));
        // Claims that the walk did not come across can still have aliases there. What is
        // only copied after this is not looked up: a mount can then remember a directory
        // in another spelling that this removes.
        if let Some((dst, _)) = local {
            let later = |path: &[u8]| {
                let mut scopes = plan.scopes.iter();
                self.args.copy_policy.prune_before
                    && scopes.any(|scope| prune::beneath(path, scope).is_some())
            };
            let unseen = |path: &&[u8]| !seen.contains(*path) && !later(path);
            for path in plan.claimed_paths().filter(unseen) {
                if let Some(meta) = claimed_entry(&dst.root, path)? {
                    note(&mut identities, &meta, plan.shields(path));
                }
            }
        }
        for c in &found {
            match c.identity.and_then(|identity| identities.get(&identity)) {
                // Also where a source has it under this name.
                Some(true) => plan.protect(&c.path),
                Some(false) if !plan.keeps(&c.path) => plan.claim(&c.path),
                _ => {}
            }
        }
        if let Some((dst, _)) = local {
            let judge = |names: Vec<_>| {
                let sizes = [names.len() as u32];
                Ok(judge_names(&dst.root, &names, &sizes, usize::MAX, false)?[0])
            };
            if walked_in_several_spellings(&plan.scopes, &seen, judge)? {
                seen.clear();
            }
            keep_other_spellings(plan, &dst.root, &found, &seen)?;
        }
        found.retain(|c| {
            if c.key.is_some() {
                !plan.keeps_object(&c.path, c.kind == "dir")
            } else {
                !plan.keeps(&c.path)
            }
        });
        // Children first; never recursively remove a local directory.
        found.sort_by(|a, b| b.path.cmp(&a.path));
        Ok((found, unwritable, before))
    }

    pub(super) fn kept_recovery(&self, path: &[u8]) {
        if self.args.verbose > 0 && prune::recovery(path) {
            self.progress.println(&format!(
                "keeping recovery entry {}",
                self.display().destination(&self.args, path, false)
            ));
        }
    }

    /// Every destination key under each of `prefixes`, for pruning, which
    /// needs complete listings. Like the listing that follows the plan, this
    /// lists several prefixes at once ([`discovery::LISTINGS`]), and under a
    /// signer has their first pages signed together beforehand rather than
    /// one exchange with the signing machine as each listing starts. The
    /// listings' requests together stay within what one listing sends at a
    /// time. A listing that takes long holds up only its own prefix. An
    /// error is that of the first listing to fail.
    pub(super) async fn list_completely(
        &self,
        prefixes: Vec<String>,
    ) -> Result<DestinationListing> {
        // The first request a complete listing sends.
        self.authorize_all(
            prefixes
                .iter()
                .map(|prefix| crate::s3::listing::first_page_request(prefix, None)),
        )
        .await?;
        let concurrency = self
            .destination_listing_concurrency()
            .min(self.tuning.request_limit())
            .clamp(1, client::LISTING_REQUESTS);
        let slots = tokio::sync::Semaphore::new(concurrency);
        let mut listings = stream::iter(&prefixes)
            .map(|prefix| {
                client::list_sharing(
                    &self.client,
                    self.options.endpoint.as_deref(),
                    &self.options.bucket,
                    prefix,
                    concurrency,
                    &slots,
                    self.seen.get().map(Arc::as_ref),
                )
            })
            .buffer_unordered(discovery::LISTINGS);
        let mut found = DestinationListing {
            prunes: true,
            ..Default::default()
        };
        while let Some(listing) = listings.next().await {
            found.keys.extend(listing?.into_objects());
        }
        drop(listings);
        let respelled = found
            .keys
            .keys()
            .filter_map(|key| match self.spelling.of(key) {
                Cow::Owned(name) => Some(name),
                Cow::Borrowed(_) => None,
            });
        found.respelled = respelled.collect();
        found.prefixes = prefixes;
        Ok(found)
    }

    pub(super) async fn prepare_pruning(&self, plan: &Plan) -> Result<usize> {
        if self.authorization.is_none() || !self.args.delete {
            return Ok(0);
        }
        // Cache complete listings before disconnect. The pruning pass reuses the
        // snapshot and still skips deletions if any copy failed.
        if self.upload_keys.get().is_none() {
            let prefixes = plan
                .scopes
                .iter()
                .map(|scope| {
                    let key = std::str::from_utf8(scope)?;
                    Ok(if key.is_empty() {
                        String::new()
                    } else {
                        format!("{key}/")
                    })
                })
                .collect::<Result<_>>()?;
            let listed = self.list_completely(prefixes).await?;
            let _ = self.upload_keys.set(listed);
        }
        // A preparation error suppresses pruning, but still lets other
        // files upload. Those files need no signatures or slots for DELETE.
        if self.args.dry_run || self.progress.errors.load(Relaxed) != 0 {
            return Ok(0);
        }
        let requests = self
            .deletion_candidates(&mut plan.clone(), None, None)
            .await?
            .0
            .iter()
            .map(|candidate| {
                crate::s3::authorization::Unsigned::new("DELETE", candidate.key.as_ref().unwrap())
            })
            .collect::<Vec<_>>();
        // More deletions than --max-delete allows are refused together
        // later, so none of them needs a signature.
        if self
            .args
            .max_delete
            .is_some_and(|max| requests.len() as u64 > max)
        {
            return Ok(0);
        }
        let count = requests.len();
        self.authorize_requests(requests).await?;
        Ok(count)
    }

    async fn delete_objects(&self, candidates: &[Candidate]) -> Result<()> {
        crate::s3::delete::Deleter {
            client: &self.client,
            bucket: &self.options.bucket,
            concurrency: crate::deletion::Concurrency::s3(&self.args),
            // The delegated relay signs each operation as it runs. A
            // bucket-level bulk request is outside its grant too.
            individual: self.authorization.is_some() || self.args.storage.authorization.is_some(),
            retries: self.options.retries,
        }
        .run(
            candidates,
            |c| crate::s3::delete::Target {
                key: c.key.clone().unwrap(),
                version: None,
            },
            || self.check_cancelled(),
            |candidate, result| {
                self.deletion_finished(
                    candidate,
                    result.map(|_| ()).map_err(|e| CopyFailure {
                        message: e.message,
                        class: e.class,
                        retryable: e.retryable,
                        os_kind: e.os_kind,
                    }),
                );
            },
        )
        .await
    }

    fn deletion_finished(&self, candidate: &Candidate, result: Result<(), CopyFailure>) {
        match result {
            Ok(()) => {
                self.progress.deletions_completed.fetch_add(1, Relaxed);
                if self.args.verbose > 0 && !self.args.quiet {
                    self.progress.println(&format!(
                        "{} {}",
                        if self.args.dry_run {
                            "would delete"
                        } else {
                            "deleted"
                        },
                        self.display().destination(
                            &self.args,
                            &candidate.path,
                            candidate.kind == "dir"
                        )
                    ));
                }
                self.deletion_record(candidate, "succeeded", None);
            }
            Err(mut failure) => {
                failure.message = format!(
                    "delete {}: {}",
                    crate::output::display_name(&candidate.path),
                    failure.message,
                );
                self.progress.error_classified(
                    &failure.message,
                    Some(failure.class),
                    failure.os_kind,
                );
                self.deletion_record(candidate, "failed", Some(&failure));
            }
        }
    }

    fn deletion_record(
        &self,
        candidate: &Candidate,
        disposition: &'static str,
        failure: Option<&CopyFailure>,
    ) {
        let Some(writer) = self.progress.results_writer() else {
            return;
        };
        let path = candidate
            .key
            .as_ref()
            .map_or(candidate.path.as_slice(), |k| k.as_bytes());
        if self.args.dry_run {
            if disposition == "blocked" {
                writer.emit_blocked_deletion(path, candidate.kind);
            } else if disposition == "succeeded" {
                writer.emit_trace(&crate::results::TraceRecord {
                    ownership_conditional: false,
                    action: "delete",
                    src: None,
                    dst: path,
                    kind: candidate.kind,
                    bytes: None,
                    reason: "destination_only",
                });
            }
        } else {
            writer.emit_operation(&crate::results::OperationRecord {
                action: "delete",
                src: None,
                dst: path,
                kind: candidate.kind,
                disposition,
                bytes: None,
                attempts: None,
                retryable: failure.map(|e| e.retryable),
                class: failure.map(|e| e.class),
                os_kind: failure.and_then(|e| e.os_kind),
                message: failure.map(|e| e.message.as_str()),
            });
        }
    }
}

/// What a claim leads to, if anything: it can be beneath what is no directory here.
fn claimed_entry(root: &Root, path: &[u8]) -> Result<Option<RootMetadata>> {
    match root.metadata_optional(&RelativePath::new(path)?) {
        Err(error) if crate::sys::absent_or_nondirectory(&error) => Ok(None),
        found => found,
    }
}

// Missing ancestors are expected for dry runs and --only-existing copies.
pub(super) fn metadata_optional(root: &Root, path: &RelativePath) -> Result<Option<RootMetadata>> {
    match root.metadata_optional(path) {
        Err(error)
            if error.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            }) =>
        {
            Ok(None)
        }
        result => result,
    }
}

#[cfg(test)]
mod spelling_tests {
    use super::*;

    #[test]
    fn what_is_claimed_in_another_spelling_is_kept_if_the_claim_leads_there() {
        let directory = crate::test_support::tempdir().unwrap();
        // Stands for a file system that ignores case: the claims lead somewhere, but
        // the walk came across other names.
        for path in ["Docs/Guide.txt", "README.md"] {
            let path = directory.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, b"").unwrap();
        }
        let root = Root::open(directory.path()).unwrap();
        let mut plan = Plan::default();
        plan.scope(b"");
        for claim in ["README.md", "Docs/Guide.txt", "Away", "kept"] {
            plan.claim_file(claim.as_bytes());
        }
        std::fs::create_dir(directory.path().join("Skipped")).unwrap();
        plan.protect(b"Skipped");
        plan.claim_file(b"skipped/kept");
        let walked = [
            "readme.md",
            "docs",
            "docs/guide.txt",
            "docs/old",
            "away",
            "kept",
            "skipped",
            "skipped/file",
        ];
        let candidate = |path: &&str| Candidate {
            depth: 0,
            size: 0,
            path: path.as_bytes().to_vec(),
            key: None,
            identity: None,
            kind: "file",
        };
        let found: Vec<_> = walked.iter().map(candidate).collect();
        let seen = walked.iter().map(|path| path.as_bytes().to_vec());
        keep_other_spellings(&mut plan, &root, &found, &seen.collect()).unwrap();
        let kept = walked.iter().filter(|path| plan.keeps(path.as_bytes()));
        let expected = [
            "readme.md",
            "docs",
            "docs/guide.txt",
            "kept",
            "skipped",
            "skipped/file",
        ];
        assert_eq!(kept.copied().collect::<Vec<_>>(), expected);
    }

    #[test]
    fn the_directory_that_a_claim_goes_to_is_kept_in_any_spelling() {
        let directory = crate::test_support::tempdir().unwrap();
        // Stands for a file system that ignores case, before the copy.
        std::fs::create_dir_all(directory.path().join("k/sub")).unwrap();
        let root = Root::open(directory.path()).unwrap();
        for (kind, kept) in [("dir", true), ("file", false)] {
            let mut plan = Plan::default();
            plan.scope(b"k");
            plan.claim_file(b"k/sub/new");
            plan.claim_file(b"k/away/new");
            let walked = [("k/SUB", kind), ("k/SUB/old", "file"), ("k/AWAY", "dir")];
            let found = walked.map(|(path, kind)| Candidate {
                kind,
                ..Candidate::object(path.into(), 0, false)
            });
            let seen = walked.map(|(path, _)| path.as_bytes().to_vec()).into();
            keep_other_spellings(&mut plan, &root, &found, &seen).unwrap();
            let keeps = walked.map(|(path, _)| plan.keeps(path.as_bytes()));
            // What is no directory has to make room for one.
            assert_eq!(keeps, [kept, false, false], "{kind}");
        }
    }

    #[test]
    fn a_scope_that_is_there_in_two_spellings_is_noticed_beside_any_other_scope() {
        let seen = ["", "K", "K/one", "k", "k/one", "FOO", "foo"].map(|path| path.into());
        for (scopes, asked) in [
            (&["k", ""][..], true),
            (&["k", "K"], true),
            (&["k/one", "x"], true),
            // Two sources whose contents go to the same place are no two spellings.
            (&["", ""], false),
        ] {
            let scopes: Vec<_> = scopes
                .iter()
                .map(|scope| scope.as_bytes().to_vec())
                .collect();
            for verdict in [
                NameVerdict::One(0, 1),
                NameVerdict::Unsure(0, 1),
                NameVerdict::Apart,
            ] {
                let mut questions = 0;
                let several = walked_in_several_spellings(&scopes, &seen.clone().into(), |names| {
                    assert_eq!(names.len(), 2);
                    questions += 1;
                    Ok(verdict)
                });
                assert_eq!(questions, usize::from(asked), "{scopes:?}");
                assert_eq!(several.unwrap(), asked && verdict != NameVerdict::Apart);
            }
        }
    }
}
