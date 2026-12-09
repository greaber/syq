//! Copies between buckets that plan as they list, holding a bounded number
//! of keys however many the buckets hold.
//!
//! The copy that lists everything first (`download_plan`) holds every source
//! key, and every destination key too when it prunes. Here each source prefix
//! is listed in UTF-8 byte order ([`Listing`]) and every key becomes a job as
//! the listing reaches it. Jobs wait for a worker in a bounded queue, so the
//! listing stays only that far ahead of the copy.
//!
//! A copy that prunes lists the destination prefix beside the source and
//! joins the two key by key (`Planner::join`): a source key the destination
//! holds brings its size, one it lacks is absent there, and a destination
//! key the source lacks is deleted once the whole copy has succeeded. Other
//! copies learn about their destination keys as a plan listed first does
//! ([`lookup::Lookup`]): from a listing that follows the jobs only where
//! that saves requests.
//!
//! The decisions are those of `download_plan`: ignore rules, size limits,
//! `--where` and `--copy-if`, collisions, directory markers and what pruning
//! keeps. Where one needs what comes later, such as whether anything lies
//! beneath a directory marker, it waits for the listing to pass it:
//! everything beneath a key follows it directly in byte order.
//!
//! Only copies whose plan can be made this way, from listings whose store
//! documents byte order, are planned so ([`Engine::streams`]); the others
//! list everything first. So does a copy whose store turns out to list keys
//! out of byte order before any object's copy has begun; one that has begun
//! stops ([`Started`]).
//!
//! A copy of one prefix that does not prune also saves how far it has come:
//! the key up to which every job has finished, which a rerun starts its
//! listing after ([`watermark`]).
//!
//! Two kinds of copy are only ever planned here, whatever their stores
//! document. A copy that takes one shard of a prefix (`--shard`) lists the
//! top-level names it owns, in the source and, when it prunes, in the
//! destination: the join needs both in byte order, which a listing one page
//! after another shows or fails for want of. A copy from an inventory
//! (`--s3-inventory`) lists no source at all ([`Planner::inventory`]).
use super::super::listing::{
    self,
    ordered::{Listing, Misordered, Object as Key},
};
use super::*;
use aws_sdk_s3::operation::head_object::HeadObjectOutput;
use std::sync::atomic::{AtomicU8, Ordering::SeqCst};
use tokio::sync::mpsc;

mod lookup;
#[cfg(test)]
mod tests;
mod watermark;
use watermark::{Frontier, Mark};

/// Jobs planned ahead of the workers.
const QUEUE: usize = 1024;
/// Jobs the copy sizes its concurrency from, or as many as arrive within
/// [`SAMPLE_WAIT`] of the first.
const SAMPLE: usize = 1000;
const SAMPLE_WAIT: Duration = Duration::from_secs(1);
/// Sources a copy that plans as it lists may name. Each is planned in turn,
/// in its own key order, so the destination listing that follows the jobs
/// starts again for each, where a plan listed first sorts them all together.
const SELECTORS: usize = 16;
/// Keys of an inventory looked up at a time, ahead of the plan.
const LOOKUPS: usize = 64;

/// One object to copy, with what is known of its destination key.
struct Work {
    job: Download,
    listed: Listed,
    /// The job's number in the copy's [`Frontier`], where it is followed.
    ticket: Option<u64>,
}

/// A source name with its destination.
struct Selector {
    key: String,
    /// The destination path of the object, or of the prefix's contents.
    path: String,
    selection: SourceSelection,
    /// The exact object it names, if it names one.
    exact: Option<Box<(Object, HeadObjectOutput)>>,
    source_prefix: String,
    destination_prefix: String,
}

/// Whether a source is named as a prefix, whatever object its name holds.
fn names_prefix(selection: SourceSelection) -> bool {
    matches!(
        selection,
        SourceSelection::Contents | SourceSelection::Directory
    )
}

fn directory_prefix(path: &str) -> String {
    if path.is_empty() {
        String::new()
    } else {
        format!("{path}/")
    }
}

/// Whether two of `paths` are the same or lie one beneath the other.
fn related(paths: &[String]) -> bool {
    let unique: HashSet<&str> = paths.iter().map(String::as_str).collect();
    unique.len() != paths.len()
        || (paths.len() > 1 && unique.contains(""))
        || paths.iter().any(|path| {
            path.match_indices('/')
                .any(|(slash, _)| unique.contains(&path[..slash]))
        })
}

/// Whether `path` lies beneath `ancestor`, both relative to one directory.
fn lies_beneath(path: &str, ancestor: &str) -> bool {
    !path.is_empty()
        && (ancestor.is_empty()
            || path
                .strip_prefix(ancestor)
                .is_some_and(|rest| rest.starts_with('/')))
}

/// Source paths claimed that a later key of the listing may collide with.
///
/// In byte order every key that starts with another follows it before any
/// other key, so the claims whose keys start the current one are all that a
/// later key can meet: a file with something beneath it, or two keys of one
/// path. Paths are as `local::key_path` spells them, which is not always as
/// their keys do: `a/` and `a//` are one directory, and `.` and a file
/// named as the source prefix are the source's own path.
#[derive(Clone, Default)]
struct Claims {
    /// Each path, with whether it is a directory. Each starts the next.
    claimed: Vec<(String, bool)>,
    /// Whether any path beneath the source's own is claimed. A file at the
    /// source's own path can be listed after keys beneath it (`.`).
    beneath: bool,
}

impl Claims {
    /// Forget the claims the listing has left behind at the key `relative`.
    fn leave(&mut self, relative: &str) {
        while self
            .claimed
            .last()
            .is_some_and(|(path, _)| !relative.starts_with(path.as_str()))
        {
            self.claimed.pop();
        }
    }

    /// Claim `path`, relative to `root`, as `local::claim` does over a whole
    /// plan. The listing is at this path's key.
    fn claim(&mut self, root: &str, path: &str, directory: bool) -> Result<()> {
        for (claimed, is_directory) in &self.claimed {
            if path == claimed {
                bail!("multiple sources map to {:?}", local::join(root, path));
            }
            if !is_directory && lies_beneath(path, claimed) {
                bail!(
                    "file/directory collision at {:?}",
                    local::join(root, claimed)
                );
            }
        }
        if !path.is_empty() {
            self.beneath = true;
        } else if !directory && self.beneath {
            bail!("file/directory collision at {root:?}");
        }
        self.claimed.push((path.to_owned(), directory));
        Ok(())
    }
}

/// What pruning keeps of the destination keys the join is passing, as
/// `prune::Plan` decides over a whole plan.
#[derive(Default)]
struct Kept {
    /// Paths that keep themselves and everything beneath them. Each starts
    /// the next.
    protected: Vec<String>,
    /// Directory markers only the destination holds, which stay if anything
    /// beneath them does.
    markers: Vec<Key>,
    /// Files only the destination holds whose keys start the join's current
    /// one. A directory marker of the same path follows its file, and
    /// keeps it when pruning keeps the marker.
    files: Vec<Key>,
}

impl Kept {
    /// Move on to the key `relative`: the files left behind, and the
    /// markers with nothing kept beneath them, are `found` to delete.
    fn leave(&mut self, prefix: &str, relative: &str, found: &mut Vec<pruning::Candidate>) {
        while self
            .protected
            .last()
            .is_some_and(|path| !relative.starts_with(path.as_str()))
        {
            self.protected.pop();
        }
        for (waiting, directory) in [(&mut self.files, false), (&mut self.markers, true)] {
            while waiting
                .last()
                .is_some_and(|entry| !relative.starts_with(&entry.key[prefix.len()..]))
            {
                let entry = waiting.pop().unwrap();
                found.push(pruning::Candidate::object(entry.key, entry.size, directory));
            }
        }
    }

    /// Something is kept or copied at the join's place, which lies beneath
    /// every marker waiting.
    fn claim(&mut self) {
        self.markers.clear();
    }

    /// Keep `path`, with everything beneath it and the file waiting at it.
    fn protect(&mut self, prefix: &str, path: &str) {
        self.claim();
        self.files.retain(|file| &file.key[prefix.len()..] != path);
        self.protected.push(path.to_owned());
    }

    fn shields(&self, path: &str) -> bool {
        self.protected.iter().any(|protected| {
            protected.is_empty()
                || path == protected
                || path
                    .strip_prefix(protected.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    }
}

/// What a source key claims for pruning: the directory or the file at a
/// path beneath the selector's.
#[derive(PartialEq, Eq)]
enum Claim {
    None,
    Directory(String),
    File(String),
}

/// A source directory marker waiting to learn whether anything selected
/// lies beneath it (`--s3-directory-markers=empty`).
struct Marker {
    /// What starts the keys beneath its directory, relative to the
    /// selector's prefix: its path and a slash.
    beneath: String,
    job: Download,
    listed: Option<Listed>,
    /// Its place in the plan, where the listing met it.
    mark: Option<Arc<Mark>>,
}

/// A source object on its way to becoming a job.
struct Entry {
    key: String,
    size: u64,
    /// Relative to the selector's source prefix.
    relative: String,
    service_time: Option<(i64, u32)>,
    /// What a HEAD said of the object, where the plan asked.
    head: Option<Box<(Object, HeadObjectOutput)>>,
    /// Whether the copy names the object itself, not a prefix that holds
    /// it.
    named: bool,
}

/// What the destination listing joined with a source key says about it.
enum Joined {
    /// The destination is not listed beside the source.
    Unlisted,
    Present(u64),
    /// The key falls between two the destination lists, or after its last:
    /// in the byte order the store documents, it is absent.
    Absent,
}

/// How a copy that planned as it listed ended.
pub(super) enum Streamed {
    Done,
    /// A store listed keys out of byte order before any object's copy
    /// began: list everything first. Nothing was copied or reported.
    Unordered,
}

/// Whether any object's copy has begun.
///
/// A listing found out of byte order ends a plan made as it listed. While no
/// job has begun, nothing has been written, counted or reported, and the
/// copy can start afresh from a plan listed first. Once one has, that plan
/// would meet what this one did: objects it created would be refused as
/// existing, counted again as unchanged, or judged after an overwrite. So
/// the copy stops instead.
#[derive(Default)]
struct Started(AtomicU8);

impl Started {
    const WAITING: u8 = 0;
    const BEGUN: u8 = 1;
    const CLOSED: u8 = 2;

    /// A job is about to begin. False once the plan has failed: the jobs
    /// still queued then do not begin.
    fn begin(&self) -> bool {
        matches!(
            self.0
                .compare_exchange(Self::WAITING, Self::BEGUN, SeqCst, SeqCst),
            Ok(_) | Err(Self::BEGUN)
        )
    }

    /// The plan failed: no further job begins. Returns whether any had.
    fn close(&self) -> bool {
        self.0.swap(Self::CLOSED, SeqCst) == Self::BEGUN
    }
}

impl Engine {
    /// Whether this copy between buckets plans as it lists.
    ///
    /// Its listings must be in byte order, and a listing in order runs ahead
    /// of the copy only where the store documents that order
    /// (`listing::lists_in_byte_order`): elsewhere it would take one request
    /// after another, where the plan listed first lists directories side by
    /// side. So the source's store must document the order, and the
    /// destination's too when the copy prunes; other copies list the
    /// destination only as far as that saves requests, in any order.
    ///
    /// A mapping names its objects one by one; a copy another machine signs
    /// for prepares every request before any is sent; a move's removal lists
    /// what it removes anyway; `--prune-before` and
    /// `--s3-directory-markers=empty` with `--where` need the whole plan
    /// before the first copy; and a directory bucket's destination listing
    /// is complete or nothing. Sources whose destinations lie inside one
    /// another are checked against each other over the whole plan, and many
    /// sources are sorted into one ([`SELECTORS`]). These list everything
    /// first.
    fn streams(&self, target: &str) -> bool {
        if self.planned_apart() {
            return true;
        }
        // Debug builds let the S3 suite run one copy through both plans.
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_S3_LIST_FIRST").is_some_and(|v| v == "1") {
            return false;
        }
        let unordered =
            |bucket: &str| !listing::lists_in_key_order(bucket) || bucket.ends_with("--xa-s3");
        let Some(source) = self.options.route.source_bucket() else {
            return false;
        };
        let destination = self.options.bucket.as_str();
        let documented = listing::lists_in_byte_order(self.source_endpoint(), source)
            && (!self.args.delete
                || listing::lists_in_byte_order(self.options.endpoint.as_deref(), destination));
        let locations = &self.args.native.locations;
        let count = locations.len() - 1;
        if self.args.mapping.path.is_some()
            || self.authorization.is_some()
            || self.args.copy_policy.moving
            || self.args.copy_policy.prune_before
            || self.options.source_version.is_some()
            || !self.options.extra_destination_paths.is_empty()
            || (self.options.directory_markers == super::super::DirectoryMarkers::Empty
                && self.args.selection.expressions.active())
            || !documented
            || unordered(destination)
            || !(1..=SELECTORS).contains(&count)
        {
            return false;
        }
        // A path that cannot be a key is the plan's to report.
        let paths: Result<Vec<String>> = locations[..count]
            .iter()
            .map(|location| local::upload_destination(&self.args, target, location))
            .collect();
        paths.is_ok_and(|paths| !related(&paths))
    }

    /// Each source's key, destination path and selection, as
    /// `download_plan` reads them.
    fn stream_names(&self, target: &str) -> Result<Vec<(String, String, SourceSelection)>> {
        let count = self.args.native.locations.len() - 1;
        let base = local::key_path(
            self.args
                .native
                .source_root
                .as_deref()
                .or(self.args.native.source_cwd.as_deref())
                .unwrap_or(b"."),
        )?;
        self.args.native.locations[..count]
            .iter()
            .map(|location| {
                let key = local::join(&base, &local::key_path(&location.path)?);
                let path =
                    if self.args.native.placement == Placement::As || location.copies_contents() {
                        target.to_owned()
                    } else {
                        local::join(
                            target,
                            &local::key_path(
                                crate::cli::native_basename(&location.path)
                                    .context("source has no basename")?,
                            )?,
                        )
                    };
                Ok((key, path, location.selection))
            })
            .collect()
    }

    /// The start of everything under a source prefix, or with `after`, of
    /// everything there after that key.
    fn source_listing(&self, prefix: &str, after: Option<String>) -> Listing {
        let bucket = self.options.route.source_bucket().unwrap();
        self.listing(
            self.source_client().clone(),
            bucket,
            listing::lists_in_byte_order(self.source_endpoint(), bucket),
            prefix,
            after,
        )
    }

    /// The start of a listing of `prefix` in byte order: of every key, or
    /// for a copy that takes a shard, of the keys whose top-level names the
    /// shard owns. A source key and the destination key it is copied to
    /// have one top-level name, so the shard's two listings hold the keys
    /// the join compares.
    fn listing(
        &self,
        client: Client,
        bucket: &str,
        divides: bool,
        prefix: &str,
        after: Option<String>,
    ) -> Listing {
        let concurrency = self.options.concurrency.min(client::LISTING_REQUESTS);
        match self.options.shard {
            Some(shard) => Listing::start_owned(
                client,
                bucket.to_owned(),
                divides,
                prefix.to_owned(),
                after,
                concurrency,
                Arc::new(move |name: &str| shard.owns(name)),
            ),
            None => Listing::start(
                client,
                bucket.to_owned(),
                divides,
                prefix.to_owned(),
                after,
                concurrency,
            ),
        }
    }

    /// Whether this copy has no plan listed first: it takes a shard of its
    /// source, or the keys an inventory lists.
    pub(super) fn planned_apart(&self) -> bool {
        self.options.shard.is_some() || self.options.inventory.is_some()
    }

    /// A copy without a plan listed first met a listing out of byte order.
    fn out_of_order(&self, error: &anyhow::Error) -> anyhow::Error {
        anyhow::anyhow!(
            "{}; a copy with {} plans from listings in byte order and cannot go on. Nothing was copied or deleted",
            error.root_cause(),
            if self.options.shard.is_some() {
                "--shard"
            } else {
                "--s3-inventory"
            }
        )
    }

    /// Whether a rerun of this copy may start its source listing after the
    /// key an earlier run reached ([`watermark`]).
    ///
    /// Only a copy of one prefix does: its keys are planned in one order,
    /// in which one key says how far the copy has come. A copy that prunes
    /// must see every source key again to tell which destination keys have
    /// none; a preview changes nothing to go on from; and a copy that must
    /// create its destination cannot be run again.
    ///
    /// An inventory's keys come in no order. And a listing that starts
    /// after a key is relied on only where the store documents byte order:
    /// every other copy that resumes is of such a store, and a shard of
    /// another store starts at its first key.
    fn resumes(&self, selectors: &[Selector]) -> bool {
        let source = self.options.route.source_bucket().unwrap();
        !self.args.delete
            && !self.args.dry_run
            && self.args.native.target_existence != Existence::New
            && self.options.inventory.is_none()
            && (self.options.shard.is_none()
                || listing::lists_in_byte_order(self.source_endpoint(), source))
            && matches!(selectors, [only] if only.exact.is_none())
    }

    fn save_watermark(&self, watermark: &checkpoint::Watermark) -> bool {
        self.checkpoints
            .get()
            .is_some_and(|checkpoints| checkpoints.save_watermark(watermark))
    }

    /// Forget how far the copy has come: its next run starts at the first
    /// key again.
    fn clear_watermark(&self) {
        if let Some(checkpoints) = self.checkpoints.get() {
            checkpoints.clear_watermark();
        }
    }

    /// The source selectors, and whether the copy names one exact object
    /// (for `check_upload_placement`).
    async fn stream_selectors(
        &self,
        named: Vec<(String, String, SourceSelection)>,
        target: &str,
    ) -> Result<(Vec<Selector>, Option<bool>)> {
        let source_bucket = self.options.route.source_bucket().unwrap();
        // Look up the named objects at the same time, as `download_plan` does.
        let resolved: Vec<Result<Selector>> = stream::iter(named)
            .map(|(key, path, selection)| async move {
                self.check_cancelled()?;
                let directory = names_prefix(selection);
                let exact = if key.is_empty() {
                    None
                } else if directory {
                    if client::head(self.source_client(), source_bucket, &key)
                        .await?
                        .is_some()
                    {
                        bail!("S3 selector requires a prefix but an object exists at {key:?}");
                    }
                    None
                } else {
                    self.source_head(&key, false).await?
                };
                if exact.is_none() && selection == SourceSelection::File {
                    bail!("S3 source object {key:?} is missing");
                }
                Ok(Selector {
                    source_prefix: directory_prefix(&key),
                    destination_prefix: directory_prefix(&path),
                    key,
                    path,
                    selection,
                    exact: exact.map(Box::new),
                })
            })
            .buffered(32)
            .collect()
            .await;
        let selectors = resolved.into_iter().collect::<Result<Vec<_>>>()?;
        let single_object = match selectors.as_slice() {
            [] => None,
            [only] => Some(
                only.selection != SourceSelection::Contents
                    && only.path == target
                    && only.exact.as_ref().is_some_and(|exact| {
                        !client::is_directory_marker(&exact.0.key, exact.0.size)
                    }),
            ),
            _ => Some(false),
        };
        Ok((selectors, single_object))
    }

    fn same_storage_service(&self) -> bool {
        self.options.route.is_server_copy()
            || super::super::prefix::same_storage(
                self.source_endpoint(),
                self.options.endpoint.as_deref(),
            )
    }

    /// Refuse source and destination keys that overlap in one bucket, as
    /// `download_plan` does once it has listed everything.
    fn check_stream_overlap(&self, selectors: &[Selector], planner: &Planner) -> Result<()> {
        // Two prefixes can name one bucket of one service. The clients know
        // the endpoints they actually reach.
        let same_bucket = self.options.route.source_bucket() == Some(self.options.bucket.as_str())
            && self.same_storage_service();
        if !same_bucket {
            return Ok(());
        }
        let mut sources = Vec::new();
        let mut targets = Vec::new();
        for selector in selectors {
            match &selector.exact {
                None => {
                    sources.push((selector.source_prefix.clone(), true));
                    targets.push((selector.destination_prefix.clone(), true));
                }
                Some(exact) => {
                    let (object, _) = &**exact;
                    let directory = client::is_directory_marker(&object.key, object.size);
                    // A named object that the ignore rules or size limits
                    // leave out is not copied onto anything.
                    if !directory && planner.leaves_out_named(object) {
                        continue;
                    }
                    sources.push((object.key.clone(), false));
                    targets.push((
                        if directory {
                            format!("{}/", selector.path)
                        } else {
                            selector.path.clone()
                        },
                        false,
                    ));
                }
            }
        }
        server_copy::check_overlap(&sources, &targets)
    }

    /// Copy between buckets, planning as the listings go. `None` when this
    /// copy lists everything first instead, having done nothing here.
    pub(super) async fn stream_copy(self: &Arc<Self>) -> Result<Option<Streamed>> {
        let target = local::key_path(&self.args.native.locations.last().unwrap().path)?;
        if !self.streams(&target) {
            return Ok(None);
        }
        // The S3 suite confirms through this which copies plan this way.
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_S3_REPORT_PLAN").is_some_and(|v| v == "1") {
            crate::output::diagnostic!("syq: test hook: copy plans as it lists");
        }
        let named = self.stream_names(&target)?;
        // A source named as a prefix is listed while the names are looked
        // up, as a plan listed first overlaps the two.
        let lists = self.options.inventory.is_none();
        let mut first = named
            .first()
            .filter(|(_, _, selection)| lists && names_prefix(*selection))
            .map(|(key, _, _)| self.source_listing(&directory_prefix(key), None));
        let (selectors, single_object) = self.stream_selectors(named, &target).await?;
        if let Some(object) = selectors
            .iter()
            .find(|selector| self.planned_apart() && selector.exact.is_some())
        {
            bail!(
                "--shard and --s3-inventory copy a bucket path, and {:?} names one object",
                object.key
            );
        }
        let (sender, receiver) = mpsc::channel(QUEUE);
        let started = Arc::new(Started::default());
        let mut planner = Planner::new(self.clone(), sender, target)?;
        self.check_stream_overlap(&selectors, &planner)?;
        let resumes = self.resumes(&selectors);
        let mut resumed = false;
        if resumes {
            let prefix = selectors[0].source_prefix.as_str();
            // The listing is under way while the checkpoints open, so a
            // copy with nothing to resume starts no later for them.
            first.get_or_insert_with(|| self.source_listing(prefix, None));
            let checkpoints = self.checkpoints().await?;
            if let Some(saved) = checkpoints.watermark() {
                match Mark::restore(saved).filter(|mark| mark.key.starts_with(prefix)) {
                    Some(mark) => {
                        self.progress.eprintln(&format!(
                            "syq: resuming after {:?}: an earlier run of this copy finished every source key up to it, and this run does not look at them again",
                            mark.key
                        ));
                        first = Some(self.source_listing(prefix, Some(mark.key.clone())));
                        planner.resume = Some(mark);
                        resumed = true;
                    }
                    // Not one this build can go on from.
                    None => checkpoints.clear_watermark(),
                }
            }
            if checkpoints.saves() {
                planner.frontier = Some(Arc::default());
            }
        }
        let frontier = planner.frontier.clone();
        // The first prefix shows that it holds something before anything
        // else is asked of the destination, as a plan listed first does.
        if let Some(selector) = selectors
            .first()
            .filter(|selector| lists && selector.exact.is_none())
        {
            let sources =
                first.get_or_insert_with(|| self.source_listing(&selector.source_prefix, None));
            match sources.peek().await {
                Ok(Some(_)) => {}
                // Nothing follows the key an earlier run reached. That run
                // found objects under the prefix: see that it still holds
                // one, as a copy from its first key would. A shard that
                // owns none of the prefix's names sees the same of it, so
                // that only a prefix that holds objects is ever copied, or
                // pruned to.
                Ok(None)
                    if (resumed || self.options.shard.is_some())
                        && client::prefix_exists(
                            self.source_client(),
                            self.options.route.source_bucket().unwrap(),
                            &selector.source_prefix,
                        )
                        .await? => {}
                Ok(None) => {
                    if resumed {
                        self.clear_watermark();
                    }
                    bail!("S3 source prefix {:?} contains no objects", selector.key)
                }
                Err(error) if unordered(&error) => {
                    self.source_unordered.store(true, Relaxed);
                    if self.same_storage_service() {
                        self.destination_unordered.store(true, Relaxed);
                    }
                    // The plan listed first starts at the first key.
                    if resumes {
                        self.clear_watermark();
                    }
                    if self.planned_apart() {
                        return Err(self.out_of_order(&error));
                    }
                    self.warn_unordered(&error);
                    return Ok(Some(Streamed::Unordered));
                }
                Err(error) => return Err(error),
            }
        }
        self.check_upload_placement(single_object).await?;
        // What the plan counts before any job begins, to take back if the
        // copy starts afresh.
        let progress = &self.progress;
        let counted = (
            progress.paths_ignored.load(Relaxed),
            progress.files_excluded.load(Relaxed),
        );
        let planned = async {
            let result = planner.run(&selectors, first).await;
            // After a failed plan, the jobs still queued do not begin.
            let begun = result.is_err() && started.close();
            // Closing the queue lets the workers finish.
            drop(planner.sender.take());
            (result, begun)
        };
        let copied = self.stream_jobs(receiver, started.clone(), frontier.clone());
        let ((planned, begun), copied) = tokio::join!(planned, copied);
        if let Some(frontier) = &frontier {
            frontier.finish(|watermark| self.save_watermark(watermark));
        }
        // In a listing out of byte order no key says how far a copy has
        // come, whether or not the copy was also cancelled.
        if resumes && planned.as_ref().is_err_and(unordered) {
            self.clear_watermark();
        }
        match planned {
            // A store that does not list in byte order cannot be joined key
            // by key. Nothing is deleted on the strength of its order.
            Err(error) if unordered(&error) && !self.cancelled.load(Relaxed) => {
                copied?;
                if begun && self.args.dry_run {
                    bail!(
                        "{} after the preview began; nothing was changed",
                        error.root_cause()
                    );
                }
                if begun {
                    bail!(
                        "{} after the copy began; the objects already copied stay, the others were not copied, and nothing was deleted",
                        error.root_cause()
                    );
                }
                if self.planned_apart() {
                    return Err(self.out_of_order(&error));
                }
                // Nothing was copied, counted or reported: the copy starts
                // afresh from a plan listed first.
                progress.paths_ignored.store(counted.0, Relaxed);
                progress.files_excluded.store(counted.1, Relaxed);
                progress.files_total.store(0, Relaxed);
                progress.bytes_total.store(0, Relaxed);
                let same = self.same_storage_service();
                let destination = planner.destination_unordered || planner.lookup.unordered();
                if !destination || same {
                    self.source_unordered.store(true, Relaxed);
                }
                if destination || same {
                    self.destination_unordered.store(true, Relaxed);
                }
                self.warn_unordered(&error);
                return Ok(Some(Streamed::Unordered));
            }
            // The planner stops with the workers when the copy is cancelled.
            Err(error) => return Err(copied.err().unwrap_or(error)),
            Ok(()) => copied?,
        }
        progress.scan_done.store(true, Relaxed);
        progress.finish_transfer();
        for error in planner.destination_errors.drain(..) {
            self.progress
                .error(&format!("list S3 destination: {error:#}"));
        }
        if self.args.delete {
            self.check_cancelled()?;
            if self.progress.errors.load(Relaxed) != 0 {
                self.progress
                    .eprintln("syq: copy or scan reported errors; skipping deletions");
            } else if let Some(error) = planner.prune_failed.take() {
                self.progress.error(&format!("plan deletions: {error:#}"));
                self.progress
                    .eprintln("syq: destination walk reported errors; skipping deletions");
            } else {
                self.prune_objects(std::mem::take(&mut planner.found))
                    .await?;
            }
        }
        // The listing ran to its end, and every key had its turn. The next
        // run looks at them all again, those before an object that failed
        // too: only a copy that was interrupted goes on from a key, or one
        // object that keeps failing would hide every change before it.
        if resumes && !self.cancelled.load(Relaxed) {
            self.clear_watermark();
        }
        Ok(Some(Streamed::Done))
    }

    fn warn_unordered(&self, error: &anyhow::Error) {
        self.progress.warning(&format!(
            "{}; listing every key before copying instead",
            error.root_cause()
        ));
    }

    /// Copy the planned jobs as they arrive.
    async fn stream_jobs(
        self: &Arc<Self>,
        mut receiver: mpsc::Receiver<Work>,
        started: Arc<Started>,
        frontier: Option<Arc<Frontier>>,
    ) -> Result<()> {
        // Size the copy's concurrency from its first jobs.
        let mut first = Vec::new();
        if let Some(work) = receiver.recv().await {
            first.push(work);
            let deadline = tokio::time::Instant::now() + SAMPLE_WAIT;
            while first.len() < SAMPLE {
                match tokio::time::timeout_at(deadline, receiver.recv()).await {
                    Ok(Some(work)) => first.push(work),
                    Ok(None) | Err(_) => break,
                }
            }
        }
        let workers = self.object_workers(first.iter().map(|work| work.job.size))?;
        super::super::admission::parallel_stream(receiver, first, workers, |work: Work| {
            let engine = self.clone();
            let started = started.clone();
            let frontier = frontier.clone();
            async move {
                let Work {
                    mut job,
                    listed,
                    ticket,
                } = work;
                // A job that does not begin never ends: the watermark
                // stays before it.
                engine.check_cancelled()?;
                if !started.begin() {
                    return Ok(());
                }
                let result = engine
                    .copy_object(&mut job, listed)
                    .await
                    .map_err(|error| engine.copy_error(error));
                engine.settle(job.key.as_bytes(), &job.path, job.kind, &result, None);
                if let (Some(frontier), Some(ticket)) = (frontier, ticket) {
                    frontier.settle(ticket, result.is_ok(), |watermark| {
                        engine.save_watermark(watermark)
                    });
                }
                Ok(())
            }
        })
        .await
    }
}

/// Whether a store listed keys out of byte order.
fn unordered(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| cause.is::<Misordered>())
}

struct Planner {
    engine: Arc<Engine>,
    /// The job queue, until the plan ends.
    sender: Option<mpsc::Sender<Work>>,
    target: String,
    matcher: Option<ignore::gitignore::Gitignore>,
    min: u64,
    max: u64,
    /// The ignored directory the source listing is in, counted once.
    subtrees: HashSet<String>,
    claims: Claims,
    kept: Kept,
    /// The source marker waiting, if any: one that waits has nothing
    /// planned beneath it, and so no other marker.
    marker: Option<Marker>,
    /// The path of the last job planned for the selector, beneath its own,
    /// where markers wait to learn whether their directories are empty.
    planned: Option<String>,
    /// For a copy that does not prune, what is known of the destination.
    lookup: lookup::Lookup,
    /// Jobs waiting for the lookup to begin, each with its place in the plan.
    held: Vec<(Download, Option<Arc<Mark>>)>,
    /// Destination objects to delete, of which this many were found
    /// before the selector in hand.
    found: Vec<pruning::Candidate>,
    found_before: usize,
    /// Why deletions cannot be planned, if they cannot.
    prune_failed: Option<anyhow::Error>,
    /// Destination listing errors, deferred until the streaming plan settles
    /// so an early fallback to list-first leaves no error behind.
    destination_errors: Vec<anyhow::Error>,
    /// The first job planned for a pruning copy, held until a second job
    /// arrives so a singleton plan (even after filters) asks with HEAD.
    first_prune: Option<(Download, Listed)>,
    /// Jobs handed to the transfer workers so far.
    queued: usize,
    /// The destination could not be listed: every key gets its HEAD.
    unlisted: bool,
    /// The destination listing returned keys out of byte order.
    destination_unordered: bool,
    /// Where the copy's jobs are followed, when a rerun may start after
    /// those that finished ([`watermark`]).
    frontier: Option<Arc<Frontier>>,
    /// Where an earlier run of the copy got to, which this one's listing
    /// starts after.
    resume: Option<Mark>,
}

impl Planner {
    fn new(engine: Arc<Engine>, sender: mpsc::Sender<Work>, target: String) -> Result<Self> {
        let size = |value: Option<&str>, default| {
            value
                .map(crate::cli::parse_size)
                .transpose()
                .map(|size| size.unwrap_or(default))
        };
        Ok(Self {
            matcher: crate::scan::build_ignore(&engine.args.selection.ignore_lines)?,
            min: size(engine.args.min_size.as_deref(), 0)?,
            max: size(engine.args.max_size.as_deref(), u64::MAX)?,
            lookup: lookup::Lookup::new(engine.clone())?,
            engine,
            sender: Some(sender),
            target,
            subtrees: HashSet::new(),
            claims: Claims::default(),
            kept: Kept::default(),
            marker: None,
            planned: None,
            held: Vec::new(),
            found: Vec::new(),
            found_before: 0,
            prune_failed: None,
            destination_errors: Vec::new(),
            first_prune: None,
            queued: 0,
            unlisted: false,
            destination_unordered: false,
            frontier: None,
            resume: None,
        })
    }

    /// Whether the ignore rules or size limits leave out a named file.
    fn leaves_out_named(&self, object: &Object) -> bool {
        crate::scan::selected_file_is_ignored(self.matcher.as_ref(), object.key.as_bytes())
            || object.size < self.min
            || object.size > self.max
    }

    async fn run(&mut self, selectors: &[Selector], mut first: Option<Listing>) -> Result<()> {
        for (index, selector) in selectors.iter().enumerate() {
            self.engine.check_cancelled()?;
            let last = index + 1 == selectors.len();
            match &selector.exact {
                Some(exact) => {
                    let (object, _) = &**exact;
                    let entry = Entry {
                        key: object.key.clone(),
                        size: object.size,
                        relative: String::new(),
                        service_time: None,
                        head: Some(exact.clone()),
                        named: true,
                    };
                    self.begin_selector();
                    self.source(selector, entry, Joined::Unlisted, last.then_some(0))
                        .await?;
                }
                None if self.engine.options.inventory.is_some() => {
                    self.inventory(selector).await?
                }
                None => {
                    let sources = match first.take() {
                        Some(sources) => sources,
                        None => self.engine.source_listing(&selector.source_prefix, None),
                    };
                    self.join(selector, sources, last).await?;
                }
            }
        }
        if let Some((only_job, _)) = self.first_prune.take() {
            self.queue(only_job, Listed::Unknown, None).await?;
        }
        self.begin_lookup(0, true).await
    }

    /// Forget what the selector before this one left: each has its own
    /// keys, paths and destination.
    fn begin_selector(&mut self) {
        self.claims = Claims::default();
        self.kept = Kept::default();
        self.found_before = self.found.len();
        self.planned = None;
        self.subtrees.clear();
        self.lookup.restart();
    }

    /// Keep `path`, beneath the selector's, and everything beneath it.
    fn protect(&mut self, selector: &Selector, path: &str) {
        if path.is_empty() {
            // The selector's whole destination is kept. A file at its own
            // path can be listed after keys found to delete (`.`).
            self.found.truncate(self.found_before);
            self.kept.files.clear();
        }
        self.kept.protect(&selector.destination_prefix, path);
    }

    /// Plan everything under a selector's prefix, joined with the
    /// destination's listing when the copy prunes. `last` says whether the
    /// selector is the copy's last.
    async fn join(&mut self, selector: &Selector, mut sources: Listing, last: bool) -> Result<()> {
        let engine = self.engine.clone();
        let pruning = engine.args.delete;
        self.begin_selector();
        let mut destinations = (pruning && !self.unlisted).then(|| {
            engine.listing(
                engine.client.clone(),
                &engine.options.bucket,
                listing::lists_in_byte_order(
                    engine.options.endpoint.as_deref(),
                    &engine.options.bucket,
                ),
                &selector.destination_prefix,
                None,
            )
        });
        let source_at = selector.source_prefix.len();
        let destination_at = selector.destination_prefix.len();
        // A listing that starts after the key an earlier run reached goes
        // on from what that run's plan had decided there, and may hold
        // nothing more: the copy saw that the prefix still holds objects.
        let mut found = match self.resume.take() {
            Some(mark) => {
                self.claims = mark.claims;
                self.planned = Some(mark.planned);
                true
            }
            // A shard may own none of the prefix's names: the copy saw
            // that the prefix holds objects before it planned.
            None => engine.options.shard.is_some(),
        };
        loop {
            engine.check_cancelled()?;
            let source = sources
                .peek()
                .await?
                .map(|key| key.key[source_at..].to_owned());
            let destination = match destinations.as_mut() {
                None => None,
                Some(listing) => match listing.peek().await {
                    Ok(key) => key.map(|key| key.key[destination_at..].to_owned()),
                    Err(error) => {
                        self.destination_failed(error)?;
                        destinations = None;
                        None
                    }
                },
            };
            // The destination's keys before the source's next are its
            // alone.
            let source = match (source, destination.as_ref()) {
                (None, None) => break,
                (source, Some(destination))
                    if source.as_ref().is_none_or(|source| destination < source) =>
                {
                    let key = destinations.as_mut().unwrap().next().await?.unwrap();
                    self.leave(selector, destination).await?;
                    self.destination(selector, key, &Claim::None);
                    continue;
                }
                (Some(source), _) => source,
                (None, Some(_)) => unreachable!(),
            };
            found = true;
            let matched = match &mut destinations {
                Some(listing) if destination.as_ref() == Some(&source) => listing.next().await?,
                _ => None,
            };
            let key = sources.next().await?.unwrap();
            let joined = match (&destinations, &matched) {
                (None, _) => Joined::Unlisted,
                // These policies ask about each key, as when the plan is
                // listed first: the listing only prunes.
                _ if engine.args.existing || engine.args.ignore_existing => Joined::Unlisted,
                (Some(_), Some(key)) => Joined::Present(key.size),
                (Some(_), None) => Joined::Absent,
            };
            self.leave(selector, &source).await?;
            // Source keys still to come, where the listing shows that.
            let remaining = sources.remaining().filter(|_| last);
            let entry = Entry {
                relative: source,
                size: key.size,
                service_time: key
                    .last_modified
                    .filter(|_| engine.args.selection.expressions.uses_source_s3_time()),
                key: key.key,
                head: None,
                named: false,
            };
            let claim = self.source(selector, entry, joined, remaining).await?;
            if let Some(matched) = matched {
                self.destination(selector, matched, &claim);
            }
        }
        if !found {
            bail!("S3 source prefix {:?} contains no objects", selector.key);
        }
        self.finish_selector(selector).await
    }

    /// Whether the ignore rules leave out a key listed under the selector's
    /// prefix, which is then counted as they count it.
    fn ignores(&mut self, selector: &Selector, key: &str, directory: bool) -> Result<bool> {
        let Some(exclusion) = client::exclusion(
            self.matcher.as_ref(),
            &selector.source_prefix,
            key,
            directory,
            &self.subtrees,
        ) else {
            return Ok(false);
        };
        // A filename-only exclusion still encounters the key and preserves
        // its path validation.
        if exclusion == client::Exclusion::File {
            local::key_path(key.as_bytes())?;
        }
        if let client::Exclusion::Subtree(subtree) = exclusion {
            // The keys of a directory follow one another: only the one the
            // listing is in needs remembering.
            if !self.subtrees.contains(subtree) {
                self.subtrees.clear();
            }
        }
        let excluded = exclusion.count(&mut self.subtrees);
        self.engine
            .progress
            .paths_ignored
            .fetch_add(excluded, Relaxed);
        Ok(true)
    }

    /// Plan the objects an inventory lists under a selector's prefix,
    /// without listing the source bucket.
    ///
    /// The inventory gives keys alone, and is hours or days old. Each key
    /// the copy takes is looked up with a HEAD, a number of them at a time
    /// in the order of their rows, and planned from what that says: the
    /// object as it is now, as a listing would show it. A key whose object
    /// is gone fails, like any object that cannot be copied.
    ///
    /// The rows are in no order the plan can rely on, so nothing here
    /// waits for later keys: `--prune` and `--s3-directory-markers=empty`
    /// are refused with an inventory, and two keys that collide are
    /// noticed only when one follows the other.
    async fn inventory(&mut self, selector: &Selector) -> Result<()> {
        use futures_util::stream::FuturesOrdered;
        let engine = self.engine.clone();
        self.begin_selector();
        let location = engine
            .inventory_location()
            .await?
            .context("S3 copy has no inventory")?;
        let selection = inventory::Selection {
            bucket: engine.options.route.source_bucket().unwrap().to_owned(),
            prefix: selector.source_prefix.clone(),
            shard: engine.options.shard,
        };
        let (sender, mut rows) = mpsc::channel(QUEUE);
        let cancelled = engine.cancelled.clone();
        let reader = tokio::task::spawn_blocking(move || {
            inventory::read(&location, &selection, &cancelled, &sender)
        });
        let mut heads = FuturesOrdered::new();
        let mut file = 0;
        let mut reading = true;
        let planned = async {
            loop {
                engine.check_cancelled()?;
                tokio::select! {
                    biased;
                    Some(looked) = heads.next(), if !heads.is_empty() => {
                        let (row, head): (inventory::Row, Result<_>) = looked?;
                        // Each data file has an order of its own.
                        if row.file != file {
                            file = row.file;
                            self.lookup.restart();
                        }
                        let (object, head): (Object, HeadObjectOutput) = match head {
                            Ok(Some(found)) => found,
                            Ok(None) => {
                                let gone = anyhow::anyhow!(
                                    "the inventory lists this object, and the bucket no longer holds it"
                                );
                                engine.settle(row.key.as_bytes(), &row.key, ObjectKind::File, &Err(gone), None);
                                continue;
                            }
                            Err(error) => {
                                engine.settle(row.key.as_bytes(), &row.key, ObjectKind::File, &Err(error), None);
                                continue;
                            }
                        };
                        let entry = Entry {
                            relative: row.key[selector.source_prefix.len()..].to_owned(),
                            size: object.size,
                            service_time: None,
                            key: row.key,
                            head: Some(Box::new((object, head))),
                            named: false,
                        };
                        self.source(selector, entry, Joined::Unlisted, None).await?;
                    }
                    row = rows.recv(), if reading && heads.len() < LOOKUPS => {
                        let Some(row) = row else {
                            reading = false;
                            continue;
                        };
                        // A key the ignore rules leave out needs no request.
                        if self.ignores(selector, &row.key, row.key.ends_with('/'))? {
                            continue;
                        }
                        let engine = engine.clone();
                        heads.push_back(tokio::spawn(async move {
                            let head = engine.source_head(&row.key, false).await;
                            (row, head)
                        }));
                    }
                    else => return Ok::<_, anyhow::Error>(()),
                }
            }
        }
        .await;
        // The reader stops when nothing takes its rows.
        drop(rows);
        let read = reader.await.context("S3 inventory reader stopped")?;
        // Why the inventory could not be read says more than that the plan
        // lost its rows.
        let matched = match (read, planned) {
            (Err(error), _) => return Err(error),
            (Ok(_), Err(error)) => return Err(error),
            (Ok(matched), Ok(())) => matched,
        };
        if matched == 0 {
            bail!(
                "S3 inventory lists no objects under source prefix {:?}",
                selector.key
            );
        }
        self.finish_selector(selector).await
    }

    /// The destination listing failed. As when a plan listed first cannot
    /// list its destination, the copy goes on asking about each key and
    /// deletes nothing.
    fn destination_failed(&mut self, error: anyhow::Error) -> Result<()> {
        let engine = &self.engine;
        if unordered(&error) {
            self.destination_unordered = true;
            return Err(error);
        }
        if engine.cancelled.load(Relaxed)
            || error
                .downcast_ref::<client::RequestFailure>()
                .is_some_and(client::RequestFailure::region_mismatch)
        {
            return Err(error);
        }
        self.destination_errors.push(error);
        self.unlisted = true;
        Ok(())
    }

    /// Move on to the key `relative` of the selector's prefixes.
    async fn leave(&mut self, selector: &Selector, relative: &str) -> Result<()> {
        self.claims.leave(relative);
        self.kept
            .leave(&selector.destination_prefix, relative, &mut self.found);
        // A marker the listing has left with nothing selected beneath it is
        // copied.
        if self
            .marker
            .as_ref()
            .is_some_and(|marker| !relative.starts_with(&marker.beneath))
        {
            self.send_marker().await?;
        }
        Ok(())
    }

    /// Copy the marker waiting, if any.
    async fn send_marker(&mut self) -> Result<()> {
        match self.marker.take() {
            Some(marker) => {
                self.send(marker.job, marker.listed, None, marker.mark)
                    .await
            }
            None => Ok(()),
        }
    }

    async fn finish_selector(&mut self, selector: &Selector) -> Result<()> {
        self.send_marker().await?;
        // No key follows: the files still waiting are the destination's
        // alone, and the markers have nothing beneath them.
        self.kept.protected.clear();
        self.kept
            .leave(&selector.destination_prefix, "", &mut self.found);
        Ok(())
    }

    /// A destination object, with what the source object of the same key
    /// claims, if there is one: keep it, or find it to delete.
    fn destination(&mut self, selector: &Selector, entry: Key, claim: &Claim) {
        if !self.engine.args.delete {
            return;
        }
        let directory = client::is_directory_marker(&entry.key, entry.size);
        let path = if directory {
            entry.key.strip_suffix('/').unwrap()
        } else {
            entry.key.as_str()
        };
        let relative = super::super::prune::beneath(path.as_bytes(), selector.path.as_bytes())
            .and_then(|relative| std::str::from_utf8(relative).ok())
            .unwrap_or(path);
        if super::super::prune::recovery(path.as_bytes())
            || self.matcher.as_ref().is_some_and(|matcher| {
                crate::scan::path_is_ignored(matcher, relative.as_bytes(), directory)
            })
        {
            self.engine.kept_recovery(path.as_bytes());
            self.protect(selector, relative);
            return;
        }
        // Ignored keys need not be representable as local paths.
        if let Err(error) = local::key_path(path.as_bytes()) {
            self.prune_failed.get_or_insert(error);
            return;
        }
        // A source key spelled another way than its path claims another
        // path than this key's.
        let claimed = match claim {
            Claim::Directory(claimed) => directory && claimed == relative,
            Claim::File(claimed) => !directory && claimed == relative,
            Claim::None => false,
        };
        // The selector's own directory is always claimed.
        if claimed || self.kept.shields(relative) || (directory && relative.is_empty()) {
            return;
        }
        if directory {
            self.kept.markers.push(entry);
        } else {
            self.kept.files.push(entry);
        }
    }

    /// A source object: decide whether it is copied, as `download_plan`
    /// does, and queue its job. Returns what it claims of its destination.
    async fn source(
        &mut self,
        selector: &Selector,
        entry: Entry,
        joined: Joined,
        remaining: Option<usize>,
    ) -> Result<Claim> {
        let engine = self.engine.clone();
        let args = &engine.args;
        let progress = &engine.progress;
        let listed = !entry.named;
        let contents = selector.selection == SourceSelection::Contents;
        // The path beneath the selector's, as `key_path` spells it, by which
        // collisions and pruning know the object.
        let (directory, kind, path, relative_path) = match entry.head.as_ref().filter(|_| !listed)
        {
            Some(exact) => (
                client::is_directory_marker(&exact.0.key, exact.0.size),
                exact.0.kind(),
                selector.path.clone(),
                String::new(),
            ),
            None => {
                let directory = client::is_directory_marker(&entry.key, entry.size);
                // Keys the ignore rules exclude are no part of the source.
                if self.ignores(selector, &entry.key, directory)? {
                    return Ok(Claim::None);
                }
                if entry.relative.is_empty()
                    && (contents || (directory && selector.path.is_empty()))
                {
                    return Ok(Claim::None);
                }
                let suffix = if directory {
                    entry.relative.trim_end_matches('/')
                } else {
                    entry.relative.as_str()
                };
                let suffix = local::key_path(suffix.as_bytes())
                    .with_context(|| format!("S3 source key {:?}", entry.key))?;
                let kind = if directory {
                    ObjectKind::Dir
                } else {
                    ObjectKind::File
                };
                (
                    directory,
                    kind,
                    local::join(&selector.path, &suffix),
                    suffix,
                )
            }
        };
        if !directory
            && !listed
            && crate::scan::selected_file_is_ignored(self.matcher.as_ref(), entry.key.as_bytes())
        {
            progress.paths_ignored.fetch_add(1, Relaxed);
            return Ok(Claim::None);
        }
        if !directory && (entry.size < self.min || entry.size > self.max) {
            progress.files_excluded.fetch_add(1, Relaxed);
            self.protect(selector, &relative_path);
            return Ok(Claim::None);
        }
        if path.is_empty() && !directory {
            bail!("cannot replace the destination directory with an object");
        }
        self.claims
            .claim(&selector.path, &relative_path, directory)?;
        // Where the plan stands at this key, for a rerun to go on from if
        // every job up to this one finishes.
        let mark = self.frontier.as_ref().map(|_| {
            Arc::new(Mark {
                key: entry.key.clone(),
                claims: self.claims.clone(),
                planned: relative_path.clone(),
            })
        });
        let mut claim = Claim::None;
        if args.delete {
            if directory {
                self.kept.claim();
                claim = Claim::Directory(relative_path.clone());
            } else if !args.ignore_existing
                && !args.existing
                && !args.selection.expressions.active()
            {
                self.kept.claim();
                claim = Claim::File(relative_path.clone());
            } else {
                self.protect(selector, &relative_path);
            }
        }
        let expressions = &args.selection.expressions;
        let expression_destination_path = if !expressions.active() {
            String::new()
        } else {
            path.strip_prefix(self.target.as_str())
                .and_then(|s| s.strip_prefix('/'))
                .filter(|s| !s.is_empty())
                .unwrap_or(if self.target.is_empty() {
                    &path
                } else {
                    path.rsplit('/').next().unwrap_or(&path)
                })
                .to_owned()
        };
        // Directory markers use the same path spelling as filesystem
        // directories.
        let expression_key = if directory {
            entry.key.trim_end_matches('/')
        } else {
            &entry.key
        };
        let expression_path = if !expressions.active() {
            String::new()
        } else {
            let relative = if selector.key.is_empty() {
                expression_key
            } else {
                expression_key
                    .strip_prefix(selector.key.as_str())
                    .and_then(|s| s.strip_prefix('/'))
                    .unwrap_or("")
            };
            String::from_utf8(
                crate::expression::source_path(selector.key.as_bytes(), relative.as_bytes())
                    .to_vec(),
            )?
        };
        let known_source = entry.head.as_ref().map(|head| head.0.expression_file());
        let facts = known_source.as_ref().map_or(
            crate::expression::Facts::S3Listing {
                size: entry.size,
                directory_marker: directory,
                last_modified: entry.service_time,
            },
            crate::expression::Facts::Complete,
        );
        let selected = expressions.selects_known(facts, expression_path.as_bytes())?;
        if selected == Some(false)
            || (selected == Some(true)
                && expressions.permits_known(
                    facts,
                    expression_path.as_bytes(),
                    crate::expression::Facts::Unread,
                    expression_destination_path.as_bytes(),
                )? == Some(false))
        {
            progress.files_excluded.fetch_add(1, Relaxed);
            return Ok(claim);
        }
        let job = Download {
            expression_path,
            expression_destination_path,
            kind,
            key: entry.key,
            path,
            size: entry.size,
            mapping: None,
            copy_source: entry.head,
            source_object: None,
        };
        // The join answers for the destination key spelled as the source's
        // is. A source key spelled another way than its path (a file named
        // as its directory, `.`, a marker with more than one slash) is
        // copied to another key, which is asked about instead.
        let spelled = format!("{}{}", selector.destination_prefix, entry.relative);
        let joined = match joined {
            _ if *server_copy::copy_destination_key(&job) != spelled => None,
            Joined::Unlisted => None,
            Joined::Present(size) => Some(Listed::Present(size)),
            Joined::Absent => Some(Listed::Absent),
        };
        use super::super::DirectoryMarkers;
        match engine.options.directory_markers {
            DirectoryMarkers::None if kind == ObjectKind::Dir => {}
            DirectoryMarkers::Empty => {
                // Anything copied beneath a marker shows that its directory
                // is not empty: the marker waiting holds this key.
                self.marker = None;
                // What starts the keys beneath a directory's path, and
                // whether the job planned last is one of them.
                let beneath = directory_prefix(&relative_path);
                let occupied = self
                    .planned
                    .replace(relative_path)
                    .is_some_and(|planned| planned.starts_with(&beneath));
                if kind == ObjectKind::Dir {
                    // A marker for the destination itself is never empty,
                    // and nor is one listed after keys of its directory, as
                    // one spelled with more than one slash is.
                    if !job.path.is_empty() && !occupied {
                        // What the destination holds is asked now, while
                        // the listing that follows the jobs is here.
                        let listed = match joined {
                            Some(listed) => Some(listed),
                            None => self.lookup.known(&job, remaining).await?,
                        };
                        self.marker = Some(Marker {
                            beneath,
                            job,
                            listed,
                            mark,
                        });
                    }
                } else {
                    self.send(job, joined, remaining, mark).await?;
                }
            }
            _ => self.send(job, joined, remaining, mark).await?,
        }
        Ok(claim)
    }

    /// Start learning about the destination, once `planned` jobs wait or
    /// the plan has `ended`, and queue the jobs held for that.
    async fn begin_lookup(&mut self, planned: usize, ended: bool) -> Result<()> {
        if self.lookup.begun() || self.held.len() < planned {
            return Ok(());
        }
        self.lookup.begin(self.held.len()).await?;
        let held = std::mem::take(&mut self.held);
        let count = held.len();
        for (index, (job, mark)) in held.into_iter().enumerate() {
            let remaining = ended.then_some(count - index - 1);
            let listed = self.lookup.listed(&job, remaining).await?;
            self.queue(job, listed, mark).await?;
        }
        Ok(())
    }

    /// Queue a job, with what `listed` says of its destination key, or what
    /// the copy's own destination lookup says. `mark` is its place in the
    /// plan, when the copy's jobs are followed.
    async fn send(
        &mut self,
        job: Download,
        listed: Option<Listed>,
        remaining: Option<usize>,
        mark: Option<Arc<Mark>>,
    ) -> Result<()> {
        if self.engine.args.delete {
            let listed = listed.unwrap_or(Listed::Unknown);
            if self.queued == 0 && self.first_prune.is_none() {
                self.first_prune = Some((job, listed));
                return Ok(());
            }
            if let Some((first_job, first_listed)) = self.first_prune.take() {
                self.queue(first_job, first_listed, None).await?;
            }
            return self.queue(job, listed, None).await;
        }
        let listed = match listed {
            Some(listed) => listed,
            None if !self.lookup.begun() => {
                // A copy of one object asks about it directly, and some
                // lookups are worth a request only for a larger plan.
                self.held.push((job, mark));
                return match remaining {
                    Some(0) => self.begin_lookup(0, true).await,
                    _ => self.begin_lookup(self.lookup.least(), false).await,
                };
            }
            None => self.lookup.listed(&job, remaining).await?,
        };
        self.queue(job, listed, mark).await
    }

    /// Hand a job to the workers. Jobs are queued in the order of their
    /// keys, which is the order the copy's [`Frontier`] follows them in.
    async fn queue(
        &mut self,
        job: Download,
        listed: Listed,
        mark: Option<Arc<Mark>>,
    ) -> Result<()> {
        self.queued += 1;
        let progress = &self.engine.progress;
        progress.files_total.fetch_add(1, Relaxed);
        progress.bytes_total.fetch_add(job.size, Relaxed);
        let ticket = match (&self.frontier, mark) {
            (Some(frontier), Some(mark)) => frontier.plan(mark),
            _ => None,
        };
        self.sender
            .as_ref()
            .context("S3 copy plan has ended")?
            .send(Work {
                job,
                listed,
                ticket,
            })
            .await
            // The workers stop taking jobs when the copy is cancelled.
            .map_err(|_| anyhow::anyhow!("S3 copy cancelled"))
    }
}
