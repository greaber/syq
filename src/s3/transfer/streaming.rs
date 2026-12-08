//! Copies between buckets that plan as they go, holding a bounded number of
//! keys in memory however many the source holds.
//!
//! The source and destination are listed side by side in UTF-8 byte order
//! ([`Keys`]), and joined key by key: a source key the destination lacks is
//! absent there without a HEAD, one it holds brings its size, and a
//! destination key the source lacks is one `--prune` deletes once the whole
//! copy has succeeded. Each source key becomes a job as the join reaches it,
//! and jobs wait for a worker in a bounded queue, so the listing stays only
//! that far ahead of the copy.
//!
//! The decisions match those of the copy that lists everything first
//! (`download_plan`): ignore rules, size limits, `--where` and `--copy-if`,
//! claims and collisions, directory markers and what pruning keeps. Where
//! they need what comes later in key order, such as whether a directory
//! marker has selected entries beneath it, they wait for the join to pass
//! it: everything beneath a key follows it directly in byte order.
//!
//! Progress is recorded as the join goes ([`Tracker`]), so that a rerun of
//! an interrupted copy starts its listings after what it finished
//! ([`Checkpoint`]). `--shard K/N` copies only the names directly under each
//! source prefix that the shard owns ([`crate::s3::shard`]), and
//! `--s3-inventory` reads the source's keys from an inventory report
//! instead of listing them ([`crate::s3::inventory`]).
use super::super::{
    checkpoint::{Checkpoint, Position, Pruned, Resume},
    inventory,
    listing::ordered::{Keys, Name, Names},
};
use super::*;
use aws_sdk_s3::operation::head_object::HeadObjectOutput;
use tokio::sync::mpsc;

/// Jobs planned ahead of the workers.
const QUEUE: usize = 1024;
/// Jobs the copy sizes its concurrency from, or as many as arrive within
/// [`SAMPLE_WAIT`] of the first.
const SAMPLE: usize = 1000;
const SAMPLE_WAIT: Duration = Duration::from_secs(1);
/// How often progress is recorded.
const SAVE_INTERVAL: Duration = Duration::from_secs(1);

/// One object to copy, at its place in the copy's order.
struct Work {
    seq: u64,
    job: Download,
    listed: Listed,
}

/// A source selector: one source name with its destination.
struct Selector {
    /// The selector's place among the copy's streams.
    major: u64,
    key: String,
    path: String,
    selection: SourceSelection,
    /// The exact object it names, if it names one.
    exact: Option<Box<(Object, HeadObjectOutput)>>,
    source_prefix: String,
    destination_prefix: String,
}

impl Selector {
    fn contents(&self) -> bool {
        self.selection == SourceSelection::Contents
    }
}

impl Engine {
    /// Whether this copy between buckets plans as it goes. A copy another
    /// machine signs for prepares every request before any is sent, a
    /// mapping names its objects one by one, a move removes what the plan
    /// held, and `--prune-before` deletes before copying; these list
    /// everything first, as do directory buckets, whose listings are in no
    /// order. `--shard` and `--s3-inventory` need a copy that plans as it
    /// goes.
    pub(super) fn streams(&self) -> Result<bool> {
        let source = self.options.route.source_bucket().unwrap_or_default();
        let unordered = |bucket: &str| {
            !super::super::listing::lists_in_key_order(bucket) || bucket.ends_with("--xa-s3")
        };
        let blocker = if self.args.mapping.path.is_some() {
            Some("--mapping")
        } else if self.authorization.is_some() {
            Some("--auth-from")
        } else if self.args.copy_policy.moving {
            Some("syq mv")
        } else if self.args.copy_policy.prune_before {
            Some("--prune-before")
        } else if self.options.source_version.is_some() {
            Some("--s3-version-id")
        } else if unordered(source) || unordered(&self.options.bucket) {
            Some("a directory bucket (--x-s3 or --xa-s3)")
        } else if self.options.inventory.is_some() && self.args.delete {
            Some("--prune")
        } else if self.options.inventory.is_some()
            && self.options.directory_markers == super::super::DirectoryMarkers::Empty
        {
            Some("--s3-directory-markers=empty")
        } else {
            None
        };
        match blocker {
            None => Ok(true),
            Some(blocker) => {
                for (given, flag) in [
                    (self.options.shard.is_some(), "--shard"),
                    (self.options.inventory.is_some(), "--s3-inventory"),
                ] {
                    anyhow::ensure!(!given, "{flag} cannot be used with {blocker}");
                }
                Ok(false)
            }
        }
    }

    /// The source selectors, as `download_plan` reads them, and whether the
    /// copy names one exact object (for `check_upload_placement`).
    async fn stream_selectors(&self, target: &str) -> Result<(Vec<Selector>, Option<bool>)> {
        let count = self.args.native.locations.len() - 1;
        let base = local::key_path(
            self.args
                .native
                .source_root
                .as_deref()
                .or(self.args.native.source_cwd.as_deref())
                .unwrap_or(b"."),
        )?;
        let source_bucket = self.options.route.source_bucket().unwrap();
        // Look up the named objects concurrently, as `download_plan` does.
        let resolved: Vec<_> = stream::iter(self.args.native.locations[..count].iter().enumerate())
            .map(|(major, location)| {
                let base = &base;
                async move {
                    self.check_cancelled()?;
                    let key = local::join(base, &local::key_path(&location.path)?);
                    let path = if self.args.native.placement == Placement::As
                        || location.copies_contents()
                    {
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
                    let selection = location.selection;
                    let directory = matches!(
                        selection,
                        SourceSelection::Contents | SourceSelection::Directory
                    );
                    let exact = if !key.is_empty() && !directory {
                        self.source_head(&key, false).await?
                    } else {
                        None
                    };
                    if !key.is_empty()
                        && directory
                        && client::head(self.source_client(), source_bucket, &key)
                            .await?
                            .is_some()
                    {
                        bail!("S3 selector requires a prefix but an object exists at {key:?}");
                    }
                    if exact.is_none() && selection == SourceSelection::File {
                        bail!("S3 source object {key:?} is missing");
                    }
                    Ok::<_, anyhow::Error>((major, key, path, selection, exact))
                }
            })
            .buffered(32)
            .collect()
            .await;
        let mut selectors = Vec::new();
        let mut first_exact_non_dir = false;
        for resolved in resolved {
            let (major, key, path, selection, exact) = resolved?;
            if major == 0
                && selection != SourceSelection::Contents
                && exact.as_ref().is_some_and(|(object, _)| {
                    !client::is_directory_marker(&object.key, object.size)
                })
                && path == target
            {
                first_exact_non_dir = true;
            }
            let prefix = |path: &str| {
                if path.is_empty() {
                    String::new()
                } else {
                    format!("{path}/")
                }
            };
            selectors.push(Selector {
                major: major as u64,
                source_prefix: prefix(&key),
                destination_prefix: prefix(&path),
                key,
                path,
                selection,
                exact: exact.map(Box::new),
            });
        }
        let single_object = match selectors.len() {
            0 => None,
            1 if first_exact_non_dir => Some(true),
            _ => Some(false),
        };
        Ok((selectors, single_object))
    }

    /// Whether every selector's destination lies apart from the others':
    /// each is joined with its own listing of the destination, which must
    /// not hold another selector's objects. Copies whose selectors nest list
    /// everything first. Also refuse overlapping source and destination keys
    /// in one bucket.
    fn separate_destinations(&self, selectors: &[Selector]) -> Result<bool> {
        let range = |selector: &Selector| match &selector.exact {
            Some(_) => (selector.path.clone(), false),
            None => (selector.destination_prefix.clone(), true),
        };
        for (index, a) in selectors.iter().enumerate() {
            let (a_key, a_prefix) = range(a);
            for b in &selectors[index + 1..] {
                let (b_key, b_prefix) = range(b);
                if a_key == b_key && !a_prefix && !b_prefix {
                    bail!("multiple sources map to {a_key:?}");
                }
                // An object at one path, and a selector whose objects go
                // beneath it, collide as `download_plan`'s claims do.
                for ((file, file_prefix), (other, other_prefix)) in [
                    ((&a_key, a_prefix), (&b_key, b_prefix)),
                    ((&b_key, b_prefix), (&a_key, a_prefix)),
                ] {
                    if !file_prefix && other_prefix && other.starts_with(&format!("{file}/")) {
                        bail!("file/directory collision at {file:?}");
                    }
                }
                if (a_prefix && b_key.starts_with(&a_key))
                    || (b_prefix && a_key.starts_with(&b_key))
                    || a_key == b_key
                {
                    return Ok(false);
                }
            }
        }
        let same_bucket = self.options.route.source_bucket() == Some(self.options.bucket.as_str())
            && (self.options.route.is_server_copy()
                || super::super::prefix::same_storage(
                    self.source_endpoint(),
                    self.options.endpoint.as_deref(),
                ));
        if same_bucket {
            // A named object that the ignore rules or size limits exclude is
            // not copied onto anything.
            let matcher = crate::scan::build_ignore(&self.args.selection.ignore_lines)?;
            let limit = |value: Option<&str>| value.map(crate::cli::parse_size).transpose();
            let (min, max) = (
                limit(self.args.min_size.as_deref())?.unwrap_or(0),
                limit(self.args.max_size.as_deref())?.unwrap_or(u64::MAX),
            );
            let (sources, targets): (Vec<_>, Vec<_>) = selectors
                .iter()
                .filter(|selector| {
                    selector.exact.as_ref().is_none_or(|exact| {
                        let (object, _) = &**exact;
                        client::is_directory_marker(&object.key, object.size)
                            || (!crate::scan::selected_file_is_ignored(
                                matcher.as_ref(),
                                object.key.as_bytes(),
                            ) && (min..=max).contains(&object.size))
                    })
                })
                .map(|selector| match &selector.exact {
                    Some(_) => (
                        (selector.key.clone(), false),
                        (selector.path.clone(), false),
                    ),
                    None => (
                        (selector.source_prefix.clone(), true),
                        (selector.destination_prefix.clone(), true),
                    ),
                })
                .unzip();
            server_copy::check_overlap(&sources, &targets)?;
        }
        Ok(true)
    }

    /// What identifies this copy's recovery record: both buckets and their
    /// endpoints, the credentials, headers and ignore rules each service and
    /// selection use, the shard, the inventory report, and the command as
    /// given, so that a rerun of the same command continues it and any other
    /// command starts afresh. Credentials are only named by profile and
    /// access key ID, and those and header values are only hashed.
    fn copy_identity(&self, inventory: Option<&[u8]>) -> Vec<u8> {
        let mut hash = blake3::Hasher::new();
        let mut field = |bytes: &[u8]| {
            hash.update(&(bytes.len() as u64).to_le_bytes());
            hash.update(bytes);
        };
        for argument in std::env::args_os() {
            field(argument.as_encoded_bytes());
        }
        if let Ok(directory) = std::env::current_dir() {
            field(directory.as_os_str().as_encoded_bytes());
        }
        // The rules `--ignore-from` read, not only the files' names.
        for line in &self.args.selection.ignore_lines {
            field(line.as_bytes());
        }
        let services = std::iter::once(&self.options)
            .chain(self.source.as_ref().map(|source| &source.options));
        for options in services {
            field(options.prefix.as_bytes());
            field(options.profile.as_deref().unwrap_or_default().as_bytes());
            let key = options
                .credentials
                .as_ref()
                .map(|credentials| credentials.access_key_id.clone())
                .or_else(|| {
                    options
                        .ambient()
                        .then(|| std::env::var("AWS_ACCESS_KEY_ID").ok())
                        .flatten()
                });
            field(key.as_deref().unwrap_or_default().as_bytes());
            for header in options.headers.iter().chain(&options.write_headers) {
                field(header.0.as_bytes());
                field(header.1.as_bytes());
            }
        }
        // The AWS profile the environment selects for `s3://`.
        field(std::env::var("AWS_PROFILE").unwrap_or_default().as_bytes());
        field(inventory.unwrap_or_default());
        format!(
            "syq.s3.copy.v1\n{}\n{}\n{}\n{}\n{}\n{}",
            self.source_endpoint().unwrap_or("AWS"),
            self.options.route.source_bucket().unwrap_or_default(),
            self.options.endpoint.as_deref().unwrap_or("AWS"),
            self.options.bucket,
            self.options
                .shard
                .map_or_else(String::new, |shard| shard.to_string()),
            hash.finalize()
        )
        .into_bytes()
    }

    /// Copy between buckets, planning as the listings go. Returns `None`,
    /// having done nothing, when the selectors' destinations nest, and
    /// having copied what it did, when a store lists out of byte order.
    pub(super) async fn stream_copy(self: Arc<Self>) -> Result<Option<()>> {
        let target = local::key_path(&self.args.native.locations.last().unwrap().path)?;
        let (selectors, single_object) = self.stream_selectors(&target).await?;
        if !self.separate_destinations(&selectors)? {
            for (given, flag) in [
                (self.options.shard.is_some(), "--shard"),
                (self.options.inventory.is_some(), "--s3-inventory"),
            ] {
                anyhow::ensure!(
                    !given,
                    "{flag} needs sources whose destinations do not lie inside one another"
                );
            }
            return Ok(None);
        }
        self.check_upload_placement(single_object).await?;
        let report = match &self.options.inventory {
            Some(location) => Some(inventory::read_manifest(self.source_client(), location).await?),
            None => None,
        };
        // A copy that must create its destination cannot be continued: a
        // rerun finds the destination there. A dry run changes nothing.
        let keeps_record =
            !self.args.dry_run && self.args.native.target_existence != Existence::New;
        let checkpoint = Arc::new(if keeps_record {
            Checkpoint::open(&self.copy_identity(report.as_ref().map(|report| &*report.identity)))?
        } else {
            Checkpoint::disabled()
        });
        let _ = self.checkpoint.set(checkpoint.clone());
        let resume = Arc::new(checkpoint.resume());
        if self.args.verbose > 0 && (resume.through.is_some() || !resume.ranges.is_empty()) {
            self.progress
                .println("continuing an interrupted copy after the objects it finished");
        }
        let tracker = Arc::new(Tracker::new(checkpoint.clone(), &resume));
        let (sender, receiver) = mpsc::channel(QUEUE);
        let mut planner = Planner::new(
            self.clone(),
            sender,
            tracker.clone(),
            resume.clone(),
            report,
        )?;
        let planned = async move {
            let result = planner.run(&selectors, &target).await;
            let planned = result.map(|()| {
                (
                    std::mem::take(&mut planner.prune),
                    planner.prune_failed.take(),
                )
            });
            (planned, planner.refused)
        };
        let copied = self.clone().stream_jobs(receiver, tracker.clone());
        let ((planned, refused), copied) = tokio::join!(planned, copied);
        self.progress.scan_done.store(true, Relaxed);
        let (found, prune_failed) = match (planned, copied) {
            (_, Err(error)) if self.cancelled.load(Relaxed) => {
                tracker.save();
                return Err(error);
            }
            // A store that does not list in byte order cannot be joined key
            // by key, and what the join concluded is no basis for a rerun.
            // Copy as for a directory bucket, listing everything first; what
            // this copy did shows as unchanged.
            (Err(error), Ok(()))
                if error
                    .chain()
                    .any(|cause| cause.is::<super::super::listing::ordered::Misordered>()) =>
            {
                checkpoint.reset_progress();
                if self.options.shard.is_some() {
                    return Err(error.context(
                        "--shard needs listings in UTF-8 byte order; nothing was deleted",
                    ));
                }
                self.progress.eprintln(&format!(
                    "syq: warning: {}; listing every key before copying instead",
                    error.root_cause()
                ));
                return Ok(None);
            }
            // A rerun must meet a refused plan again, not continue past it.
            (Err(error), _) | (Ok(_), Err(error)) => {
                if refused {
                    checkpoint.reset_progress();
                } else {
                    tracker.save();
                }
                return Err(error);
            }
            (Ok(planned), Ok(())) => planned,
        };
        self.progress.finish_transfer();
        // Deletions found unplannable are found again by a rerun that walks
        // the whole destination.
        let mut forget = false;
        if self.args.delete {
            match prune_failed {
                Some(error) => {
                    forget = true;
                    self.progress.error(&format!("plan deletions: {error:#}"));
                    self.progress
                        .eprintln("syq: destination walk reported errors; skipping deletions");
                }
                None if self.progress.errors.load(Relaxed) != 0 => {
                    self.progress
                        .eprintln("syq: copy or scan reported errors; skipping deletions");
                }
                None => {
                    let mut found = found;
                    for pruned in self.still_absent(&resume.prune).await? {
                        let directory = client::is_directory_marker(&pruned.key, pruned.size);
                        found.entry(pruned.key).or_insert((pruned.size, directory));
                    }
                    let mut candidates: Vec<_> = found
                        .into_iter()
                        .map(|(key, (size, directory))| {
                            pruning::Candidate::object(key, size, directory)
                        })
                        .collect();
                    // Children first, as the listing planner deletes them.
                    candidates.reverse();
                    let deleted = self.delete_found(candidates).await;
                    if deleted.is_err() {
                        tracker.save();
                    }
                    deleted?;
                }
            }
        }
        if self.progress.errors.load(Relaxed) == 0 && !self.cancelled.load(Relaxed) {
            checkpoint.finish();
        } else if forget {
            checkpoint.reset_progress();
        } else {
            tracker.save();
        }
        Ok(Some(()))
    }

    /// The destination objects an earlier run found to delete whose source
    /// counterparts are still absent: an object since added at the source,
    /// or one beneath a directory marker, keeps its destination object.
    async fn still_absent(&self, saved: &[Pruned]) -> Result<Vec<Pruned>> {
        let bucket = self.options.route.source_bucket().unwrap();
        stream::iter(saved.iter().cloned())
            .map(|pruned| async move {
                self.check_cancelled()?;
                let present = if pruned.source.ends_with('/') {
                    let page =
                        client::list_one(self.source_client(), bucket, &pruned.source).await?;
                    !discovery::shows_empty(&page)
                } else {
                    self.source_head(&pruned.source, false).await?.is_some()
                };
                Ok::<_, anyhow::Error>((!present).then_some(pruned))
            })
            .buffer_unordered(self.options.concurrency.max(1))
            .filter_map(|checked| async move { checked.transpose() })
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .collect()
    }

    /// Copy the planned jobs as they arrive.
    async fn stream_jobs(
        self: Arc<Self>,
        mut receiver: mpsc::Receiver<Work>,
        tracker: Arc<Tracker>,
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
            let tracker = tracker.clone();
            async move {
                let Work {
                    seq,
                    mut job,
                    listed,
                } = work;
                engine.check_cancelled()?;
                let result = engine
                    .copy_object(&mut job, listed)
                    .await
                    .map_err(|error| engine.copy_error(error));
                engine.settle(job.key.as_bytes(), &job.path, job.kind, &result, None);
                tracker.complete(seq, result.is_ok());
                Ok(())
            }
        })
        .await
    }
}

/// What the copy has finished, in its order, for its recovery record.
///
/// Every source key the plan reaches is either passed over (`pass`), when
/// it needs no copy, or becomes a job (`emit`) that later completes. All is
/// finished up to just before the earliest job still pending or failed, and
/// between that job and the next pending one; a job that fails stays
/// pending, so a rerun tries it again. The record holds those ranges, never
/// one entry for each key, so it stays as small as the number of jobs in
/// progress.
struct Tracker {
    state: std::sync::Mutex<TrackerState>,
    checkpoint: Arc<Checkpoint>,
}

struct TrackerState {
    next: u64,
    /// Jobs not yet finished, by their order of planning.
    pending: BTreeMap<u64, Pending>,
    /// The last position the plan reached.
    frontier: Option<Position>,
    /// Ranges an earlier run finished that this one has yet to reach.
    carried: Vec<(Position, Position)>,
    /// Destination keys to delete found since the last save.
    prune: Vec<Pruned>,
    /// The position of the last job planned, and the position just before
    /// it: jobs planned from one position, such as one inventory row copied
    /// for two selectors, all start there, so that the position counts as
    /// finished only once every one of them is.
    last: Option<(Position, Option<Position>)>,
    saved: std::time::Instant,
}

struct Pending {
    /// The plan's position just before this job.
    before: Option<Position>,
    position: Position,
}

impl Tracker {
    fn new(checkpoint: Arc<Checkpoint>, resume: &Resume) -> Self {
        Self {
            state: std::sync::Mutex::new(TrackerState {
                next: 0,
                pending: BTreeMap::new(),
                frontier: resume.through.clone(),
                carried: resume.ranges.clone(),
                prune: Vec::new(),
                last: None,
                saved: std::time::Instant::now(),
            }),
            checkpoint,
        }
    }

    fn reach(state: &mut TrackerState, position: &Position) {
        if state.frontier.as_ref() < Some(position) {
            state.frontier = Some(position.clone());
        }
    }

    /// The plan passed `position` without a job.
    fn pass(&self, position: Position) {
        let mut state = self.state.lock().unwrap();
        Self::reach(&mut state, &position);
        self.save_if_due(&mut state);
    }

    /// A job at `position`, to `complete` later.
    fn emit(&self, position: Position) -> u64 {
        let mut state = self.state.lock().unwrap();
        let seq = state.next;
        state.next += 1;
        let before = match &state.last {
            Some((last, before)) if *last == position => before.clone(),
            _ => state.frontier.clone(),
        };
        Self::reach(&mut state, &position);
        state.last = Some((position.clone(), before.clone()));
        state.pending.insert(seq, Pending { before, position });
        seq
    }

    /// The job `seq` finished, successfully when `ok`. A failed job stays
    /// pending.
    fn complete(&self, seq: u64, ok: bool) {
        let mut state = self.state.lock().unwrap();
        if ok {
            state.pending.remove(&seq);
        }
        self.save_if_due(&mut state);
    }

    fn add_prune(&self, pruned: Pruned) {
        self.state.lock().unwrap().prune.push(pruned);
    }

    /// Everything finished: the position through which all is, and the
    /// ranges after it.
    fn finished(state: &TrackerState) -> (Option<Position>, Vec<(Position, Position)>) {
        let through = match state.pending.values().next() {
            Some(first) => first.before.clone(),
            None => state.frontier.clone(),
        };
        let mut ranges = Vec::new();
        let mut previous: Option<&Position> = None;
        for pending in state.pending.values() {
            if let (Some(after), Some(before)) = (previous, pending.before.as_ref()) {
                if before > after {
                    ranges.push((after.clone(), before.clone()));
                }
            }
            previous = Some(&pending.position);
        }
        if let (Some(after), Some(frontier)) = (previous, state.frontier.as_ref()) {
            if frontier > after {
                ranges.push((after.clone(), frontier.clone()));
            }
        }
        ranges.extend(
            state
                .carried
                .iter()
                .filter(|(_, through)| state.frontier.as_ref() < Some(through))
                .cloned(),
        );
        (through, ranges)
    }

    fn save_if_due(&self, state: &mut TrackerState) {
        if state.saved.elapsed() >= SAVE_INTERVAL && self.checkpoint.active() {
            self.save_locked(state);
        }
    }

    fn save_locked(&self, state: &mut TrackerState) {
        let (through, ranges) = Self::finished(state);
        self.checkpoint
            .save(through.as_ref(), &ranges, &std::mem::take(&mut state.prune));
        state.saved = std::time::Instant::now();
    }

    fn save(&self) {
        if self.checkpoint.active() {
            self.save_locked(&mut self.state.lock().unwrap());
        }
    }
}

/// A directory marker waiting to learn whether anything selected lies
/// beneath it (`--s3-directory-markers=empty`).
struct Marker {
    /// Its key relative to the selector's prefix, ending with `/`.
    relative: String,
    seq: u64,
    job: Download,
    listed: Listed,
}

/// One source entry on its way to becoming a job.
struct Entry {
    key: String,
    size: u64,
    /// Relative to the selector's source prefix.
    relative: String,
    path: String,
    kind: ObjectKind,
    directory: bool,
    service_time: Option<(i64, u32)>,
    copy_source: Option<Box<(Object, HeadObjectOutput)>>,
    position: Position,
    /// What the destination listing says about it, or `None` to look it up
    /// once it becomes a job ([`Lookup`]).
    listed: Option<Listed>,
}

/// How a copy that does not prune learns about the destination keys of its
/// jobs, the way `discover_destination` does for a plan listed first.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// List the destination from the first job's key on and follow the jobs
    /// through it: where the policy relies on listed absence.
    Follow,
    /// One request to learn whether the destination prefix is empty, which
    /// the policy may rely on ([`Engine::trusts_empty`]).
    Probe,
    /// Ask about each key with HEAD.
    Ask,
}

/// The destination of the keys a range of the source holds.
struct Lookup {
    mode: Mode,
    prefix: String,
    /// Where the copy resumes, when it does within this range.
    after: Option<String>,
    keys: Option<Keys>,
    empty: Option<bool>,
    /// Whether the source key being planned is the range's last. A range
    /// whose only job is its last key has that key checked with HEAD, which
    /// costs less than a listing, as a plan of one key does.
    last: bool,
}

struct Planner {
    engine: Arc<Engine>,
    sender: mpsc::Sender<Work>,
    tracker: Arc<Tracker>,
    resume: Arc<Resume>,
    matcher: Option<ignore::gitignore::Gitignore>,
    min: u64,
    max: u64,
    /// Destination keys to delete, with their sizes and whether they are
    /// directory markers.
    prune: BTreeMap<String, (u64, bool)>,
    /// Why deletions cannot be planned, if they cannot.
    prune_failed: Option<anyhow::Error>,
    /// Files claimed beneath which the join may still reach a key: the
    /// files' relative keys that prefix the current one, with their paths.
    files: Vec<(String, String)>,
    /// Relative keys whose destination counterparts, and everything
    /// beneath them, pruning keeps.
    protected: Vec<String>,
    markers: Vec<Marker>,
    subtrees: HashSet<String>,
    /// Whether the selector's source showed anything at all.
    found: bool,
    /// Whether keys arrive in key order, so that the checks that rely on it
    /// apply: not from an inventory.
    ordered: bool,
    /// For a copy that does not prune, how to learn about the destination
    /// of the range being planned.
    lookup: Option<Lookup>,
    /// The inventory report the copy reads its keys from, if any.
    report: Option<inventory::Manifest>,
    /// The plan was refused, as for a collision: its progress must not let a
    /// rerun pass over what refused it.
    refused: bool,
}

impl Planner {
    fn new(
        engine: Arc<Engine>,
        sender: mpsc::Sender<Work>,
        tracker: Arc<Tracker>,
        resume: Arc<Resume>,
        report: Option<inventory::Manifest>,
    ) -> Result<Self> {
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
            engine,
            sender,
            tracker,
            resume,
            prune: BTreeMap::new(),
            prune_failed: None,
            files: Vec::new(),
            protected: Vec::new(),
            markers: Vec::new(),
            subtrees: HashSet::new(),
            found: false,
            ordered: true,
            lookup: None,
            report,
            refused: false,
        })
    }

    async fn run(&mut self, selectors: &[Selector], target: &str) -> Result<()> {
        if let Some(location) = self.engine.options.inventory.clone() {
            let report = self
                .report
                .take()
                .context("the inventory report was not read")?;
            // Named objects come first, then each inventory file in turn.
            self.ordered = false;
            for selector in selectors.iter().filter(|s| s.exact.is_some()) {
                let position = Position {
                    major: 0,
                    minor: format!("{:020}", selector.major),
                };
                self.exact(selector, position, target).await?;
            }
            return self.inventory(selectors, &location, &report, target).await;
        }
        for selector in selectors {
            self.engine.check_cancelled()?;
            if selector.exact.is_some() {
                let position = Position {
                    major: selector.major,
                    minor: String::new(),
                };
                self.exact(selector, position, target).await?;
                continue;
            }
            let after = match &self.resume.through {
                Some(through) if through.major > selector.major => continue,
                Some(through) if through.major == selector.major => Some(through.minor.clone()),
                _ => None,
            };
            // A rerun does not list what it finished, so it checks that the
            // prefix still holds something: an emptied source must not look
            // like one whose objects all went to the destination.
            self.found = false;
            if after.is_some() {
                let engine = self.engine.clone();
                let page = client::list_one(
                    engine.source_client(),
                    engine.options.route.source_bucket().unwrap(),
                    &selector.source_prefix,
                )
                .await?;
                self.found = !discovery::shows_empty(&page);
            }
            match self.engine.options.shard {
                None => self.range(selector, "", after.as_deref(), target).await?,
                Some(shard) => {
                    self.shard(selector, shard, after.as_deref(), target)
                        .await?
                }
            }
            self.finish_selector(selector).await?;
            if !self.found {
                let error =
                    anyhow::anyhow!("S3 source prefix {:?} contains no objects", selector.key);
                return Err(self.refuse(error));
            }
        }
        Ok(())
    }

    /// Note that `error` refuses the plan.
    fn refuse(&mut self, error: anyhow::Error) -> anyhow::Error {
        self.refused = true;
        error
    }

    /// Emit the markers left, which nothing selected lies beneath, and
    /// forget the selector's keys.
    async fn finish_selector(&mut self, _selector: &Selector) -> Result<()> {
        while let Some(marker) = self.markers.pop() {
            self.send_marker(marker).await?;
        }
        self.files.clear();
        self.protected.clear();
        self.subtrees.clear();
        Ok(())
    }

    async fn send_marker(&mut self, marker: Marker) -> Result<()> {
        self.send_work(Work {
            seq: marker.seq,
            job: marker.job,
            listed: marker.listed,
        })
        .await
    }

    async fn send_work(&mut self, work: Work) -> Result<()> {
        self.engine.progress.files_total.fetch_add(1, Relaxed);
        self.engine
            .progress
            .bytes_total
            .fetch_add(work.job.size, Relaxed);
        self.sender
            .send(work)
            .await
            .map_err(|_| anyhow::anyhow!("S3 copy cancelled"))
    }

    /// The names directly under the selector's prefix, of which this shard
    /// copies its own, each as a whole.
    async fn shard(
        &mut self,
        selector: &Selector,
        shard: crate::s3::shard::Shard,
        after: Option<&str>,
        target: &str,
    ) -> Result<()> {
        let engine = self.engine.clone();
        let source_bucket = engine.options.route.source_bucket().unwrap().to_owned();
        // A copy that stopped inside a subprefix finishes it first: a
        // delimiter listing that starts inside a subprefix may leave it out.
        let mut start = after.map(str::to_owned);
        if let Some((unit, _)) = after.and_then(|after| after.split_once('/')) {
            let unit = format!("{unit}/");
            self.range(selector, &unit, after, target).await?;
            start = Some(super::super::listing::ordered::past(&unit));
        }
        let start_at = |prefix: &str| start.as_ref().map(|start| format!("{prefix}{start}"));
        let mut sources = Names::start(
            engine.source_client().clone(),
            source_bucket,
            selector.source_prefix.clone(),
            start_at(&selector.source_prefix),
        );
        let mut destinations = Names::start(
            engine.client.clone(),
            engine.options.bucket.clone(),
            selector.destination_prefix.clone(),
            start_at(&selector.destination_prefix),
        );
        loop {
            engine.check_cancelled()?;
            let source = sources
                .peek()
                .await?
                .map(|name| name.key()[selector.source_prefix.len()..].to_owned());
            let destination = destinations
                .peek()
                .await?
                .map(|name| name.key()[selector.destination_prefix.len()..].to_owned());
            let name = match (&source, &destination) {
                (None, None) => return Ok(()),
                (Some(source), Some(destination)) => source.min(destination).clone(),
                (Some(name), None) | (None, Some(name)) => name.clone(),
            };
            let source = match source.as_ref() == Some(&name) {
                true => sources.next().await?,
                false => None,
            };
            let destination = match destination.as_ref() == Some(&name) {
                true => destinations.next().await?,
                false => None,
            };
            self.found |= source.is_some();
            // A subprefix the ignore rules exclude is left whole, at both
            // ends, as a listing of the whole prefix leaves it.
            if matches!(
                (&source, &destination),
                (Some(Name::Prefix(_)), _) | (None, Some(Name::Prefix(_)))
            ) {
                let key = format!("{}{name}", selector.source_prefix);
                if let Some(exclusion) = client::exclusion(
                    self.matcher.as_ref(),
                    &selector.source_prefix,
                    &key,
                    true,
                    &self.subtrees,
                ) {
                    if source.is_some() {
                        let excluded = exclusion.count(&mut self.subtrees);
                        engine.progress.paths_ignored.fetch_add(excluded, Relaxed);
                    }
                    continue;
                }
            }
            if !shard.owns(&name) {
                // What another shard copies lies beneath the selector's own
                // directory marker, if this shard holds it.
                if source.is_some() && self.ordered {
                    self.pop(&name).await?;
                    self.markers_hold_entries();
                }
                continue;
            }
            match (source, destination) {
                // A subprefix only the destination holds matters only to
                // pruning.
                (Some(Name::Prefix(_)), _) => {
                    self.range(selector, &name, None, target).await?;
                }
                (None, Some(Name::Prefix(_))) if self.engine.args.delete => {
                    self.range(selector, &name, None, target).await?;
                }
                (None, Some(Name::Prefix(_))) => {}
                (Some(Name::Object(source)), destination) => {
                    let destination = match destination {
                        Some(Name::Object(entry)) => Some(entry),
                        _ => None,
                    };
                    let directory = client::is_directory_marker(&source.key, source.size);
                    if let Some(exclusion) = client::exclusion(
                        self.matcher.as_ref(),
                        &selector.source_prefix,
                        &source.key,
                        directory,
                        &self.subtrees,
                    ) {
                        if exclusion == client::Exclusion::File {
                            if let Err(error) = local::key_path(source.key.as_bytes()) {
                                return Err(self.refuse(error));
                            }
                        }
                        let excluded = exclusion.count(&mut self.subtrees);
                        engine.progress.paths_ignored.fetch_add(excluded, Relaxed);
                        self.tracker.pass(Position {
                            major: selector.major,
                            minor: name.clone(),
                        });
                        // Its counterpart is the destination's alone, which
                        // pruning keeps as ignored.
                        if let Some(destination) = destination {
                            self.destination_only(selector, destination, None);
                        }
                        continue;
                    }
                    self.lookup = None;
                    self.source(selector, source, Some(destination), false, target)
                        .await?;
                }
                (None, Some(Name::Object(destination))) => {
                    self.destination_only(selector, destination, None);
                }
                (None, None) => {}
            }
        }
    }

    /// Join the source and destination listings of everything under the
    /// selector's prefix and `unit`, after `after` when given.
    async fn range(
        &mut self,
        selector: &Selector,
        unit: &str,
        after: Option<&str>,
        target: &str,
    ) -> Result<()> {
        let engine = self.engine.clone();
        let source_bucket = engine.options.route.source_bucket().unwrap().to_owned();
        let mut sources = Keys::start(
            engine.source_client().clone(),
            source_bucket,
            format!("{}{unit}", selector.source_prefix),
            after.map(|after| format!("{}{after}", selector.source_prefix)),
        );
        // Pruning needs every destination key. Otherwise the destination is
        // listed only from the first job on, and only where that can save
        // the jobs' HEAD requests.
        let pruning = engine.args.delete;
        let destination_prefix = format!("{}{unit}", selector.destination_prefix);
        let destination_after =
            after.map(|after| format!("{}{after}", selector.destination_prefix));
        self.lookup = (!pruning).then(|| Lookup {
            mode: self.mode(),
            prefix: destination_prefix.clone(),
            after: destination_after.clone(),
            keys: None,
            empty: None,
            last: false,
        });
        let mut destinations = pruning.then(|| {
            Keys::start(
                engine.client.clone(),
                engine.options.bucket.clone(),
                destination_prefix,
                destination_after,
            )
        });
        let source_len = selector.source_prefix.len();
        let destination_len = selector.destination_prefix.len();
        loop {
            engine.check_cancelled()?;
            // Keys the ignore rules exclude are no part of the source.
            while let Some(entry) = sources.peek().await? {
                self.found = true;
                let directory = client::is_directory_marker(&entry.key, entry.size);
                let Some(exclusion) = client::exclusion(
                    self.matcher.as_ref(),
                    &selector.source_prefix,
                    &entry.key,
                    directory,
                    &self.subtrees,
                ) else {
                    break;
                };
                if exclusion == client::Exclusion::File {
                    if let Err(error) = local::key_path(entry.key.as_bytes()) {
                        return Err(self.refuse(error));
                    }
                }
                let excluded = exclusion.count(&mut self.subtrees);
                self.engine
                    .progress
                    .paths_ignored
                    .fetch_add(excluded, Relaxed);
                let entry = sources.next().await?.unwrap();
                self.tracker.pass(Position {
                    major: selector.major,
                    minor: entry.key[source_len..].to_owned(),
                });
            }
            let Some(destinations) = destinations.as_mut() else {
                match sources.next().await? {
                    Some(entry) => {
                        let last = sources.peek().await?.is_none();
                        if let Some(lookup) = self.lookup.as_mut() {
                            lookup.last = last;
                        }
                        self.source(selector, entry, None, false, target).await?
                    }
                    None => {
                        self.lookup = None;
                        return Ok(());
                    }
                }
                continue;
            };
            let source = sources
                .peek()
                .await?
                .map(|e| e.key[source_len..].to_owned());
            let destination = destinations
                .peek()
                .await?
                .map(|e| e.key[destination_len..].to_owned());
            match (source, destination) {
                (None, None) => return Ok(()),
                (Some(source), Some(destination)) if destination < source => {
                    let entry = destinations.next().await?.unwrap();
                    self.destination_only(selector, entry, Some(source.as_str()));
                }
                (None, Some(_)) => {
                    let entry = destinations.next().await?.unwrap();
                    self.destination_only(selector, entry, None);
                }
                (Some(source), destination) => {
                    let matched = match destination == Some(source) {
                        true => destinations.next().await?,
                        false => None,
                    };
                    let entry = sources.next().await?.unwrap();
                    let empty = destinations.started_empty() && after.is_none();
                    self.source(selector, entry, Some(matched), empty, target)
                        .await?;
                }
            }
        }
    }

    /// Drop what the join has passed from the stacks of keys beneath which
    /// later keys may lie, emitting directory markers that turned out empty.
    async fn pop(&mut self, relative: &str) -> Result<()> {
        while self
            .files
            .last()
            .is_some_and(|(file, _)| !relative.starts_with(file.as_str()))
        {
            self.files.pop();
        }
        while self
            .protected
            .last()
            .is_some_and(|protected| !relative.starts_with(protected.as_str()))
        {
            self.protected.pop();
        }
        while self.markers.last().is_some_and(|marker| {
            !(relative.starts_with(&marker.relative) && relative != marker.relative)
        }) {
            let marker = self.markers.pop().unwrap();
            self.send_marker(marker).await?;
        }
        Ok(())
    }

    /// What the destination listing says about `key`, the destination key
    /// of a source entry: present with its size, absent where the policy
    /// may rely on that ([`discovery::trusts_absence`]), or unknown.
    fn listed(
        &self,
        key: &str,
        matched: Option<&super::super::listing::engine::Entry>,
        empty: bool,
    ) -> Listed {
        let args = &self.engine.args;
        match matched {
            Some(entry) => Listed::Present(entry.size),
            None if !self.ordered => Listed::Unknown,
            None if empty
                && self.engine.trusts_empty()
                && discovery::trusts_absence_of(args, key) =>
            {
                Listed::Absent
            }
            None if discovery::trusts_absence(args)
                && discovery::trusts_listed_absence_of(args, key) =>
            {
                Listed::Absent
            }
            None => Listed::Unknown,
        }
    }

    /// A listed source object, and its destination counterpart if any.
    async fn source(
        &mut self,
        selector: &Selector,
        entry: super::super::listing::engine::Entry,
        matched: Option<Option<super::super::listing::engine::Entry>>,
        empty: bool,
        target: &str,
    ) -> Result<()> {
        let relative = entry.key[selector.source_prefix.len()..].to_owned();
        if self.ordered {
            self.pop(&relative).await?;
        }
        let position = Position {
            major: selector.major,
            minor: relative.clone(),
        };
        if self.resume.finished(&position) {
            self.tracker.pass(position);
            return Ok(());
        }
        self.found = true;
        let directory = client::is_directory_marker(&entry.key, entry.size);
        if relative.is_empty() && (selector.contents() || (directory && selector.path.is_empty())) {
            self.tracker.pass(position);
            return Ok(());
        }
        let suffix = if directory {
            relative.trim_end_matches('/')
        } else {
            relative.as_str()
        };
        let suffix = match local::key_path(suffix.as_bytes()) {
            Ok(suffix) => suffix,
            Err(error) => {
                return Err(self.refuse(error.context(format!("S3 source key {:?}", entry.key))))
            }
        };
        let path = local::join(&selector.path, &suffix);
        let destination_key = if directory {
            format!("{path}/")
        } else {
            path.clone()
        };
        let listed = matched.map(|matched| self.listed(&destination_key, matched.as_ref(), empty));
        self.entry(
            selector,
            Entry {
                key: entry.key,
                size: entry.size,
                relative,
                path,
                kind: if directory {
                    ObjectKind::Dir
                } else {
                    ObjectKind::File
                },
                directory,
                service_time: entry.last_modified,
                copy_source: None,
                position,
                listed,
            },
            target,
        )
        .await
    }

    /// The exact object a selector names.
    async fn exact(&mut self, selector: &Selector, position: Position, target: &str) -> Result<()> {
        let (object, head) = *selector.exact.clone().unwrap();
        if self.resume.finished(&position)
            || self
                .engine
                .options
                .shard
                .is_some_and(|shard| !shard.owns(&selector.key))
        {
            self.tracker.pass(position);
            return Ok(());
        }
        let directory = client::is_directory_marker(&object.key, object.size);
        if !directory
            && crate::scan::selected_file_is_ignored(self.matcher.as_ref(), object.key.as_bytes())
        {
            self.engine.progress.paths_ignored.fetch_add(1, Relaxed);
            self.tracker.pass(position);
            return Ok(());
        }
        let key = object.key.clone();
        let size = object.size;
        let kind = object.kind();
        self.entry(
            selector,
            Entry {
                key,
                size,
                relative: String::new(),
                path: selector.path.clone(),
                kind,
                directory,
                service_time: None,
                copy_source: Some(Box::new((object, head))),
                position,
                listed: Some(Listed::Unknown),
            },
            target,
        )
        .await
    }

    /// Claim `entry`'s destination path. Two objects of one path, or an
    /// object with others beneath its path, collide.
    fn claim(&mut self, entry: &Entry) -> Result<()> {
        if !self.ordered || entry.copy_source.is_some() {
            return Ok(());
        }
        let collision = self.files.iter().find_map(|(file, path)| {
            if entry.directory && entry.relative.trim_end_matches('/') == file {
                Some(anyhow::anyhow!("multiple sources map to {path:?}"))
            } else if entry.relative.starts_with(file.as_str())
                && entry.relative.as_bytes().get(file.len()) == Some(&b'/')
            {
                Some(anyhow::anyhow!("file/directory collision at {path:?}"))
            } else {
                None
            }
        });
        if let Some(error) = collision {
            return Err(self.refuse(error));
        }
        if !entry.directory {
            self.files
                .push((entry.relative.clone(), entry.path.clone()));
        }
        Ok(())
    }

    /// Keep the destination counterpart of `relative`, and everything
    /// beneath it, from pruning.
    fn protect(&mut self, relative: &str) {
        if self.ordered && self.engine.args.delete {
            self.protected.push(relative.to_owned());
        }
    }

    /// Every pending marker lies above an entry the copy selected.
    fn markers_hold_entries(&mut self) {
        for marker in self.markers.drain(..) {
            self.tracker.complete(marker.seq, true);
        }
    }

    /// The decisions `download_plan` makes for each object it lists.
    async fn entry(&mut self, selector: &Selector, mut entry: Entry, target: &str) -> Result<()> {
        let engine = self.engine.clone();
        let args = &engine.args;
        if !entry.directory && (entry.size < self.min || entry.size > self.max) {
            engine.progress.files_excluded.fetch_add(1, Relaxed);
            self.protect(&entry.relative);
            self.tracker.pass(entry.position);
            return Ok(());
        }
        if entry.path.is_empty() && !entry.directory {
            let error = anyhow::anyhow!("cannot replace the destination directory with an object");
            return Err(self.refuse(error));
        }
        self.claim(&entry)?;
        if !entry.directory
            && (args.ignore_existing || args.existing || args.selection.expressions.active())
        {
            self.protect(&entry.relative);
        }
        let (expression_path, expression_destination_path) =
            engine.stream_expression_paths(selector, &entry, target)?;
        let known = entry
            .copy_source
            .as_ref()
            .map(|source| source.0.expression_file());
        let facts = known.as_ref().map_or(
            crate::expression::Facts::S3Listing {
                size: entry.size,
                directory_marker: entry.directory,
                last_modified: entry.service_time,
            },
            crate::expression::Facts::Complete,
        );
        let expressions = &args.selection.expressions;
        let selected = expressions.selects_known(facts, expression_path.as_bytes())?;
        if selected == Some(false) {
            engine.progress.files_excluded.fetch_add(1, Relaxed);
            self.tracker.pass(entry.position);
            return Ok(());
        }
        if selected == Some(true)
            && expressions.permits_known(
                facts,
                expression_path.as_bytes(),
                crate::expression::Facts::Unread,
                expression_destination_path.as_bytes(),
            )? == Some(false)
        {
            self.markers_hold_entries();
            engine.progress.files_excluded.fetch_add(1, Relaxed);
            self.tracker.pass(entry.position);
            return Ok(());
        }
        let listed = match entry.listed {
            Some(listed) => listed,
            None => {
                let key = if entry.directory {
                    format!("{}/", entry.path)
                } else {
                    entry.path.clone()
                };
                self.look_up(&key).await?
            }
        };
        let mut job = Download {
            expression_path,
            expression_destination_path,
            kind: entry.kind,
            key: entry.key,
            path: entry.path,
            size: entry.size,
            mapping: None,
            copy_source: entry.copy_source.take(),
            source_object: None,
        };
        match engine.options.directory_markers {
            super::super::DirectoryMarkers::All => {}
            super::super::DirectoryMarkers::None => {
                if entry.directory {
                    self.tracker.pass(entry.position);
                    return Ok(());
                }
            }
            super::super::DirectoryMarkers::Empty => {
                // An object `--where` cannot judge from the listing is read
                // now, while a marker above it waits on the outcome.
                if !entry.directory && selected.is_none() && !self.markers.is_empty() {
                    if let Some((source, head)) = engine.source_head(&job.key, false).await? {
                        if !expressions
                            .selects(&source.expression_file(), job.expression_path.as_bytes())?
                        {
                            engine.progress.files_excluded.fetch_add(1, Relaxed);
                            self.tracker.pass(entry.position);
                            return Ok(());
                        }
                        job.copy_source = Some(Box::new((source, head)));
                    }
                }
                self.markers_hold_entries();
                if entry.directory {
                    let seq = self.tracker.emit(entry.position.clone());
                    let beneath = format!("{}/", job.path);
                    if engine
                        .options
                        .extra_destination_paths
                        .iter()
                        .any(|path| path.starts_with(&beneath))
                    {
                        self.tracker.complete(seq, true);
                    } else {
                        self.markers.push(Marker {
                            relative: entry.relative,
                            seq,
                            job,
                            listed,
                        });
                    }
                    return Ok(());
                }
            }
        }
        let seq = self.tracker.emit(entry.position);
        self.send_work(Work { seq, job, listed }).await
    }

    /// How this copy learns about its jobs' destination keys when it does
    /// not prune.
    fn mode(&self) -> Mode {
        let args = &self.engine.args;
        if args.existing || args.ignore_existing {
            // These policies work with object permissions alone.
            if self.engine.trusts_empty() {
                Mode::Probe
            } else {
                Mode::Ask
            }
        } else if discovery::trusts_absence(args) {
            Mode::Follow
        } else {
            // One request still goes first, as it does for a plan listed
            // first: a destination that cannot be listed fails before the
            // copy, and an empty prefix may spare its keys their HEADs.
            Mode::Probe
        }
    }

    /// What the destination says about `key`, a job's destination key in
    /// the range being planned, without pruning.
    async fn look_up(&mut self, key: &str) -> Result<Listed> {
        match self.listed_at(key).await {
            // The listing only spares HEAD requests, which the copy can send
            // instead, as where it may not list the destination at all.
            Err(error) if self.engine.optional_listing_failure(&error) => {
                if let Some(lookup) = self.lookup.as_mut() {
                    lookup.mode = Mode::Ask;
                    lookup.keys = None;
                }
                Ok(Listed::Unknown)
            }
            listed => listed,
        }
    }

    async fn listed_at(&mut self, key: &str) -> Result<Listed> {
        let engine = self.engine.clone();
        let args = &engine.args;
        let Some(lookup) = self.lookup.as_mut() else {
            return Ok(Listed::Unknown);
        };
        if lookup.last && lookup.keys.is_none() && lookup.empty.is_none() {
            return Ok(Listed::Unknown);
        }
        match lookup.mode {
            Mode::Ask => Ok(Listed::Unknown),
            Mode::Probe => {
                let empty = match lookup.empty {
                    Some(empty) => empty,
                    None => {
                        let page = client::list_one(
                            &engine.client,
                            &engine.options.bucket,
                            &lookup.prefix,
                        )
                        .await?;
                        *lookup.empty.insert(discovery::shows_empty(&page))
                    }
                };
                Ok(
                    if empty && engine.trusts_empty() && discovery::trusts_absence_of(args, key) {
                        Listed::Absent
                    } else {
                        Listed::Unknown
                    },
                )
            }
            Mode::Follow => {
                if lookup.keys.is_none() {
                    // Start just before the first job's key, or where the
                    // copy resumes if that is later.
                    let before = discovery::predecessor(key);
                    let after = match lookup.after.take() {
                        Some(after) if after > before => after,
                        _ => before,
                    };
                    lookup.keys = Some(Keys::start(
                        engine.client.clone(),
                        engine.options.bucket.clone(),
                        lookup.prefix.clone(),
                        Some(after),
                    ));
                }
                let keys = lookup.keys.as_mut().unwrap();
                while keys
                    .peek()
                    .await?
                    .is_some_and(|entry| entry.key.as_str() < key)
                {
                    keys.next().await?;
                }
                Ok(match keys.peek().await? {
                    Some(entry) if entry.key == key => Listed::Present(entry.size),
                    _ if discovery::trusts_listed_absence_of(args, key) => Listed::Absent,
                    _ => Listed::Unknown,
                })
            }
        }
    }

    /// A destination object the source lacks, with the next source key
    /// after it relative to the prefix, if any. Pruning deletes it once
    /// the copy succeeded, unless it keeps it as `download_plan`'s claims
    /// would: an ignored or recovery path, the counterpart of an excluded
    /// source, or a directory marker with source entries beneath it.
    fn destination_only(
        &mut self,
        selector: &Selector,
        entry: super::super::listing::engine::Entry,
        next_source: Option<&str>,
    ) {
        if !self.engine.args.delete {
            return;
        }
        let relative = &entry.key[selector.destination_prefix.len()..];
        let position = Position {
            major: selector.major,
            minor: relative.to_owned(),
        };
        // An earlier run recorded what it found to delete there.
        if relative.is_empty() || self.resume.finished(&position) {
            return;
        }
        while self
            .protected
            .last()
            .is_some_and(|protected| !relative.starts_with(protected.as_str()))
        {
            self.protected.pop();
        }
        let directory = client::is_directory_marker(&entry.key, entry.size);
        let path = if directory {
            entry.key.trim_end_matches('/')
        } else {
            &entry.key
        };
        if super::super::prune::recovery(path.as_bytes()) {
            self.engine.kept_recovery(path.as_bytes());
            return;
        }
        let beneath = if directory {
            relative.trim_end_matches('/')
        } else {
            relative
        };
        if self.matcher.as_ref().is_some_and(|matcher| {
            crate::scan::path_is_ignored(matcher, beneath.as_bytes(), directory)
        }) {
            return;
        }
        let shielded = self.protected.iter().any(|protected| {
            relative == protected
                || (relative.starts_with(protected.as_str())
                    && relative.as_bytes().get(protected.len()) == Some(&b'/'))
        });
        if shielded || (directory && next_source.is_some_and(|next| next.starts_with(relative))) {
            return;
        }
        if let Err(error) = local::key_path(path.as_bytes()) {
            self.prune_failed.get_or_insert(error);
            return;
        }
        self.tracker.add_prune(Pruned {
            key: entry.key.clone(),
            size: entry.size,
            source: format!("{}{relative}", selector.source_prefix),
        });
        self.prune.insert(entry.key, (entry.size, directory));
    }

    /// The source's keys from an inventory report, file by file.
    async fn inventory(
        &mut self,
        selectors: &[Selector],
        location: &inventory::Location,
        manifest: &inventory::Manifest,
        target: &str,
    ) -> Result<()> {
        let engine = self.engine.clone();
        let source_bucket = engine.options.route.source_bucket().unwrap().to_owned();
        if manifest
            .source_bucket
            .as_deref()
            .is_some_and(|bucket| bucket != source_bucket)
        {
            let error = anyhow::anyhow!(
                "the S3 inventory describes bucket {:?}, not the source bucket {source_bucket:?}",
                manifest.source_bucket.as_deref().unwrap_or_default()
            );
            return Err(self.refuse(error));
        }
        let listed: Vec<&Selector> = selectors.iter().filter(|s| s.exact.is_none()).collect();
        let mut found = vec![false; listed.len()];
        for (index, file) in manifest.files.iter().enumerate() {
            let major = index as u64 + 1;
            if self
                .resume
                .through
                .as_ref()
                .is_some_and(|through| through.major > major)
            {
                continue;
            }
            let mut rows =
                inventory::Rows::start(engine.source_client().clone(), location, manifest, file)?;
            while let Some((number, row)) = rows.next().await? {
                engine.check_cancelled()?;
                let position = Position {
                    major,
                    minor: format!("{number:020}"),
                };
                if self.resume.finished(&position) {
                    self.tracker.pass(position);
                    continue;
                }
                if row
                    .bucket
                    .as_deref()
                    .is_some_and(|bucket| bucket != source_bucket)
                {
                    let error = anyhow::anyhow!(
                        "the S3 inventory lists bucket {:?}, not the source bucket {source_bucket:?}",
                        row.bucket.as_deref().unwrap_or_default()
                    );
                    return Err(self.refuse(error));
                }
                let mut emitted = false;
                for (which, selector) in listed.iter().enumerate() {
                    let Some(relative) = row.key.strip_prefix(selector.source_prefix.as_str())
                    else {
                        continue;
                    };
                    found[which] = true;
                    if engine
                        .options
                        .shard
                        .is_some_and(|shard| !shard.owns(crate::s3::shard::unit(relative)))
                    {
                        continue;
                    }
                    let directory = client::is_directory_marker(&row.key, row.size);
                    if relative.is_empty()
                        && (selector.contents() || (directory && selector.path.is_empty()))
                    {
                        continue;
                    }
                    if let Some(exclusion) = client::exclusion(
                        self.matcher.as_ref(),
                        &selector.source_prefix,
                        &row.key,
                        directory,
                        &self.subtrees,
                    ) {
                        if exclusion == client::Exclusion::File {
                            if let Err(error) = local::key_path(row.key.as_bytes()) {
                                return Err(self.refuse(error));
                            }
                        }
                        let excluded = exclusion.count(&mut self.subtrees);
                        engine.progress.paths_ignored.fetch_add(excluded, Relaxed);
                        continue;
                    }
                    let suffix = if directory {
                        relative.trim_end_matches('/')
                    } else {
                        relative
                    };
                    let suffix = match local::key_path(suffix.as_bytes()) {
                        Ok(suffix) => suffix,
                        Err(error) => {
                            let error = error.context(format!("S3 source key {:?}", row.key));
                            return Err(self.refuse(error));
                        }
                    };
                    let path = local::join(&selector.path, &suffix);
                    emitted = true;
                    self.entry(
                        selector,
                        Entry {
                            key: row.key.clone(),
                            size: row.size,
                            relative: relative.to_owned(),
                            path,
                            kind: if directory {
                                ObjectKind::Dir
                            } else {
                                ObjectKind::File
                            },
                            directory,
                            service_time: row.last_modified,
                            copy_source: None,
                            position: position.clone(),
                            listed: Some(Listed::Unknown),
                        },
                        target,
                    )
                    .await?;
                }
                if !emitted {
                    self.tracker.pass(position);
                }
            }
        }
        if engine.options.shard.is_none() && self.resume.through.is_none() {
            if let Some((selector, _)) = listed.iter().zip(&found).find(|(_, found)| !**found) {
                let error = anyhow::anyhow!(
                    "the S3 inventory lists no objects under the source prefix {:?}",
                    selector.key
                );
                return Err(self.refuse(error));
            }
        }
        Ok(())
    }
}

impl Engine {
    /// Whether a destination listing that only spares HEAD requests failed
    /// in a way the copy can do without, as `optional_listing` judges: not
    /// a cancelled copy, a wrong region, or keys out of order.
    fn optional_listing_failure(&self, error: &anyhow::Error) -> bool {
        !self.cancelled.load(Relaxed)
            && !error
                .chain()
                .any(|cause| cause.is::<super::super::listing::ordered::Misordered>())
            && !error
                .downcast_ref::<client::RequestFailure>()
                .is_some_and(client::RequestFailure::region_mismatch)
    }

    /// The paths `--where` and `--copy-if` see for an entry, as
    /// `download_plan` gives them.
    fn stream_expression_paths(
        &self,
        selector: &Selector,
        entry: &Entry,
        target: &str,
    ) -> Result<(String, String)> {
        if !self.args.selection.expressions.active() {
            return Ok((String::new(), String::new()));
        }
        let path = &entry.path;
        let destination = path
            .strip_prefix(target)
            .and_then(|s| s.strip_prefix('/'))
            .filter(|s| !s.is_empty())
            .unwrap_or(if target.is_empty() {
                path
            } else {
                path.rsplit('/').next().unwrap_or(path)
            })
            .to_owned();
        let key = if entry.directory {
            entry.key.trim_end_matches('/')
        } else {
            &entry.key
        };
        let root = &selector.key;
        let relative = if root.is_empty() {
            key
        } else {
            key.strip_prefix(root.as_str())
                .and_then(|s| s.strip_prefix('/'))
                .unwrap_or("")
        };
        let source = String::from_utf8(
            crate::expression::source_path(root.as_bytes(), relative.as_bytes()).to_vec(),
        )?;
        Ok((source, destination))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(minor: &str) -> Position {
        Position {
            major: 0,
            minor: minor.into(),
        }
    }

    #[test]
    fn the_tracker_records_ranges_around_unfinished_jobs() {
        let tracker = Tracker::new(Arc::new(Checkpoint::disabled()), &Resume::default());
        tracker.pass(at("a"));
        let b = tracker.emit(at("b"));
        tracker.pass(at("c"));
        let d = tracker.emit(at("d"));
        let e = tracker.emit(at("e"));
        tracker.pass(at("f"));
        let state = || Tracker::finished(&tracker.state.lock().unwrap());
        assert_eq!(
            state(),
            (Some(at("a")), vec![(at("b"), at("c")), (at("e"), at("f"))])
        );
        tracker.complete(d, true);
        assert_eq!(
            state(),
            (Some(at("a")), vec![(at("b"), at("d")), (at("e"), at("f"))])
        );
        // A failed job holds back everything after it.
        tracker.complete(b, false);
        tracker.complete(e, true);
        assert_eq!(state(), (Some(at("a")), vec![(at("b"), at("f"))]));
        let tracker = Tracker::new(Arc::new(Checkpoint::disabled()), &Resume::default());
        let g = tracker.emit(at("g"));
        assert_eq!(
            Tracker::finished(&tracker.state.lock().unwrap()),
            (None, vec![])
        );
        tracker.complete(g, true);
        assert_eq!(
            Tracker::finished(&tracker.state.lock().unwrap()),
            (Some(at("g")), vec![])
        );
    }

    #[test]
    fn the_tracker_carries_ranges_it_has_not_reached() {
        let resume = Resume {
            through: Some(at("b")),
            ranges: vec![(at("c"), at("d")), (at("x"), at("y"))],
            prune: Vec::new(),
        };
        let tracker = Tracker::new(Arc::new(Checkpoint::disabled()), &resume);
        let state = || Tracker::finished(&tracker.state.lock().unwrap());
        assert_eq!(
            state(),
            (Some(at("b")), vec![(at("c"), at("d")), (at("x"), at("y"))])
        );
        tracker.pass(at("e"));
        assert_eq!(state(), (Some(at("e")), vec![(at("x"), at("y"))]));
    }
}
