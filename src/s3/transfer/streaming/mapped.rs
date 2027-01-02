//! Copies between buckets that take their objects from a mapping, planning
//! as they read it.
//!
//! A plan made first (`download_plan`) reads the whole mapping into memory,
//! asks the source about every entry and keeps each answer until its object
//! is copied. Here a thread reads the mapping an entry at a time ([`read`])
//! and hands the entries over through a bounded queue; each becomes a job as
//! the plan reaches it, and the jobs wait for a worker in the copy's bounded
//! job queue. However many entries the mapping holds, the copy holds a
//! bounded number of them.
//!
//! An entry that gives its object's `size`, and no `kind` to check, is
//! planned from the mapping alone, as a key is planned from its place in a
//! listing: the source is sent no request for it until it is copied. A
//! mapping can be older than the objects it names, so an object found with
//! another size than its entry gave, or not found, is looked up and copied
//! as it is now ([`Engine::copy_object`]). Every other entry is looked up
//! ahead of its turn in the plan, within the limit on the source's requests.
//!
//! The mapping is checked before anything is copied as far as that takes
//! bounded memory. A named regular file is read through once first ([`Checks`]).
//! A mapping of up to [`WINDOW`] entries is checked and planned whole
//! before its first job is queued, as a plan made first is: nothing is
//! copied from one that is refused. In a larger one, what compares two
//! entries is checked among each [`WINDOW`] entries in a row: duplicate
//! destinations, and a file with something beneath it ([`Recent`]). A
//! problem its plan meets stops a copy that has already copied the objects
//! before it.
//!
//! A key that one entry reads and another writes cannot be checked that
//! way: missed, it would let the copy overwrite an object it has yet to
//! read. So a copy within one bucket plans here only when its source and
//! destination paths lie apart, where no key can be both ([`apart`]).
//!
//! The entries come in any order, so what the copy learns of its
//! destination keys without asking about each ([`lookup::Lookup`]) follows
//! them only while that pays.
use super::*;
use crate::mapping::{DeclaredKind, ManifestEntry, Reader};
use std::collections::VecDeque;
use std::future::Future;
use std::io::BufRead;
use std::sync::atomic::{AtomicBool, AtomicUsize};

/// The entries a check that compares two entries looks back over, and the
/// most a mapping may hold and still be checked whole before anything is
/// copied.
const WINDOW: usize = 65_536;
/// [`WINDOW`], or in a debug build the number the S3 suite sets, so that it
/// can tell a mapping too large to check whole without writing one.
fn window() -> usize {
    #[cfg(debug_assertions)]
    if let Some(window) = std::env::var("SYQ_TEST_S3_MAPPING_WINDOW")
        .ok()
        .and_then(|window| window.parse().ok())
    {
        return window;
    }
    WINDOW
}

/// The most bytes of lines held while a mapping that cannot be read twice
/// (standard input, a pipe) is checked whole.
const HELD_BYTES: u64 = 64 << 20;
/// Entries read ahead of the plan.
const READ_AHEAD: usize = 256;
/// Objects refused, with none copied or found unchanged, at which the copy
/// stops ([`Refusals`]).
const REFUSALS: usize = 32;

/// What the reader hands the plan.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) enum Read {
    /// The number of entries the mapping holds, where reading it to its end
    /// first showed that.
    Total(u64),
    /// An entry and the number of its line.
    Entry(u64, Box<ManifestEntry>),
    /// The mapping has been read to its end.
    End,
}

/// What is checked of a mapping's entries as they are read, without a
/// request: everything a plan made first refuses before it copies anything.
struct Checks {
    /// [`WINDOW`].
    window: usize,
    /// The destinations of the last `window` entries, in their order.
    recent: VecDeque<Arc<[u8]>>,
    seen: HashSet<Arc<[u8]>>,
    /// Every entry so far, while there are at most [`WINDOW`]: a mapping
    /// that ends within them is checked whole.
    whole: Option<Vec<Destination>>,
}

/// An entry's line, destination and declared kind.
type Destination = (u64, Arc<[u8]>, Option<DeclaredKind>);

impl Checks {
    fn new(window: usize) -> Self {
        Self {
            window,
            recent: VecDeque::new(),
            seen: HashSet::new(),
            whole: Some(Vec::new()),
        }
    }

    fn entry(&mut self, line: u64, entry: &ManifestEntry, server_copy: bool) -> Result<()> {
        if server_copy && entry.expected_hash.is_some() {
            bail!(SERVER_COPY_HASH_ERROR);
        }
        for path in [&entry.src, &entry.dst] {
            local::key_path(path).map_err(|e| anyhow::anyhow!("--mapping line {line}: {e:#}"))?;
        }
        let dst: Arc<[u8]> = entry.dst.as_slice().into();
        if !self.seen.insert(dst.clone()) {
            bail!(
                "--mapping line {line}: duplicate destination {} (duplicate entries are errors; deduplicate in the generator)",
                crate::completion_details::display_bytes(&dst)
            );
        }
        self.recent.push_back(dst.clone());
        if self.recent.len() > self.window {
            let left = self.recent.pop_front().unwrap();
            self.seen.remove(&left);
        }
        if let Some(whole) = &mut self.whole {
            if whole.len() < self.window {
                whole.push((line, dst, entry.kind));
            } else {
                self.whole = None;
            }
        }
        Ok(())
    }

    /// The mapping has ended: check it whole, if it was small enough.
    fn end(&self) -> Result<()> {
        match &self.whole {
            Some(whole) => crate::mapping::validate_destinations(
                whole.iter().map(|(line, dst, kind)| (*line, &**dst, *kind)),
            ),
            None => Ok(()),
        }
    }
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<()> {
    anyhow::ensure!(!cancelled.load(Relaxed), "S3 copy cancelled");
    Ok(())
}

/// Read a mapping that can be read twice. Every line is checked before
/// any entry is handed over, so a mapping of any size that the checks
/// refuse is refused before anything is copied.
///
/// The second reading hands over exactly the entries the first counted: a
/// file that changed between the two is refused, so that the plan never
/// holds more than it was told to expect.
fn read_twice(
    mut input: impl BufRead + std::io::Seek,
    window: usize,
    server_copy: bool,
    cancelled: &AtomicBool,
    mut send: impl FnMut(Read) -> Result<()>,
) -> Result<()> {
    const CHANGED: &str = "--mapping: the mapping changed while it was being read";
    let pass = |input: &mut dyn BufRead,
                expected: Option<u64>,
                send: &mut dyn FnMut(Read) -> Result<()>| {
        let mut reader = Reader::new(input);
        let mut checks = Checks::new(window);
        let mut entries = 0;
        while let Some((line, entry)) = reader.next()? {
            check_cancelled(cancelled)?;
            anyhow::ensure!(expected.is_none_or(|expected| entries < expected), CHANGED);
            checks.entry(line, &entry, server_copy)?;
            entries += 1;
            send(Read::Entry(line, Box::new(entry)))?;
        }
        checks.end()?;
        anyhow::ensure!(expected.is_none_or(|expected| entries == expected), CHANGED);
        Ok::<_, anyhow::Error>(entries)
    };
    let total = pass(&mut input, None, &mut |_| Ok(()))?;
    input
        .seek(std::io::SeekFrom::Start(0))
        .context("--mapping: read the mapping again")?;
    send(Read::Total(total))?;
    pass(&mut input, Some(total), &mut send)?;
    Ok(())
}

/// Read a mapping once from an inherited descriptor or a pipe. Its
/// entries wait until it ends, and are then checked whole, unless it holds
/// more than [`WINDOW`] entries or [`HELD_BYTES`]: from there on they are
/// handed over as they are read and checked.
fn read_once(
    input: impl BufRead,
    window: usize,
    server_copy: bool,
    cancelled: &AtomicBool,
    mut send: impl FnMut(Read) -> Result<()>,
) -> Result<()> {
    let mut reader = Reader::new(input);
    let mut checks = Checks::new(window);
    let mut held = Vec::new();
    let mut holding = true;
    while let Some((line, entry)) = reader.next()? {
        check_cancelled(cancelled)?;
        checks.entry(line, &entry, server_copy)?;
        if !holding {
            send(Read::Entry(line, Box::new(entry)))?;
            continue;
        }
        held.push((line, Box::new(entry)));
        if checks.whole.is_none() || reader.bytes > HELD_BYTES {
            holding = false;
            checks.whole = None;
            for (line, entry) in std::mem::take(&mut held) {
                send(Read::Entry(line, entry))?;
            }
        }
    }
    checks.end()?;
    if holding {
        send(Read::Total(held.len() as u64))?;
        for (line, entry) in held {
            send(Read::Entry(line, entry))?;
        }
    }
    Ok(())
}

/// Read the copy's mapping and hand its entries to `send`, which waits
/// while the plan has as many as it takes ahead.
pub(crate) fn read(
    args: &Args,
    cancelled: &AtomicBool,
    send: impl FnMut(Read) -> Result<()>,
) -> Result<()> {
    use crate::mapping::MappingInput;
    let server_copy = args
        .storage
        .options
        .as_ref()
        .unwrap()
        .route
        .is_server_copy();
    let path = match args.mapping.input.as_ref().context("missing mapping")? {
        MappingInput::Remote(_) => {
            return args
                .storage
                .source_authorization
                .as_ref()
                .context("missing storage mapping session")?
                .read_mapping(send);
        }
        MappingInput::Descriptor(fd) => {
            let file = fd
                .reader()
                .with_context(|| format!("--mapping-fd {}", fd.0))?;
            return read_once(
                std::io::BufReader::new(file),
                window(),
                server_copy,
                cancelled,
                send,
            );
        }
        MappingInput::Path(path) => path,
    };
    let named = || {
        format!(
            "--mapping {}",
            crate::completion_details::display_bytes(path)
        )
    };
    let file = crate::fsops::open_operator_file_read(
        path,
        if args.native.follow {
            crate::proto::OperatorSymlinkPolicy::FollowAll
        } else {
            crate::proto::OperatorSymlinkPolicy::Refuse
        },
    )
    .with_context(named)?;
    let regular = file.metadata().with_context(named)?.is_file();
    let input = std::io::BufReader::new(file);
    if regular {
        read_twice(input, window(), server_copy, cancelled, send)
    } else {
        read_once(input, window(), server_copy, cancelled, send)
    }
}

/// The storage services' first answers about a copy's objects.
///
/// A copy that lists its source learns from the listing that the source
/// accepts its credentials. One that reads a mapping sends the source no
/// request before its first object, so a source that refuses the copy
/// altogether would otherwise refuse every entry of the mapping in turn.
/// The copy stops once [`REFUSALS`] objects have been refused that way and
/// none has been copied or found unchanged.
#[derive(Default)]
pub(super) struct Refusals {
    accepted: AtomicBool,
    refused: AtomicUsize,
}

impl Refusals {
    /// Count the outcome of one object, which has been reported.
    pub(super) fn answered(&self, result: &Result<Outcome>) -> Result<()> {
        match result {
            Ok(_) => self.accepted.store(true, Relaxed),
            Err(error) if refused(error) && !self.accepted.load(Relaxed) => {
                if self.refused.fetch_add(1, Relaxed) + 1 >= REFUSALS {
                    bail!("storage refused the credentials, region or bucket for each of the first {REFUSALS} objects the copy tried and none was copied, so the copy stopped without trying the rest of the mapping");
                }
            }
            Err(_) => {}
        }
        Ok(())
    }
}

/// Whether a storage service refused a request as it refuses every request
/// of the copy: a bucket in another region, or a GET answered with a code
/// for credentials it does not accept or a bucket it does not have.
///
/// A plain HTTP 403 or `AccessDenied` is not one: a service answers so for
/// one object too, for a key its policy or encryption key denies, and for
/// a missing key when the caller may not list the bucket. The objects
/// after such a key may well be readable.
fn refused(error: &anyhow::Error) -> bool {
    use aws_sdk_s3::error::ProvideErrorMetadata;
    const CODES: [&str; 8] = [
        "AuthorizationHeaderMalformed",
        "ExpiredToken",
        "InvalidAccessKeyId",
        "InvalidToken",
        "NoSuchBucket",
        "PermanentRedirect",
        "SignatureDoesNotMatch",
        "TokenRefreshRequired",
    ];
    error
        .downcast_ref::<client::RequestFailure>()
        .is_some_and(client::RequestFailure::region_mismatch)
        || error.chain().any(|cause| {
            cause
                .downcast_ref::<aws_sdk_s3::operation::get_object::GetObjectError>()
                .and_then(|error| error.code())
                .is_some_and(|code| CODES.contains(&code))
        })
}

/// A mapping entry, with what is known of its source.
enum Resolved {
    Total(u64),
    End,
    Object(Box<Entry>),
    /// The entry fails by itself, like an object that could not be copied.
    Failed {
        key: String,
        path: String,
        kind: ObjectKind,
        expected_hash: Option<Digest>,
        /// Whether a failed type check rules out resuming the old file upload.
        discard_upload: bool,
        /// The metadata the entry sets, for its record.
        metadata: Option<crate::mapping::Metadata>,
        error: anyhow::Error,
    },
}

/// A source object on its way to becoming a job.
struct Entry {
    key: String,
    /// The destination path.
    path: String,
    size: u64,
    kind: ObjectKind,
    /// Whether the object is a directory marker.
    directory: bool,
    /// S3's modification time, when the mapping gives it.
    service_time: Option<(i64, u32)>,
    expected_hash: Option<Digest>,
    metadata: Option<crate::mapping::Metadata>,
    /// What a HEAD said of the object. `None` for one planned from its
    /// entry's `size`.
    source: Option<Box<(Object, HeadObjectOutput)>>,
}

/// The destinations of the last [`WINDOW`] entries planned: what a later
/// entry may collide with.
struct Recent {
    /// [`WINDOW`].
    window: usize,
    /// Each entry's destination path, in order.
    order: VecDeque<String>,
    claims: BTreeMap<String, bool>,
}

impl Recent {
    fn new(window: usize) -> Self {
        Self {
            window,
            order: VecDeque::new(),
            claims: BTreeMap::new(),
        }
    }

    /// Claim `path`, as `local::claim` does over a whole plan.
    fn claim(&mut self, path: &str, directory: bool) -> Result<()> {
        local::claim(&mut self.claims, path, directory)?;
        self.order.push_back(path.to_owned());
        if self.order.len() > self.window {
            let left = self.order.pop_front().unwrap();
            self.claims.remove(&left);
        }
        Ok(())
    }
}

/// Whether no key under the path `source` can be a key under the path
/// `destination`: both are named, and neither is the other or lies in it.
fn apart(source: &str, destination: &str) -> bool {
    !source.is_empty()
        && !destination.is_empty()
        && source != destination
        && !lies_beneath(source, destination)
        && !lies_beneath(destination, source)
}

impl Engine {
    /// Whether this copy between buckets takes its jobs from a mapping as
    /// it reads it.
    ///
    /// The others list everything first: a copy another machine signs for
    /// prepares every request before any is sent; a move's removal needs
    /// the whole plan; the path entries of a stream mapping share their
    /// destination with its streams; `--s3-directory-markers=empty` needs
    /// every entry to tell which directories are empty; a copy that must
    /// create its destination cannot be run again after a mapping that
    /// turned out invalid part way; and a directory bucket's destination
    /// listing is complete or nothing.
    ///
    /// So does a copy within one bucket whose source and destination paths
    /// are not [`apart`]: there one entry may write a key that another
    /// reads, which only a check of the whole mapping is sure to find
    /// before the first of them is copied.
    fn maps(&self) -> bool {
        // Debug builds let the S3 suite run one copy through both plans.
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_S3_LIST_FIRST").is_some_and(|v| v == "1") {
            return false;
        }
        let args = &self.args;
        let destination = self.options.bucket.as_str();
        args.mapping.input.is_some()
            && args.mapping.parsed.is_none()
            && args.streams.mapping_fd.is_none()
            && self.authorization.is_none()
            && !args.copy_policy.moving
            && !args.delete
            && !args.copy_policy.prune_before
            && self.options.source_version.is_none()
            && self.options.extra_destination_paths.is_empty()
            && args.native.target_existence != Existence::New
            && self.options.directory_markers != super::super::super::DirectoryMarkers::Empty
            && listing::lists_in_key_order(destination)
            && !destination.ends_with("--xa-s3")
            && (!self.same_bucket()
                // A path that cannot be a key is the plan's to report.
                || self
                    .mapping_roots()
                    .is_ok_and(|(base, target)| {
                        let spelling = self.spelling;
                        apart(&spelling.of(&base), &spelling.of(&target))
                    }))
    }

    /// Whether the copy reads and writes one bucket of one service. Two
    /// prefixes can name one bucket: the clients know the endpoints they
    /// actually reach.
    fn same_bucket(&self) -> bool {
        self.options.route.source_bucket() == Some(self.options.bucket.as_str())
            && self.same_storage_service()
    }

    /// The path every source key of a mapping lies under, and the path
    /// every destination key lies under.
    fn mapping_roots(&self) -> Result<(String, String)> {
        let base = local::key_path(
            self.args
                .native
                .source_root
                .as_deref()
                .or(self.args.native.source_cwd.as_deref())
                .unwrap_or(b"."),
        )?;
        let target = local::key_path(&self.args.native.locations.last().unwrap().path)?;
        Ok((base, target))
    }

    /// Copy between buckets the objects a mapping names, planning as the
    /// mapping is read. False when this copy lists everything first
    /// instead, having done nothing here.
    pub(in crate::s3::transfer) async fn map_copy(self: &Arc<Self>) -> Result<bool> {
        if !self.maps() {
            return Ok(false);
        }
        // The S3 suite confirms through this which copies plan this way.
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_S3_REPORT_PLAN").is_some_and(|v| v == "1") {
            crate::output::diagnostic!("syq: test hook: copy plans as it reads its mapping");
        }
        let (base, target) = self.mapping_roots()?;
        let entries = self.mapping_entries()?;
        let (sender, receiver) = mpsc::channel(QUEUE);
        let started = Arc::new(Started {
            mapping_failed: self
                .args
                .storage
                .source_authorization
                .as_ref()
                .and_then(|a| a.mapping_failure()),
            ..Started::default()
        });
        let mut planner = Planner::new(self.clone(), sender, target.clone())?;
        planner.lookup.unordered_jobs(started.clone());
        let mut mapping = Mapping {
            engine: self.clone(),
            base,
            target,
            recent: Recent::new(window()),
            total: None,
            read: 0,
            placed: false,
            held: None,
        };
        let planned = async {
            let plan = mapping.plan(&mut planner, entries);
            let result = match started.mapping_failed.clone() {
                Some(mut failed) => tokio::select! {
                    biased;
                    Ok(_) = failed.wait_for(|failed| *failed) => Err(anyhow::anyhow!("could not read the mapping on the initiating machine")),
                    result = plan => result,
                },
                None => plan.await,
            };
            // After a failed plan, the jobs still queued do not begin.
            let begun = result.is_err() && started.close();
            // Closing the queue lets the workers finish.
            drop(planner.sender.take());
            Ok::<_, anyhow::Error>((result, begun))
        };
        let copied = self.stream_jobs(
            receiver,
            started.clone(),
            None,
            Some(Arc::new(Refusals::default())),
        );
        // Workers that stop with an error end the plan too, which may be
        // waiting for a mapping that is still being written.
        let ((planned, begun), ()) = tokio::try_join!(planned, copied)?;
        if let Err(error) = planned {
            if begun && !self.cancelled.load(Relaxed) {
                bail!("{error:#}; the copy had begun: the objects already copied stay, and the others were not copied");
            }
            return Err(error);
        }
        self.progress.scan_done.store(true, Relaxed);
        self.progress.finish_transfer();
        Ok(true)
    }

    fn mapping_entries(&self) -> Result<mpsc::Receiver<Result<Read>>> {
        // The mapping is read on a thread of its own, which the runtime
        // does not wait for: a read of standard input cannot be stopped.
        let (lines, entries) = mpsc::channel(READ_AHEAD);
        let (args, cancelled) = (self.args.clone(), self.cancelled.clone());
        let awaited = self.awaits_mapping.clone();
        std::thread::Builder::new()
            .name("syq-mapping".into())
            .spawn(move || {
                // Whoever writes the mapping may take any time for the next line. But it is
                // the copy's turn while that has all it takes ahead, and it awaits no more
                // once it is cancelled.
                let waits = |on| {
                    let waits = &mut *awaited.lock().unwrap();
                    *waits =
                        (on && !cancelled.load(Relaxed)).then(crate::s3::stall::waits_on_purpose);
                };
                waits(true);
                let send = |read| {
                    waits(false);
                    let sent = lines.blocking_send(Ok(read));
                    waits(true);
                    sent.map_err(|_| anyhow::anyhow!("S3 copy cancelled"))
                };
                // The plan takes a mapping that just stops for one that
                // was cut short, never for one that ended.
                let ended = read(&args, &cancelled, send).map(|()| Read::End);
                waits(false);
                let _ = lines.blocking_send(ended);
            })
            .context("start the mapping reader")?;
        Ok(entries)
    }

    /// The whole-plan modes still have to stop promptly on cancellation
    /// while the machine that started the copy waits for an input pipe.
    pub(in crate::s3::transfer) async fn whole_remote_mapping(
        &self,
    ) -> Result<Arc<crate::mapping::ParsedManifest>> {
        let mut records = self.mapping_entries()?;
        let mut entries = Vec::new();
        loop {
            match self
                .next_entry(&mut records)
                .await
                .context("storage mapping stopped early")??
            {
                Read::Entry(line, entry) => entries.push((line, *entry)),
                Read::Total(_) => {}
                Read::End => break,
            }
        }
        tokio::task::spawn_blocking(move || {
            crate::mapping::parsed_manifest(Vec::new(), entries, None).map(Arc::new)
        })
        .await?
    }

    /// The next entry the reader hands over, unless the copy is cancelled
    /// first: the reader may wait long for a mapping's next line.
    async fn next_entry(&self, entries: &mut mpsc::Receiver<Result<Read>>) -> Option<Result<Read>> {
        let cancelled = self.cancel_wake.notified();
        tokio::pin!(cancelled);
        // Register before checking the flag so a concurrent signal cannot be lost.
        cancelled.as_mut().enable();
        if let Err(error) = self.check_cancelled() {
            return Some(Err(error));
        }
        tokio::select! {
            read = entries.recv() => read,
            () = &mut cancelled => Some(Err(anyhow::anyhow!("S3 copy cancelled"))),
        }
    }

    /// Learn what an entry's source is: from the entry itself when it gives
    /// the object's size and no kind to check, and otherwise from a lookup.
    fn resolve(
        self: Arc<Self>,
        (base, target): &(String, String),
        read: Result<Read>,
    ) -> Result<Either<Resolved, impl Future<Output = Result<Resolved>> + Send + 'static>> {
        let (line, entry) = match read? {
            Read::Total(total) => return Ok(Either::Left(Resolved::Total(total))),
            Read::End => return Ok(Either::Left(Resolved::End)),
            Read::Entry(line, entry) => (line, *entry),
        };
        self.check_cancelled()?;
        let key = local::join(base, &local::key_path(&entry.src)?);
        let path = local::join(target, &local::key_path(&entry.dst)?);
        // A filter that asks for S3's time needs it: an entry without it
        // would read as an object that has none.
        let timed = entry.s3_last_modified.is_some()
            || !self.args.selection.expressions.uses_source_s3_time();
        if let (Some(size), None, true) = (entry.size, entry.kind, timed) {
            return Ok(Either::Left(Resolved::Object(Box::new(Entry {
                key,
                path,
                size,
                kind: ObjectKind::File,
                directory: false,
                service_time: entry.s3_last_modified.map(|seconds| (seconds, 0)),
                expected_hash: entry.expected_hash,
                metadata: entry.metadata,
                source: None,
            }))));
        }
        Ok(Either::Right(self.look_up(line, entry, key, path)))
    }

    /// Learn what an entry's source is from a HEAD, of the key or of the
    /// directory marker of that name.
    async fn look_up(
        self: Arc<Self>,
        line: u64,
        entry: ManifestEntry,
        key: String,
        path: String,
    ) -> Result<Resolved> {
        self.check_cancelled()?;
        let declared = entry
            .kind
            .and_then(|kind| kind.label().parse::<ObjectKind>().ok());
        let failed = |error: anyhow::Error, discard_upload| {
            Ok(Resolved::Failed {
                kind: declared.unwrap_or(ObjectKind::File),
                expected_hash: entry.expected_hash.clone(),
                discard_upload,
                metadata: entry.metadata,
                error,
                key: key.clone(),
                path: path.clone(),
            })
        };
        let is_denied = |error: &anyhow::Error| {
            !self.cancelled.load(Relaxed)
                && !refused(error)
                && error
                    .downcast_ref::<client::RequestFailure>()
                    .is_some_and(client::RequestFailure::denied)
        };
        let mut source = match self.source_head(&key, false).await {
            Ok(source) => source,
            Err(error) if is_denied(&error) => {
                return failed(error.context(format!("--mapping line {line}")), false);
            }
            Err(error) => return Err(error),
        };
        if source.is_none() {
            source = match self.source_head(&format!("{key}/"), false).await {
                Ok(source) => source,
                Err(error) if is_denied(&error) => {
                    return failed(error.context(format!("--mapping line {line}")), false);
                }
                Err(error) => return Err(error),
            };
        }
        let Some((object, head)) = source else {
            return failed(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("--mapping line {line}: S3 mapping source object or directory marker is missing"),
            ).into(), false);
        };
        if let Err(error) = check_expected_kind(entry.expected_hash.as_ref(), object.kind()) {
            return failed(error.context(format!("--mapping line {line}")), true);
        }
        // A kind S3 does not store, such as `special`, matches no object.
        if entry.kind.is_some() && declared != Some(object.kind()) {
            return failed(
                crate::transfer::CopyProblem::Conflict(format!(
                    "--mapping line {line}: S3 source type does not match mapping"
                ))
                .into(),
                self.options.route.is_relay()
                    && declared == Some(ObjectKind::File)
                    && object.kind() == ObjectKind::Dir,
            );
        }
        Ok(Resolved::Object(Box::new(Entry {
            path,
            size: object.size,
            kind: object.kind(),
            directory: client::is_directory_marker(&object.key, object.size),
            service_time: None,
            expected_hash: entry.expected_hash,
            metadata: entry.metadata,
            key: object.key.clone(),
            source: Some(Box::new((object, head))),
        })))
    }
}

/// The plan of a copy that reads a mapping.
struct Mapping {
    engine: Arc<Engine>,
    /// What every source key lies under.
    base: String,
    /// The destination, under which every job's path lies.
    target: String,
    recent: Recent,
    /// The entries the mapping holds, where the reader has said.
    total: Option<u64>,
    /// Entries taken from the reader.
    read: u64,
    /// Whether the destination's existence has been checked.
    placed: bool,
    /// The jobs of a mapping of at most [`WINDOW`] entries, which wait
    /// until every entry is planned.
    held: Option<Vec<Download>>,
}

impl Mapping {
    async fn plan(
        &mut self,
        planner: &mut Planner,
        entries: mpsc::Receiver<Result<Read>>,
    ) -> Result<()> {
        let engine = self.engine.clone();
        let roots = (self.base.clone(), self.target.clone());
        let reads = stream::unfold(entries, |mut entries| {
            let engine = &engine;
            async move {
                engine
                    .next_entry(&mut entries)
                    .await
                    .map(|read| (read, entries))
            }
        });
        let resolved = crate::s3::admission::in_order(
            reads.map(|read| match engine.clone().resolve(&roots, read) {
                Ok(Either::Left(known)) => Either::Left(Ok(known)),
                Ok(Either::Right(lookup)) => Either::Right(lookup),
                Err(error) => Either::Left(Err(error)),
            }),
            engine.source_requests().clone(),
            lookup_room(),
        );
        let mut resolved = std::pin::pin!(resolved);
        let mut ended = false;
        // A small mapping must finish planning before it changes anything,
        // including the parts the destination holds from an earlier run.
        let mut discard = Vec::new();
        while let Some(resolved) = resolved.next().await {
            let resolved = resolved?;
            // The reader has checked what it could before its first word.
            self.place().await?;
            match resolved {
                Resolved::Total(total) => {
                    self.total = Some(total);
                    // The reader says how many entries there are before
                    // it hands over the first.
                    if total <= window() as u64 {
                        self.held = Some(Vec::new());
                    }
                }
                Resolved::End => ended = true,
                Resolved::Failed {
                    key,
                    path,
                    kind,
                    expected_hash,
                    discard_upload,
                    metadata,
                    error,
                } => {
                    self.read += 1;
                    let failed = Err(error);
                    engine.settle_mapped(
                        key.as_bytes(),
                        &path,
                        kind,
                        &failed,
                        expected_hash.as_ref(),
                        metadata.as_ref(),
                    );
                    if discard_upload {
                        if self.held.is_some() {
                            discard.push((key, path));
                        } else {
                            engine.check_cancelled()?;
                            engine.forget_relay(&key, &path).await;
                        }
                    }
                }
                Resolved::Object(entry) => {
                    self.read += 1;
                    self.object(planner, *entry, &mut discard).await?;
                }
            }
        }
        anyhow::ensure!(ended, "--mapping: the mapping could not be read to its end");
        // Every entry of a small mapping is planned: its jobs may begin.
        if let Some(held) = self.held.take() {
            let count = held.len();
            for (index, job) in held.into_iter().enumerate() {
                planner
                    .send(job, None, None, Some(count - index - 1), None)
                    .await?;
            }
        }
        // Sending the first jobs can still fail if the destination
        // refuses a required listing. Leave saved parts alone then.
        planner.begin_lookup(0, true).await?;
        for (key, path) in discard {
            engine.check_cancelled()?;
            engine.forget_relay(&key, &path).await;
        }
        Ok(())
    }

    /// Check the destination's existence, once, as a plan made first does
    /// when its plan is made.
    async fn place(&mut self) -> Result<()> {
        if !std::mem::replace(&mut self.placed, true) {
            self.engine.check_upload_placement(Some(false)).await?;
        }
        Ok(())
    }

    /// A source object: decide whether it is copied, as `download_plan`
    /// does for a mapping's entry, and queue its job.
    async fn object(
        &mut self,
        planner: &mut Planner,
        entry: Entry,
        discard: &mut Vec<(String, String)>,
    ) -> Result<()> {
        let engine = self.engine.clone();
        let progress = &engine.progress;
        let Entry {
            key,
            path,
            size,
            kind,
            directory,
            service_time,
            expected_hash,
            metadata,
            source,
        } = entry;
        if selection::ignores_named(planner.matcher.as_ref(), &key, directory) {
            progress.paths_ignored.fetch_add(1, Relaxed);
            return Ok(());
        }
        selection::check_placement(&path, directory)?;
        self.recent.claim(&path, directory)?;
        let expressions = &engine.args.selection.expressions;
        let judged = selection::judge(
            expressions,
            &selection::Source {
                key: &key,
                size,
                directory,
                service_time: service_time.filter(|_| expressions.uses_source_s3_time()),
                read: source.as_ref().map(|source| &source.0),
            },
            selection::Named::Mapping { base: &self.base },
            &path,
            &self.target,
        )?;
        if directory {
            if let Some((file, path)) = engine.former_file_upload(&key, &path).await {
                if self.held.is_some() {
                    discard.push((file, path));
                } else {
                    engine.check_cancelled()?;
                    engine.forget_relay(&file, &path).await;
                }
            }
        }
        if judged.excluded() {
            progress.files_excluded.fetch_add(1, Relaxed);
            return Ok(());
        }
        let selection::Judged {
            expression_path,
            expression_destination_path,
            ..
        } = judged;
        if kind == ObjectKind::Dir
            && engine.options.directory_markers == super::super::super::DirectoryMarkers::None
        {
            return Ok(());
        }
        let declared_size = source.is_none();
        let job = Download {
            expression_path,
            expression_destination_path,
            kind,
            key,
            path,
            size,
            listed: None,
            mapping: (expected_hash.is_some() || metadata.is_some() || declared_size).then(|| {
                Box::new(DownloadMapping {
                    expected_hash,
                    metadata,
                    declared_size,
                })
            }),
            copy_source: source,
            source_object: None,
        };
        if let Some(held) = &mut self.held {
            held.push(job);
            return Ok(());
        }
        // Entries still to come, where the reader has counted them.
        let remaining = self
            .total
            .map(|total| usize::try_from(total.saturating_sub(self.read)).unwrap_or(usize::MAX));
        planner.send(job, None, None, remaining, None).await
    }
}

#[cfg(test)]
mod tests;
