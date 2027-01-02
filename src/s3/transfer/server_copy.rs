//! Same-service copies never read object bodies through the invoking machine.
use super::super::{
    annotations::{self, Annotations},
    authorization::Unsigned,
    condition::Condition,
    metadata_copy::{encode_tags, single_limit, Desired, Prepared},
    multipart::{Superseded, Unseen},
    rename::Rename,
};
use super::*;
use crate::cli::CopyCompare;
use aws_sdk_s3::{
    error::ProvideErrorMetadata as _,
    operation::{
        complete_multipart_upload::CompleteMultipartUploadError, head_object::HeadObjectOutput,
    },
    types::{ChecksumType, Tag, Tagging},
};
use std::sync::atomic::{AtomicBool, AtomicU64};

// Compare only fields whose meaning survives a copy. LastModified, encryption,
// version IDs and ETags are not user metadata.
fn same_metadata(a: &HeadObjectOutput, b: &HeadObjectOutput) -> bool {
    a.metadata()
        .into_iter()
        .flat_map(|m| m.iter())
        .collect::<BTreeMap<_, _>>()
        == b.metadata()
            .into_iter()
            .flat_map(|m| m.iter())
            .collect::<BTreeMap<_, _>>()
        && a.content_type() == b.content_type()
        && a.content_encoding() == b.content_encoding()
        && a.content_language() == b.content_language()
        && a.content_disposition() == b.content_disposition()
        && a.cache_control() == b.cache_control()
        && a.expires_string() == b.expires_string()
        && a.website_redirect_location() == b.website_redirect_location()
        && super::super::metadata_fields::storage_class(a)
            == super::super::metadata_fields::storage_class(b)
}

/// Whether both objects carry a syq hash of the same kind, which then
/// decides whether their contents match.
fn syq_hashes<'a>(
    source: &'a Object,
    old: &'a Object,
    compare: CopyCompare,
) -> Option<(&'a str, &'a str)> {
    let (a, b) = source.metadata.as_ref().zip(old.metadata.as_ref())?;
    (a.hash_algorithm == b.hash_algorithm
        && !matches!(compare, CopyCompare::Digest(alg) if alg != a.hash_algorithm))
    .then(|| a.hash.as_deref().zip(b.hash.as_deref()))
    .flatten()
}

/// Checksums the provider keeps for the whole object, rather than combined
/// from parts, that can decide whether contents match: SHA-256, then
/// CRC64NVME. A 64-bit CRC is long enough that unrelated contents do not
/// match by chance, and AWS now adds it to new objects by default, including
/// one copied in a single request from a multipart source, whose ETag never
/// matches. The 32-bit CRCs collide too easily, and SHA-1 is rarely
/// present; neither decides.
fn full_object_checksums(head: &HeadObjectOutput) -> [Option<&str>; 2] {
    if head.checksum_type() != Some(&ChecksumType::FullObject) {
        return [None, None];
    }
    [head.checksum_sha256(), head.checksum_crc64_nvme()]
}

/// Whether provider checksums could decide a comparison, so the HEADs must
/// ask for them.
fn checksums_could_decide(source: &Object, old: &Object, compare: CopyCompare) -> bool {
    source.kind() == ObjectKind::File
        && old.kind() == ObjectKind::File
        && source.size == old.size
        && matches!(
            compare,
            CopyCompare::Metadata | CopyCompare::Digest(HashAlgorithm::Sha256)
        )
        && syq_hashes(source, old, compare).is_none()
}

/// Whether an existing destination object holds the source's contents.
/// Syq's own whole-file hashes decide when both objects carry one of the same
/// kind. Otherwise the first full-object checksum the provider reports for
/// both, SHA-256 or else CRC64NVME, decides. Otherwise equal ETags count,
/// unless `etags` is false, and so does `quick_check`: matching stored size
/// and modification time.
fn same_contents(
    (source, source_head): (&Object, &HeadObjectOutput),
    (old, old_head): (&Object, &HeadObjectOutput),
    compare: CopyCompare,
    etags: bool,
    quick_check: bool,
) -> bool {
    if source.kind() != old.kind() || source.size != old.size {
        return false;
    }
    if source.kind() == ObjectKind::Dir
        || (source.kind() == ObjectKind::File && compare == CopyCompare::Size)
    {
        return true;
    }
    if let Some((a, b)) = syq_hashes(source, old, compare) {
        return a == b;
    }
    if let CopyCompare::Digest(algorithm) = compare {
        return algorithm == HashAlgorithm::Sha256
            && full_object_checksums(source_head)[0]
                .zip(full_object_checksums(old_head)[0])
                .is_some_and(|(a, b)| a == b);
    }
    let pairs = full_object_checksums(source_head)
        .into_iter()
        .zip(full_object_checksums(old_head));
    for pair in pairs {
        if let (Some(a), Some(b)) = pair {
            return a == b;
        }
    }
    (etags && source.etag == old.etag) || quick_check
}

fn match_basis(kind: ObjectKind, compare: CopyCompare) -> MatchBasis {
    match (kind, compare) {
        (ObjectKind::Dir, _) => MatchBasis::Directory,
        (ObjectKind::File, CopyCompare::Size) => MatchBasis::Size,
        (_, CopyCompare::Digest(_)) => MatchBasis::StoredHash,
        // The service may have supplied a digest, checksum, or ETag, or the
        // quick check may have sufficed.
        _ => MatchBasis::Object,
    }
}

pub(super) fn copy_destination_key(job: &Download) -> std::borrow::Cow<'_, str> {
    if client::is_directory_marker(&job.key, job.size) {
        format!("{}/", job.path).into()
    } else {
        job.path.as_str().into()
    }
}

// Prefix ranges include their trailing slash; exact marker objects are exact
// keys too. Ordered lookups avoid comparing every source with every target.
pub(super) fn check_overlap(sources: &[(String, bool)], targets: &[(String, bool)]) -> Result<()> {
    use std::collections::BTreeSet;
    let exact: BTreeSet<&str> = sources
        .iter()
        .filter(|(_, prefix)| !prefix)
        .map(|(key, _)| key.as_str())
        .collect();
    let prefixes: BTreeSet<&str> = sources
        .iter()
        .filter(|(_, prefix)| *prefix)
        .map(|(key, _)| key.as_str())
        .collect();
    for (key, prefix) in targets {
        let key = key.as_str();
        let inside_source = prefixes.contains("")
            || key
                .match_indices('/')
                .any(|(index, _)| prefixes.contains(&key[..=index]));
        let contains_source = *prefix
            && (exact
                .range(key..)
                .next()
                .is_some_and(|source| source.starts_with(key))
                || prefixes
                    .range(key..)
                    .next()
                    .is_some_and(|source| source.starts_with(key)));
        anyhow::ensure!(
            !(exact.contains(key) || inside_source || contains_source),
            "S3 source and destination paths overlap in the same bucket"
        );
    }
    Ok(())
}

/// Whether the service found something else at one of the names of a copy than that had seen.
pub(super) fn found_something_else(error: &anyhow::Error) -> bool {
    let failure = error.downcast_ref::<client::RequestFailure>();
    failure.is_some_and(client::RequestFailure::found_something_else)
}

/// Whether a copy failed because its source is not what a mapping's entry
/// said: of another size, or gone.
fn out_of_date(error: &anyhow::Error) -> bool {
    use aws_sdk_s3::operation::get_object::GetObjectError;
    error.chain().any(|cause| {
        cause.is::<Resized>()
            || cause.is::<Disappeared>()
            || cause
                .downcast_ref::<GetObjectError>()
                .is_some_and(GetObjectError::is_no_such_key)
    })
}

/// What a move knows before it has the service rename anything.
#[derive(Default)]
pub(super) struct Renames {
    /// All sources, as the removal knows them (`native_rm::object_key`).
    found: std::sync::Mutex<Vec<crate::native_rm::EntryKey>>,
    /// The keys that go to more than one place, and so have to be copied.
    repeated: OnceLock<HashSet<String>>,
}
impl Renames {
    pub(super) fn found(&self, keys: Vec<crate::native_rm::EntryKey>) {
        *self.found.lock().unwrap() = keys;
    }
}

enum CopyPreparation {
    Skipped(Outcome),
    Preview(Outcome),
    /// A copy of the source's contents.
    Ready(Box<Prepared>),
    /// A copy of the destination onto itself with the source's metadata.
    Metadata(Box<Prepared>),
    Tags {
        key: String,
        version: Option<String>,
        tags: Vec<Tag>,
        size: u64,
    },
    /// A copy between services, through this machine.
    Relay(Box<cross_copy::Relay>),
    /// Another key for the source, which the service gives it.
    Rename(Box<Rename>),
}

impl CopyPreparation {
    /// What the destination of a copy must be, if that matters.
    fn condition(&self) -> Option<&Condition> {
        match self {
            Self::Ready(copy) | Self::Metadata(copy) => copy.condition(),
            Self::Relay(relay) => relay.condition.as_ref(),
            _ => None,
        }
    }
}

/// Whether the service refuses to copy an object in parts, and not because of the object that is
/// or was there.
fn refuses_parts(error: &anyhow::Error) -> bool {
    let failure = error.downcast_ref::<client::RequestFailure>();
    !error.is::<Unseen>() && failure.is_some_and(client::RequestFailure::refuses_this_way)
}

/// Whether the service has not kept a part, or another one than it said, as after one that came
/// twice.
fn lacks_a_part(error: &anyhow::Error) -> bool {
    let error = error.downcast_ref::<CompleteMultipartUploadError>();
    error.is_some_and(|error| error.code() == Some("InvalidPart"))
}

/// What is known of copies in parts that one request could do.
#[derive(Default)]
pub(super) struct PartCopies {
    /// There are to be no more. The service has refused them, or syq may not see what they lose.
    stopped: AtomicBool,
    /// The service has no annotations.
    lose_nothing: AtomicBool,
    /// What to tell the user once an object has been copied in one request instead.
    note: std::sync::Mutex<Option<String>>,
    /// One for each part that may be in progress.
    turns: OnceLock<Arc<tokio::sync::Semaphore>>,
}

/// Of a larger object, a service that [`copies_parts_sooner`](super::super::Options) gets several
/// requests at the same time. One of this size takes about a second in a single request, and each
/// further request costs something.
fn whole_copy() -> u64 {
    // Tests copy no objects of this size.
    #[cfg(debug_assertions)]
    if let Ok(bytes) = std::env::var("SYQ_TEST_S3_WHOLE_COPY") {
        return bytes.parse().expect("bytes");
    }
    128 << 20
}

impl Engine {
    pub(super) fn copy_error(&self, error: anyhow::Error) -> anyhow::Error {
        if self.options.route.is_server_copy()
            && error
                .downcast_ref::<client::RequestFailure>()
                .is_some_and(|e| e.region_mismatch())
        {
            error.context(format!("S3-to-S3 source bucket {:?} and destination bucket {:?} are configured with region {}; --s3-region applies to both endpoints: use the reported region if both buckets are there; buckets in different regions are not supported by this route",
                self.options.route.source_bucket().unwrap(), self.options.bucket,
                self.client.config().region().map_or("unknown", |region| region.as_ref())))
        } else if self.judges() && !self.target_is_new() && found_something_else(&error) {
            error.context(CHANGED)
        } else {
            error
        }
    }

    pub(super) fn copy_request_limit(&self, size: u64) -> u64 {
        single_limit(&self.options, self.part_size(size))
    }

    /// With `checksums`, also ask for the provider's checksums, unless the
    /// service has shown it does not support that.
    pub(super) async fn copy_head(
        &self,
        bucket: &str,
        key: &str,
        checksums: bool,
    ) -> Result<Option<(Object, HeadObjectOutput)>> {
        let slot = self.tuning.requests.acquire().await;
        slot.run(client::copy_head_output(
            &self.client,
            bucket,
            key,
            checksums.then_some(&self.checksum_unsupported),
        ))
        .await?
        .map(|output| Ok((client::from_head(key, &output)?, output)))
        .transpose()
    }

    /// Read a source object, pinned to `--s3-version-id` when given. With
    /// `checksums`, also ask for the provider's checksums, like
    /// [`Self::copy_head`] in a server copy and like a download's comparison
    /// HEAD otherwise.
    pub(super) async fn source_head(
        &self,
        key: &str,
        checksums: bool,
    ) -> Result<Option<(Object, HeadObjectOutput)>> {
        self.source_head_within(self.source_requests(), key, checksums)
            .await
    }

    /// [`Self::source_head`] within the limit of `requests`.
    pub(super) async fn source_head_within(
        &self,
        requests: &Arc<crate::s3::tuning::Budget>,
        key: &str,
        checksums: bool,
    ) -> Result<Option<(Object, HeadObjectOutput)>> {
        let bucket = self
            .options
            .route
            .source_bucket()
            .unwrap_or(&self.options.bucket);
        let purpose = if self.options.route.is_server_copy() {
            client::HeadPurpose::ServerCopy
        } else {
            client::HeadPurpose::Comparison
        };
        let slot = requests.acquire().await;
        let head = client::version_head_output(
            self.source_client(),
            bucket,
            key,
            self.options.source_version.as_deref(),
            checksums.then_some(self.source_checksum_unsupported()),
            purpose,
        );
        let output = slot.run(head).await?;
        drop(slot);
        output
            .map(|mut output| {
                // MinIO omits the header for the literal null version; later
                // reads and signed requests still name the pinned version.
                if let Some(version) = &self.options.source_version {
                    output.version_id = Some(version.clone());
                }
                Ok((client::from_head(key, &output)?, output))
            })
            .transpose()
    }

    /// Explain a refused read of an archived source from its restore status.
    pub(super) async fn archive_error(&self, key: &str, error: anyhow::Error) -> anyhow::Error {
        let bucket = self
            .options
            .route
            .source_bucket()
            .unwrap_or(&self.options.bucket);
        client::archive_error(
            error,
            self.authorization.is_none().then_some(self.source_client()),
            bucket,
            key,
            self.options.source_version.as_deref(),
        )
        .await
    }

    pub(super) async fn server_copy(self: Arc<Self>) -> Result<()> {
        let copied = async {
            // A copy that plans as it reads its mapping has nothing more
            // to do.
            if self.map_copy().await? {
                return Ok(());
            }
            // Nor has one that plans as it lists, unless a store listed
            // keys out of byte order before it copied any.
            if let Some(streaming::Streamed::Done) = self.stream_copy().await? {
                return Ok(());
            }
            self.clone().server_copy_inner().await
        }
        .await;
        self.close_checkpoints();
        copied.map_err(|error| self.copy_error(error))
    }

    async fn server_copy_inner(self: Arc<Self>) -> Result<()> {
        let target = local::key_path(&self.args.native.locations.last().unwrap().path)?;
        self.compare_buckets()?;
        let (planned, larger) = self
            .plan_beside_copies(self.download_plan(&target, None, None))
            .await?;
        let DownloadPlan {
            jobs: mut plan,
            mut prune,
            single_object,
            discard_uploads,
            ..
        } = planned;
        let spelling = self.spelling;
        let files = plan.iter().filter(|job| job.kind != ObjectKind::Dir);
        spelling.tell_apart(files.map(|job| job.path.as_str()))?;
        prune.spell(spelling);
        self.check_upload_placement(single_object).await?;
        let mut copied = false;
        if self.destination_unordered.load(Relaxed)
            && !self.args.delete
            && !self.args.existing
            && !self.args.ignore_existing
        {
            // The streaming pass already saw this destination list out of
            // byte order. Probe once for listability and emptiness, then
            // let workers check keys with HEAD instead of walking in order.
            let known = self.upload_keys.get().is_some() || self.target_is_new();
            if plan.len() >= 2 && !known {
                self.probe_destination(&self.destination_prefixes()?[0])
                    .await?;
            }
        } else {
            if plan.len() >= 2 {
                self.discover_destination(&mut plan, &prune.scopes, copy_destination_key)
                    .await?;
            }
            copied = self.compare_plan(&plan).await?;
        }
        let places = self.copied_places(&plan, copied && !larger)?;
        let workers = self.object_workers(plan.iter().map(|p| p.size))?;
        self.progress.files_total.store(plan.len() as u64, Relaxed);
        self.progress
            .bytes_total
            .store(plan.iter().map(|p| p.size).sum(), Relaxed);
        self.progress.scan_done.store(true, Relaxed);
        if self.authorization.is_some() {
            let prepared = Arc::new(Mutex::new(Vec::with_capacity(plan.len())));
            let mut position = 0..;
            parallel(plan, workers, |mut job| {
                let listed = self.listed(position.next().unwrap(), &copy_destination_key(&job));
                let engine = self.clone();
                let prepared = prepared.clone();
                async move {
                    match engine.prepare_copy(&mut job, listed.await).await {
                        Ok(work) => prepared.lock().await.push((job, work)),
                        Err(error) => engine.settle_copy(&job, &Err(engine.copy_error(error))),
                    }
                    Ok(())
                }
            })
            .await?;
            let prepared = std::mem::take(&mut *prepared.lock().await);
            let finish = async {
                self.prepare_pruning(&prune).await?;
                self.finish_authorization().await?;
                if self.args.copy_policy.prune_before {
                    self.prune(std::mem::take(&mut prune), None).await?;
                }
                Ok::<_, anyhow::Error>(())
            }
            .await;
            if let Err(error) = finish {
                for (_, work) in &prepared {
                    if let CopyPreparation::Ready(work) | CopyPreparation::Metadata(work) = work {
                        self.abort_prepared_copy(work).await;
                    }
                }
                return Err(error);
            }
            let workers = self.object_workers(prepared.iter().map(|(job, _)| job.size))?;
            parallel(prepared, workers, |(mut job, work)| {
                let engine = self.clone();
                async move {
                    let result = engine
                        .execute_copy(&mut job, work)
                        .await
                        .map_err(|e| engine.copy_error(e));
                    engine.settle_copy(&job, &result);
                    Ok(())
                }
            })
            .await?;
        } else if self.renames_objects() {
            self.move_within_bucket(plan).await?;
        } else {
            if self.args.copy_policy.prune_before {
                self.prune(std::mem::take(&mut prune), None).await?;
            }
            for (key, path) in discard_uploads {
                self.check_cancelled()?;
                self.forget_relay(&key, &path).await;
            }
            let mut position = 0..;
            parallel(plan, workers, |mut job| {
                let listed = self.listed(position.next().unwrap(), &copy_destination_key(&job));
                let engine = self.clone();
                async move {
                    // Checked after the wait, which can outlast a
                    // cancellation by one listing request.
                    let listed = listed.await;
                    engine.check_cancelled()?;
                    let result = engine
                        .copy_object(&mut job, listed)
                        .await
                        .map_err(|e| engine.copy_error(e));
                    engine.settle_copy(&job, &result);
                    Ok(())
                }
            })
            .await?;
        }
        self.progress.finish_transfer();
        if !self.args.copy_policy.prune_before {
            self.prune(prune, None).await?;
        }
        if let (Some(places), Some(seen)) = (places, self.seen.get()) {
            if self.progress.errors.load(Relaxed) == 0 {
                seen.found(&self.copies_prefix()?, Some(places));
            }
        }
        Ok(())
    }

    /// Whether this moves objects to other keys of their bucket, which the service does
    /// by itself. A header for what is written asks for something else than what is
    /// there, so that takes a copy.
    pub(super) fn renames_objects(&self) -> bool {
        let same_bucket = self.options.route.source_bucket() == Some(&self.options.bucket);
        self.args.copy_policy.renames
            && !self.args.dry_run
            && self.options.renames()
            && self.options.route.is_server_copy()
            && same_bucket
            && self.authorization.is_none()
            && self.args.storage.authorization.is_none()
            && self.options.headers_for("PUT", []).next().is_none()
    }

    /// Have the service rename what it can. It does so only once everything else has
    /// succeeded, so that what is found out before leaves all sources where they are.
    async fn move_within_bucket(self: &Arc<Self>, plan: Vec<Download>) -> Result<()> {
        let workers = self.object_workers(plan.iter().map(|job| job.size))?;
        let (mut keys, mut repeated) = (HashSet::new(), HashSet::new());
        for job in &plan {
            if !keys.insert(job.key.as_str()) {
                repeated.insert(job.key.clone());
            }
        }
        let _ = self.renames.repeated.set(repeated);
        let renames = Arc::new(Mutex::new(Vec::new()));
        let mut position = 0..;
        parallel(plan, workers, |mut job| {
            let listed = self.listed(position.next().unwrap(), &copy_destination_key(&job));
            let (engine, renames) = (self.clone(), renames.clone());
            async move {
                let listed = listed.await;
                engine.check_cancelled()?;
                let result = match engine.prepare_copy(&mut job, listed).await {
                    Ok(work @ CopyPreparation::Rename(_)) => {
                        renames.lock().await.push((job, work));
                        return Ok(());
                    }
                    Ok(work) => engine.execute_copy(&mut job, work).await,
                    Err(error) => Err(error),
                };
                engine.settle_copy(&job, &result.map_err(|error| engine.copy_error(error)));
                Ok(())
            }
        })
        .await?;
        let renames = std::mem::take(&mut *renames.lock().await);
        if self.progress.errors.load(Relaxed) != 0 {
            return Ok(());
        }
        self.check_cancelled()?;
        if let Some(writer) = self.progress.results_writer() {
            let renamed = renames.iter().map(|(job, _)| &job.key);
            let renamed: HashSet<_> = renamed.map(|k| crate::native_rm::object_key(k)).collect();
            let found = std::mem::take(&mut *self.renames.found.lock().unwrap());
            writer.emit_sources(found.into_iter().filter(|key| !renamed.contains(key)));
            let replaced = renames.iter().filter_map(|(job, work)| match work {
                CopyPreparation::Rename(rename) if rename.replaces.is_some() => Some(&*job.path),
                _ => None,
            });
            if !renames.is_empty() {
                writer.emit_renaming(replaced);
            }
        }
        // Each takes one small request, however large the object is.
        let workers = self.object_workers(renames.iter().map(|_| 0))?;
        parallel(renames, workers, |(mut job, work)| {
            let engine = self.clone();
            async move {
                engine.check_cancelled()?;
                let result = engine.execute_copy(&mut job, work).await;
                engine.settle_copy(&job, &result.map_err(|error| engine.copy_error(error)));
                Ok(())
            }
        })
        .await
    }

    pub(super) fn settle_copy(&self, job: &Download, result: &Result<Outcome>) {
        self.settle_mapped(
            job.key.as_bytes(),
            &job.path,
            job.kind,
            result,
            job.expected_hash(),
            job.metadata().as_ref(),
        );
    }

    /// A mapping's file may now be a directory marker under another key,
    /// or a symlink that cannot satisfy its expected hash. Neither can
    /// resume the old file's upload.
    async fn check_copy_kind(&self, job: &Download, source: &Object) -> Result<()> {
        let checked = check_expected_kind(job.expected_hash(), source.kind());
        if self.source.is_some()
            && job.declares_size()
            && (source.key != job.key || checked.is_err())
        {
            self.forget_relay(&job.key, &copy_destination_key(job))
                .await;
        }
        checked
    }

    async fn prepare_copy(
        self: &Arc<Self>,
        job: &mut Download,
        listed: Listed,
    ) -> Result<CopyPreparation> {
        let listed = self.or_absent(listed);
        let source_bucket = self.options.route.source_bucket().unwrap();
        let key = copy_destination_key(job).into_owned();
        local::key_path(key.trim_end_matches('/').as_bytes())?;
        anyhow::ensure!(key.len() <= 1024, "S3 key exceeds 1024 bytes");
        let relay = self.options.route.is_relay();
        if self.skips_listed(listed, &key) {
            return Ok(CopyPreparation::Skipped(Outcome::existence_skip(
                &self.args,
            )));
        }
        let copied = match listed {
            Listed::Copied(_) => true,
            Listed::Absent => false,
            Listed::Present(size) if size != job.size => false,
            _ => self.listed_copy(job, &key),
        };
        if copied && job.copy_source.is_none() && job.mapping.is_none() {
            self.progress.bytes_unchanged.fetch_add(job.size, Relaxed);
            let basis = match_basis(job.kind, self.args.copy_policy.compare);
            return Ok(CopyPreparation::Skipped(Outcome::Matched(basis)));
        }
        let judges = self.args.existing || self.args.ignore_existing;
        let listed = match listed {
            // These policies decide by what is there when they ask.
            Listed::Present(_) | Listed::Copied(_) if judges => Listed::Unknown,
            Listed::Copied(size) => Listed::Present(size),
            listed => listed,
        };
        // When the listing already decides the outcome, a copy between
        // services needs nothing from a HEAD: its first GET brings the
        // metadata to copy with it. The listing decides for a new object,
        // and for an existing one of another size that the policy replaces
        // whatever else it holds.
        let decided = match listed {
            Listed::Absent => true,
            Listed::Present(size) => {
                size != job.size
                    && !self.args.ignore_existing
                    && !self.args.update
                    && matches!(
                        self.args.copy_policy.if_exists,
                        None | Some(crate::cli::IfExists::Update)
                    )
            }
            Listed::Unknown | Listed::Copied(_) => false,
        };
        if relay
            && decided
            && job.copy_source.is_none()
            && !self.args.selection.expressions.active()
            && !self.args.storage.metadata.active()
            && job.metadata().is_none_or(|metadata| metadata.flags() == 0)
        {
            let absent = listed == Listed::Absent;
            if self.args.existing && absent {
                return Ok(CopyPreparation::Skipped(Outcome::existence_skip(
                    &self.args,
                )));
            }
            if self.args.dry_run {
                self.progress.bytes_done.fetch_add(job.size, Relaxed);
                return Ok(CopyPreparation::Preview(Outcome::Copied(job.size)));
            }
            self.check_cancelled()?;
            let must_be_new = self.args.ignore_existing
                || self.args.native.target_existence == Existence::New
                || (self.args.protects_existing_contents() && absent);
            return Ok(CopyPreparation::Relay(Box::new(cross_copy::Relay {
                key,
                source_key: job.key.clone(),
                version: self.options.source_version.clone(),
                size: job.size,
                etag: None,
                head: None,
                // A policy that judges what is there has only skipped the HEAD if nothing is.
                condition: match must_be_new {
                    true => Some(Condition::New),
                    false => self.as_judged(None, job.size > self.part_size(job.size)),
                },
                lost: false,
                tags: None,
                mapped_size: job.declares_size(),
                expected_hash: job.expected_hash().cloned(),
            })));
        }
        // Provider checksums can matter only against an existing destination
        // of the same size that is not kept regardless.
        let compare = self.args.copy_policy.compare;
        let comparable = matches!(
            compare,
            CopyCompare::Metadata | CopyCompare::Digest(HashAlgorithm::Sha256)
        ) && !self.args.ignore_existing
            && match listed {
                Listed::Unknown => true,
                Listed::Absent => false,
                Listed::Present(size) | Listed::Copied(size) => size == job.size,
            };
        let destination = async {
            if listed == Listed::Absent {
                Ok(None)
            } else {
                self.copy_head(&self.options.bucket, &key, comparable).await
            }
        };
        let planned = job.copy_source.is_some();
        let source = async {
            match job.copy_source.take() {
                Some(source) => Ok(Some(*source)),
                None => self.source_head(&job.key, comparable).await,
            }
        };
        let (source, existing) = tokio::try_join!(source, destination)?;
        let (source, source_head) = source.ok_or(Disappeared)?;
        self.check_copy_kind(job, &source).await?;
        if self.args.selection.expressions.active() {
            let source_file = source.expression_file();
            if !self
                .args
                .selection
                .expressions
                .selects(&source_file, job.expression_path.as_bytes())?
                || !self.args.selection.expressions.permits(
                    &source_file,
                    job.expression_path.as_bytes(),
                    &existing
                        .as_ref()
                        .map(|(o, _)| o.expression_file())
                        .unwrap_or_default(),
                    job.expression_destination_path.as_bytes(),
                )?
            {
                return Ok(CopyPreparation::Skipped(Outcome::Skipped(
                    "filtered out by expression",
                )));
            }
        }

        let mut desired_head = source_head.clone();
        let explicit = job.metadata().unwrap_or_default();
        explicit.validate_kind(match source.kind() {
            ObjectKind::File => crate::proto::Kind::File,
            ObjectKind::Dir => crate::proto::Kind::Dir,
            ObjectKind::Symlink => crate::proto::Kind::Symlink,
        })?;
        if explicit.flags() != 0 {
            let mut metadata = source.metadata.clone().unwrap_or(Metadata {
                kind: source.kind(),
                mode: if source.kind() == ObjectKind::Dir {
                    0o777
                } else {
                    0o666
                },
                uid: unsafe { libc::geteuid() },
                gid: unsafe { libc::getegid() },
                mtime: source.mtime,
                nsec: 0,
                hash: None,
                hash_algorithm: HashAlgorithm::Blake3,
            });
            metadata.override_with(&explicit);
            desired_head
                .metadata
                .get_or_insert_with(Default::default)
                .extend(metadata.encode());
        }
        if source.size != job.size {
            let changed = "S3 source size changed after planning";
            anyhow::ensure!(job.declares_size(), changed);
            // The mapping's size is out of date: plan the copy again from
            // what this lookup found.
            job.copy_source = Some(Box::new((source, source_head)));
            return Err(Resized(changed.into()).into());
        }
        job.kind = source.kind();
        if (self.args.ignore_existing && existing.is_some())
            || (self.args.existing && existing.is_none())
        {
            return Ok(CopyPreparation::Skipped(Outcome::existence_skip(
                &self.args,
            )));
        }
        // The key of a directory's marker can also hold an object with contents.
        let conflicts = existing.as_ref().is_some_and(|(object, _)| {
            source.kind() != ObjectKind::Dir || object.kind() != ObjectKind::Dir
        });
        anyhow::ensure!(
            !conflicts || self.args.copy_policy.if_exists != Some(crate::cli::IfExists::Error),
            crate::transfer::CopyProblem::Conflict(format!(
                "destination already exists: {key} (--if-exists=error)"
            ))
        );
        let source_time = source
            .metadata
            .as_ref()
            .map_or((source.mtime, 0), |m| (m.mtime, m.nsec));
        let mut matching_contents = false;
        let mut selected_tags = None;
        let mut tags_differ = false;
        if let Some((old, old_head)) = &existing {
            let old_time = old
                .metadata
                .as_ref()
                .map_or((old.mtime, 0), |m| (m.mtime, m.nsec));
            if self.args.update && source.kind() != ObjectKind::Dir && old_time > source_time {
                return Ok(CopyPreparation::Skipped(Outcome::Skipped(
                    "destination is newer",
                )));
            }
            // A source looked up while planning, before its destination was
            // known, has no checksums. Ask for them only when they can change
            // the outcome. A lookup that fails, or finds the source changed,
            // decides nothing: compare without it.
            let rechecked = if planned
                && !self.checksum_unsupported.load(Relaxed)
                && checksums_could_decide(&source, old, compare)
                && full_object_checksums(old_head).iter().any(Option::is_some)
            {
                match self.source_head(&job.key, true).await {
                    Ok(Some((now, head))) if now.etag == source.etag && now.size == source.size => {
                        Some(head)
                    }
                    _ => None,
                }
            } else {
                None
            };
            matching_contents = same_contents(
                (&source, rechecked.as_ref().unwrap_or(&source_head)),
                (old, old_head),
                compare,
                // An ETag is the provider's tag for one object, which other
                // services need not derive from its contents alone; a move
                // deletes the source on the strength of the match. Two
                // services' ETags need not agree on the same contents.
                !self.args.copy_policy.moving && !relay,
                // A copy between services stores the source's time, or its
                // Last-Modified time, with the destination object.
                !self.args.checksum
                    && (source.metadata.is_some() || relay)
                    && old.metadata.is_some()
                    && source_time == old_time
                    && explicit.mtime.is_none(),
            );
            // A match can leave the destination bytes in place, even when
            // its metadata or tags change. Check those bytes first.
            let mut basis = match_basis(source.kind(), compare);
            if matching_contents && !self.args.dry_run && job.expected_hash().is_some() {
                match self.verify_expected_remote(old, job.expected_hash()).await {
                    Ok(()) => basis = MatchBasis::Hash,
                    // When replacement is forbidden, retain the reason the
                    // check failed, including whether the read can be retried.
                    Err(error) if self.args.protects_existing_contents() => return Err(error),
                    Err(_) => matching_contents = false,
                }
            }
            anyhow::ensure!(
                !conflicts
                    || matching_contents
                    || !self.args.protects_existing_contents(),
                crate::transfer::CopyProblem::Conflict(format!("cannot establish matching destination contents: {key} (--if-exists=error-if-different)"))
            );
            if matching_contents {
                desired_head = old_head.clone();
                let flags = self.args.matching_meta_flags() | explicit.apply_flags();
                if flags != 0 {
                    let mut metadata = old.metadata.clone().unwrap_or(Metadata {
                        kind: old.kind(),
                        mode: if old.kind() == ObjectKind::Dir {
                            0o777
                        } else {
                            0o666
                        },
                        uid: unsafe { libc::geteuid() },
                        gid: unsafe { libc::getegid() },
                        mtime: old_time.0,
                        nsec: old_time.1,
                        hash: None,
                        hash_algorithm: HashAlgorithm::Blake3,
                    });
                    if let Some(src) = &source.metadata {
                        if self.args.perms {
                            metadata.mode = src.mode;
                        }
                        if self.args.owner {
                            metadata.uid = src.uid;
                        }
                        if self.args.group {
                            metadata.gid = src.gid;
                        }
                    }
                    if self.args.copy_policy.copy_mtime_metadata {
                        metadata.mtime = source_time.0;
                        metadata.nsec = source_time.1;
                    }
                    metadata.override_with(&explicit);
                    desired_head
                        .metadata
                        .get_or_insert_with(Default::default)
                        .extend(metadata.encode());
                }
                self.args
                    .storage
                    .metadata
                    .apply(&source_head, &mut desired_head)?;
                // The command's storage class replaces the copied one in every
                // request, so expect it, or each run would rewrite the object.
                if self.args.storage.metadata.storage_class {
                    let added = |name: &str| {
                        let headers = self.options.headers_for("PUT", []);
                        headers.filter(|header| header.0 == name).last()
                    };
                    // As in `google::own_form`.
                    let own = self
                        .options
                        .is_google()
                        .then(|| added("x-goog-storage-class"));
                    let added = own.flatten().or_else(|| added("x-amz-storage-class"));
                    if let Some(super::super::Header(_, class)) = added {
                        desired_head.storage_class = Some(class.as_str().into());
                    }
                }
                if self.args.storage.metadata.tags {
                    let (source_tags, destination_tags) = tokio::try_join!(
                        self.selected_tags(source_bucket, &source.key, &source_head, false),
                        self.selected_tags(&self.options.bucket, &key, old_head, true),
                    )?;
                    tags_differ = source_tags != destination_tags;
                    selected_tags = Some(source_tags);
                }
                if same_metadata(&desired_head, old_head) && !tags_differ {
                    self.progress
                        .bytes_unchanged
                        .fetch_add(source.size, Relaxed);
                    return Ok(CopyPreparation::Skipped(Outcome::Matched(basis)));
                }
            }
        }
        if self.args.dry_run {
            self.progress.bytes_done.fetch_add(source.size, Relaxed);
            return Ok(CopyPreparation::Preview(if matching_contents {
                Outcome::Metadata(Some(source.size))
            } else {
                Outcome::Copied(source.size)
            }));
        }
        // Everything from here changes the destination.
        self.check_cancelled()?;
        if matching_contents {
            let old_head = &existing.as_ref().unwrap().1;
            if same_metadata(&desired_head, old_head) {
                // Upload approvals allow changing the current object, not
                // metadata on an arbitrary historical version.
                let version =
                    if self.authorization.is_some() || self.args.storage.authorization.is_some() {
                        None
                    } else {
                        old_head.version_id().map(str::to_owned)
                    };
                let mut request = Unsigned::new("PUT", &key).query("tagging", "");
                if let Some(version) = &version {
                    request = request.query("versionId", version);
                }
                self.authorize_requests(vec![request]).await?;
                return Ok(CopyPreparation::Tags {
                    key,
                    version,
                    tags: selected_tags.unwrap(),
                    size: source.size,
                });
            }
            let desired = desired_head.clone();
            let slot = self.tuning.requests.acquire().await;
            let update = Prepared::prepare_selected(
                &self.client,
                &self.options,
                &key,
                old_head,
                Desired {
                    head: desired_head,
                    // Backblaze B2 refuses a header for tags, even an empty
                    // one. No object there has any.
                    tags: selected_tags.filter(|_| !self.options.is_backblaze()),
                },
                self.part_size(source.size),
                self.copy_request_limit(source.size),
            );
            let mut update = slot.run(update).await?;
            drop(slot);
            self.look_for(&mut update, &desired);
            if let Err(error) = self.authorize_requests(update.requests()).await {
                self.abort_prepared_copy(&update).await;
                return Err(error);
            }
            return Ok(CopyPreparation::Metadata(Box::new(update)));
        }
        let must_be_new = self.args.ignore_existing
            || self.args.native.target_existence == Existence::New
            || (self.args.protects_existing_contents() && existing.is_none());
        let in_parts = match relay {
            true => source.size > self.part_size(source.size),
            false => source.size > self.copy_request_limit(source.size),
        };
        let condition = match must_be_new {
            true => Some(Condition::New),
            false => self.as_judged(existing.as_ref().map(|(_, head)| head), in_parts),
        };
        // A marker that is moved this way would leave what someone puts into the
        // directory meanwhile without it. Of an object with old versions, it is not
        // known what becomes of those.
        let repeated = self.renames.repeated.get();
        if repeated.is_some_and(|repeated| !repeated.contains(&source.key))
            && source.kind() != ObjectKind::Dir
            && source.version.is_none()
            && explicit.flags() == 0
        {
            return Ok(CopyPreparation::Rename(Box::new(Rename {
                source: source.key.clone(),
                key,
                etag: source.etag.clone(),
                size: source.size,
                must_be_new,
                replaces: existing.map(|(old, _)| old.etag),
            })));
        }
        // Native COPY preserves even metadata omitted from HEAD. Only reject
        // an incomplete set when this request must reconstruct that metadata.
        if self.args.storage.metadata.user_metadata
            && (explicit.flags() != 0
                || relay
                || source.size > self.copy_request_limit(source.size))
        {
            anyhow::ensure!(source_head.missing_meta().unwrap_or(0) == 0,
                "cannot copy user metadata: the service omitted source metadata (x-amz-missing-meta)");
        }
        if relay {
            let tags = if self.args.storage.metadata.tags {
                let tags = match selected_tags {
                    Some(tags) => tags,
                    None => {
                        self.selected_tags(source_bucket, &source.key, &source_head, false)
                            .await?
                    }
                };
                Some(encode_tags(&tags))
            } else {
                None
            };
            return Ok(CopyPreparation::Relay(Box::new(cross_copy::Relay {
                key,
                source_key: source.key.clone(),
                version: source.version.clone(),
                size: source.size,
                etag: Some(source.etag.clone()),
                head: Some(desired_head),
                condition,
                lost: false,
                tags,
                mapped_size: false,
                expected_hash: job.expected_hash().cloned(),
            })));
        }
        let (request, headers) = self.copy_request(
            &key,
            &source,
            &desired_head,
            explicit.flags() != 0 || matching_contents,
            condition.as_ref(),
        );
        let mut copy = Prepared::new(request, source.size, condition);
        if copy.needs_version(&self.options) {
            let slot = self.tuning.requests.acquire().await;
            self.check_cancelled()?;
            let source = (source_bucket, source.key.as_str());
            slot.run(copy.name_version(&self.client, source)).await?;
        }
        if source.size > self.copy_request_limit(source.size) {
            if self.options.is_cloudflare() {
                // It keeps to the ETag that each part names, but doesn't say so.
                copy.check_last(source_bucket, &source, &self.options.bucket);
            }
            if self.options.is_tigris() {
                // It is not known whether that keeps to a version in the copy of a part.
                anyhow::ensure!(
                    self.options.source_version.is_none(),
                    "--s3-version-id: syq can't be sure that Tigris copies this version of an object that is too large for one request; download it, and upload it from there"
                );
                copy.check_last(source_bucket, &source, &self.options.bucket);
            }
            let selected_tags = if self.args.storage.metadata.tags {
                Some(
                    self.selected_tags(source_bucket, &source.key, &source_head, false)
                        .await?,
                )
            } else {
                None
            };
            let slot = self.tuning.requests.acquire().await;
            self.check_cancelled()?;
            slot.run(copy.start_multipart(
                &self.client,
                &self.options.bucket,
                self.part_size(source.size),
                headers,
                self.source_tagging(&source, &desired_head, selected_tags.as_deref()),
            ))
            .await?;
        } else if self.copies_sooner_in_parts(&source, &source_head) {
            self.divide_copy(&mut copy, &source, &source_head, &desired_head, headers)
                .await?;
        }
        self.look_for(&mut copy, &desired_head);
        if self.authorization.is_some() {
            if let Err(error) = self.authorize_requests(copy.requests()).await {
                self.abort_prepared_copy(&copy).await;
                return Err(error);
            }
        }
        Ok(CopyPreparation::Ready(Box::new(copy)))
    }

    /// Whether the service copies an object sooner in parts, though one request would do.
    fn copies_sooner_in_parts(&self, source: &Object, head: &HeadObjectOutput) -> bool {
        // That is for the source, and only the request that begins an upload would have it.
        let mut headers = self.options.headers_for("PUT", []);
        let of_source = |header: &super::super::Header| header.0.starts_with("x-amz-source-");
        self.options.copies_parts_sooner()
            && self.options.automatic_part_size
            && !self.part_copies.stopped.load(Relaxed)
            && !headers.any(of_source)
            // Another machine has signed for one or the other.
            && self.authorization.is_none()
            && source.size > whole_copy()
            && self.part_workers().min(self.tuning.request_capacity()) > 1
            // A single request gives the copy a SHA-256 of its contents if the source has one.
            && self.args.copy_policy.compare != CopyCompare::Digest(HashAlgorithm::Sha256)
            // Only a single request can copy a certain version at Tigris, or what HEAD leaves out.
            && !(self.options.is_tigris() && self.options.source_version.is_some())
            && head.missing_meta().unwrap_or(0) == 0
            // The copy gets another ETag. Without a stored time, later copies couldn't tell
            // that it has the same contents, and would copy it each time.
            && source.metadata.is_some()
    }

    /// Begin to copy an object in parts, though one request would do. That still does if this
    /// fails.
    async fn divide_copy(
        &self,
        copy: &mut Prepared,
        source: &Object,
        source_head: &HeadObjectOutput,
        desired_head: &HeadObjectOutput,
        headers: BTreeMap<String, String>,
    ) -> Result<()> {
        // Twice as many parts as requests keep all of those busy. With more, all objects would take
        // longer to complete, and an end of syq would leave more parts behind.
        let most = self.tuning.request_capacity().max(fast::PARTS_IN_PROGRESS) * 2;
        let turns = self
            .part_copies
            .turns
            .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(most)));
        let part_size = self.part_size(source.size);
        let parts = source
            .size
            .div_ceil(part_size)
            .min(fast::PARTS_IN_PROGRESS as u64);
        let turn = turns.clone().acquire_many_owned(parts as u32);
        let turn = self.unless_cancelled(turn).await??;
        if self.part_copies.stopped.load(Relaxed) || self.may_have_annotations(source).await? {
            return Ok(());
        }
        let bucket = self.options.route.source_bucket().unwrap();
        let begun = async {
            let tags = match self.args.storage.metadata.tags {
                true => Some(
                    self.selected_tags(bucket, &source.key, source_head, false)
                        .await?,
                ),
                false => None,
            };
            let tagging = self.source_tagging(source, desired_head, tags.as_deref());
            let slot = self.tuning.requests.acquire().await;
            self.check_cancelled()?;
            let (client, to) = (&self.client, &self.options.bucket);
            slot.run(copy.start_multipart(client, to, part_size, headers, tagging))
                .await
        };
        if begun.await.is_err() {
            return self.check_cancelled();
        }
        // If the user has cancelled meanwhile, the copy still has to abort the upload.
        copy.turn = Some(Arc::new(turn));
        // Tigris ignores the ETag that each part names. Cloudflare R2 keeps to it, but doesn't say
        // so.
        if self.options.is_tigris() || self.options.is_cloudflare() {
            copy.check_last(bucket, source, &self.options.bucket);
        }
        Ok(())
    }

    /// Whether an object has annotations, as AWS calls them, or syq can't tell. Only a single
    /// request copies those.
    async fn may_have_annotations(&self, source: &Object) -> Result<bool> {
        let others = self.options.is_tigris() || self.options.is_cloudflare();
        if others || self.part_copies.lose_nothing.load(Relaxed) {
            return Ok(false);
        }
        let bucket = self.options.route.source_bucket().unwrap();
        let version = source.version.clone();
        let slot = self.tuning.requests.acquire().await;
        self.check_cancelled()?;
        let asked = annotations::of(self.source_client(), bucket, &source.key, version);
        let error = match slot.run(asked).await {
            Ok(Annotations::Unheard) => {
                self.part_copies.lose_nothing.store(true, Relaxed);
                return Ok(false);
            }
            Ok(found) => return Ok(found == Annotations::Some),
            Err(error) => error,
        };
        let failure = error.downcast_ref::<client::RequestFailure>();
        if failure.is_some_and(client::RequestFailure::denied)
            && !self.part_copies.stopped.swap(true, Relaxed)
        {
            let permission = match source.version {
                Some(_) => "s3:ListObjectVersionAnnotations",
                None => "s3:ListObjectAnnotations",
            };
            *self.part_copies.note.lock().unwrap() = Some(format!(
                "Note: large objects are copied in one request each, which is slow. To copy them in parts, syq has to see whether they have annotations, which needs the {permission} permission."
            ));
        }
        Ok(true)
    }

    /// Have a move look whether an object is there that the service has taken a while to copy
    /// ([`LASTS`]).
    fn look_for(&self, copy: &mut Prepared, desired: &HeadObjectOutput) {
        if self.may_be_lost(false) {
            let metadata = desired.metadata().cloned().unwrap_or_default();
            copy.look_for_it(metadata, copy.size > LARGE);
        }
    }

    /// The single CopyObject request, and the headers CreateMultipartUpload
    /// takes when the copy needs parts. Native COPY keeps the source's
    /// metadata, so the single request names it only when replacing it.
    fn copy_request(
        &self,
        key: &str,
        source: &Object,
        desired: &HeadObjectOutput,
        replace: bool,
        condition: Option<&Condition>,
    ) -> (Unsigned, BTreeMap<String, String>) {
        let mut object = super::super::metadata_copy::object_headers(desired);
        if self.args.storage.metadata.storage_class {
            object.insert(
                "x-amz-storage-class".into(),
                super::super::metadata_fields::storage_class(desired).into(),
            );
        }
        let mut request = Unsigned::new("PUT", key)
            .header(
                "x-amz-copy-source",
                &super::super::metadata_copy::copy_source(
                    self.options.route.source_bucket().unwrap(),
                    &source.key,
                    source.version.as_deref(),
                ),
            )
            .header("x-amz-copy-source-if-match", &source.etag)
            .header(
                "x-amz-metadata-directive",
                if replace { "REPLACE" } else { "COPY" },
            )
            .header("x-amz-tagging-directive", "COPY");
        for (name, value) in &object {
            if replace
                || matches!(
                    name.as_str(),
                    "x-amz-website-redirect-location" | "x-amz-storage-class"
                )
            {
                request = request.header(name, value);
            }
        }
        for (name, value) in condition
            .iter()
            .flat_map(|it| it.copy_headers(&self.options))
        {
            request = request.header(name, &value);
        }
        // Headers the command adds replace the copy's own, as the client adds
        // them to the request, so the description is what is sent.
        for super::super::Header(name, value) in self.options.headers_for("PUT", []) {
            request = request.header(name, value);
        }
        for super::super::Header(name, value) in self.options.headers_for("POST", ["uploads"]) {
            object.insert(name.clone(), value.clone());
        }
        (request, object)
    }

    /// Copy one object. A mapping may be older than the object it names:
    /// a source that is not the size its entry gave, or is no longer there,
    /// is looked up as an entry without a size is when it is planned, and
    /// copied as it is now.
    pub(super) async fn copy_object(
        self: &Arc<Self>,
        job: &mut Download,
        mut listed: Listed,
    ) -> Result<Outcome> {
        let error = match self.copy_until_there(job, listed).await {
            Err(error) if job.declares_size() && out_of_date(&error) => error,
            copied => return copied,
        };
        let source = match job.copy_source.take() {
            Some(source) => *source,
            None => match self.source_head(&job.key, false).await? {
                Some(source) => source,
                // The path may be a directory now, which a marker holds.
                None => match self.source_head(&format!("{}/", job.key), false).await? {
                    Some(marker) => {
                        // The plan asked about the key of a file.
                        listed = Listed::Unknown;
                        marker
                    }
                    None => return Err(error),
                },
            },
        };
        self.check_copy_kind(job, &source.0).await?;
        // What the copy counted for this object was the mapping's size.
        self.progress
            .bytes_total
            .fetch_add(source.0.size.wrapping_sub(job.size), Relaxed);
        job.size = source.0.size;
        job.kind = source.0.kind();
        job.key.clone_from(&source.0.key);
        job.copy_source = Some(Box::new(source));
        if let Some(mapping) = &mut job.mapping {
            mapping.declared_size = false;
        }
        if job.kind == ObjectKind::Dir
            && self.options.directory_markers == super::super::DirectoryMarkers::None
        {
            return Ok(Outcome::Skipped("directory markers disabled"));
        }
        self.copy_until_there(job, listed).await
    }

    /// Copy `job`, and judge it again if someone may have changed what this copy has judged. Copy
    /// it once more if the service completes the first copy, but it is [not there](Superseded).
    /// The second one counts from now on.
    async fn copy_until_there(
        self: &Arc<Self>,
        job: &mut Download,
        mut listed: Listed,
    ) -> Result<Outcome> {
        let (mut looks, mut lost) = (0, false);
        // What the last attempt expected to find at the destination.
        let mut expects = None;
        loop {
            let before = expects.take();
            match self.copy_as_planned(job, listed, lost, &mut expects).await {
                // What someone else has created is not to be replaced if the target must be new.
                Err(error) if !lost && !self.target_is_new() && error.is::<Superseded>() => {
                    (lost, listed, expects) = (true, Listed::Unknown, None);
                }
                // If nothing has changed, the refusal has another reason, and the next one is the
                // last.
                Err(error)
                    if looks < SETTLES
                        && expects.is_some()
                        && expects != before
                        && self.judges()
                        && !self.target_is_new()
                        && found_something_else(&error) =>
                {
                    (looks, listed) = (looks + 1, Listed::Unknown);
                }
                copied => return copied,
            }
        }
    }

    async fn copy_as_planned(
        self: &Arc<Self>,
        job: &mut Download,
        listed: Listed,
        lost: bool,
        expects: &mut Option<Condition>,
    ) -> Result<Outcome> {
        let mut work = self.prepare_copy(job, listed).await?;
        match &mut work {
            CopyPreparation::Relay(relay) => relay.lost = lost,
            CopyPreparation::Ready(copy) | CopyPreparation::Metadata(copy) if lost => {
                copy.look_in_any_case();
            }
            _ => {}
        }
        *expects = work.condition().cloned();
        // A copy between services that leaves the object as it is has no
        // use for a multipart upload an earlier run left unfinished for it.
        if self.options.route.is_relay()
            && !matches!(
                work,
                CopyPreparation::Relay(_) | CopyPreparation::Preview(_)
            )
        {
            self.forget_relay(&job.key, &copy_destination_key(job))
                .await;
        }
        self.execute_copy(job, work).await
    }

    async fn execute_copy(&self, job: &mut Download, work: CopyPreparation) -> Result<Outcome> {
        let mut work = match work {
            CopyPreparation::Skipped(outcome) | CopyPreparation::Preview(outcome) => {
                return Ok(outcome)
            }
            CopyPreparation::Relay(relay) => {
                // A GET, not a HEAD, finds what syq stored at the source.
                return Ok(Outcome::Copied(self.relay(*relay, &mut job.kind).await?));
            }
            CopyPreparation::Rename(rename) => {
                let _interval = self.progress.copying_interval();
                self.rename(&rename).await?;
                self.progress.add_bytes(rename.size);
                return Ok(Outcome::Renamed(rename.size));
            }
            CopyPreparation::Ready(work) => work,
            CopyPreparation::Tags {
                key,
                version,
                tags,
                size,
            } => {
                let slot = self.tuning.requests.acquire().await;
                self.check_cancelled()?;
                let update = self
                    .client
                    .put_object_tagging()
                    .bucket(&self.options.bucket)
                    .key(&key)
                    .set_version_id(version)
                    .tagging(Tagging::builder().set_tag_set(Some(tags)).build()?)
                    .send();
                slot.run(update).await.context("update destination tags")?;
                self.progress.bytes_unchanged.fetch_add(size, Relaxed);
                return Ok(Outcome::Metadata(Some(0)));
            }
            CopyPreparation::Metadata(update) => {
                if let Err(error) = update
                    .execute_counted(
                        &self.client,
                        &self.options.bucket,
                        self.part_workers(),
                        || async {
                            let slot = self.tuning.requests.acquire().await;
                            self.check_cancelled()?;
                            Ok(slot)
                        },
                        || async {},
                        |slot: &mut super::super::tuning::Permit, bytes| slot.completed(bytes),
                    )
                    .await
                {
                    // A metadata-only copy reads the current destination object.
                    return Err(client::archive_error(
                        error,
                        self.authorization.is_none().then_some(&self.client),
                        &self.options.bucket,
                        &copy_destination_key(job),
                        None,
                    )
                    .await);
                }
                self.progress
                    .bytes_unchanged
                    .fetch_add(update.size, Relaxed);
                return Ok(Outcome::Metadata(Some(0)));
            }
        };
        if let Err(error) = self.check_cancelled() {
            self.abort_prepared_copy(&work).await;
            return Err(error);
        }
        let _interval = self.progress.copying_interval();
        let mut refuses = false;
        loop {
            let counted = AtomicU64::new(0);
            let copied = work
                .execute_counted(
                    &self.client,
                    &self.options.bucket,
                    self.part_workers(),
                    || async {
                        let slot = self.tuning.requests.acquire().await;
                        self.check_cancelled()?;
                        Ok(slot)
                    },
                    || self.tuning.requests.acquire(),
                    |slot: &mut super::super::tuning::Permit, bytes| {
                        slot.completed(bytes);
                        self.progress.add_bytes(bytes);
                        counted.fetch_add(bytes, Relaxed);
                    },
                )
                .await;
            let Err(error) = copied else {
                break;
            };
            // A bucket that encrypts with keys of its own asks for another permission to put parts
            // together, and the user's own key would have to come with each part.
            let refused = refuses_parts(&error);
            let again = work.turn.is_some() && (refused || lacks_a_part(&error));
            let counted = counted.into_inner();
            if !again {
                self.forget_counted(&error, [counted, 0]);
                return Err(self.archive_error(&job.key, error).await);
            }
            self.progress.bytes_done.fetch_sub(counted, Relaxed);
            work.go_in_one();
            refuses |= refused;
        }
        if refuses {
            self.part_copies.stopped.store(true, Relaxed);
        }
        // Another object can have gone in parts before.
        if !work.is_multipart() && work.size > whole_copy() {
            let note = self.part_copies.note.lock().unwrap().take();
            if let Some(note) = note.filter(|_| !self.args.quiet) {
                self.progress.eprintln(&note);
            }
        }
        Ok(Outcome::Copied(work.size))
    }

    /// Take back that so many bytes have been copied, and so many were unchanged, if the copy may
    /// be tried again after this `error`.
    pub(super) fn forget_counted(&self, error: &anyhow::Error, [done, unchanged]: [u64; 2]) {
        let judged_again = self.judges() && found_something_else(error);
        if judged_again || error.is::<Superseded>() {
            self.progress.bytes_done.fetch_sub(done, Relaxed);
            self.progress.bytes_unchanged.fetch_sub(unchanged, Relaxed);
        }
    }

    async fn rename(&self, rename: &Rename) -> Result<()> {
        let slot = self.tuning.requests.acquire().await;
        let bucket = &self.options.bucket;
        let mut unknown = false;
        for attempt in 0.. {
            self.check_cancelled()?;
            let Err(error) = slot.run(rename.send(&self.client, bucket)).await else {
                break;
            };
            self.check_cancelled()?;
            // The service can have renamed it although the answer didn't say so. Another
            // attempt then fails, since the source is gone.
            let again = retryable(&error);
            unknown |= again;
            if again && attempt < self.options.retries {
                let delay = crate::s3::retry::error_delay(attempt, &error);
                self.unless_cancelled(slot.back_off(delay)).await?;
                continue;
            }
            self.outage.failed(again);
            if unknown && rename.is_done(&self.client, bucket, &slot).await {
                break;
            }
            return Err(rename.explain(error));
        }
        self.outage.responded();
        Ok(())
    }

    async fn abort_prepared_copy(&self, work: &Prepared) {
        if work.is_multipart() {
            let slot = self.tuning.requests.acquire().await;
            slot.run(work.abort(&self.client, &self.options.bucket))
                .await;
        }
    }

    /// The tags of the source object, or with `destination`, of the
    /// destination object.
    async fn selected_tags(
        &self,
        bucket: &str,
        key: &str,
        head: &HeadObjectOutput,
        destination: bool,
    ) -> Result<Vec<Tag>> {
        if head.tag_count() == Some(0) {
            return Ok(Vec::new());
        }
        let (client, requests) = if destination {
            (&self.client, &self.tuning.requests)
        } else {
            (self.source_client(), self.source_requests())
        };
        let slot = requests.acquire().await;
        self.check_cancelled()?;
        let read = client
            .get_object_tagging()
            .bucket(bucket)
            .key(key)
            .set_version_id(head.version_id().map(str::to_owned))
            .send();
        let mut tags = slot
            .run(read)
            .await
            .context("read explicitly selected S3 tags")?
            .tag_set;
        anyhow::ensure!(
            destination || tags.is_empty() || !self.options.is_backblaze(),
            "Backblaze B2 does not store object tags; copy without --copy-metadata=tags"
        );
        tags.sort_by(|a, b| a.key().cmp(b.key()).then_with(|| a.value().cmp(b.value())));
        Ok(tags)
    }

    /// The source's tags for a multipart copy's destination, encoded.
    async fn source_tagging(
        &self,
        source: &Object,
        head: &HeadObjectOutput,
        selected: Option<&[Tag]>,
    ) -> Result<String> {
        if let Some(tags) = selected {
            return Ok(encode_tags(tags));
        }
        // Cloudflare R2 has no tags.
        if head.tag_count() == Some(0) || self.options.is_cloudflare() {
            return Ok(String::new());
        }
        if self.copy_tagging_unsupported.load(Relaxed) {
            anyhow::ensure!(
                head.tag_count().is_none_or(|count| count <= 0),
                "source has tags but S3 GetObjectTagging is unsupported; refusing to drop known tags"
            );
            return Ok(String::new());
        }
        // A missing count is unknown. Only explicit lack of tagging support
        // permits copying without tags; permission failures remain fatal.
        match self
            .source_client()
            .get_object_tagging()
            .bucket(self.options.route.source_bucket().unwrap())
            .key(&source.key)
            .set_version_id(source.version.clone())
            .send()
            .await
        {
            Ok(tags) => Ok(encode_tags(tags.tag_set())),
            Err(e)
                if e.raw_response().is_some_and(|r| r.status().as_u16() == 501)
                    && head.tag_count().is_none_or(|count| count <= 0) =>
            {
                if !self.copy_tagging_unsupported.swap(true, Relaxed) {
                    self.progress.eprintln(
                        "Warning: S3 GetObjectTagging is unsupported (HTTP 501); continuing without tags for objects with an unknown tag count. Tags may be omitted.",
                    );
                }
                Ok(String::new())
            }
            Err(e) => {
                let permission = if source.version.is_some() {
                    "s3:GetObjectVersionTagging"
                } else {
                    "s3:GetObjectTagging"
                };
                let operation = format!(
                    "S3 GetObjectTagging for multipart copy (reading source tags requires {permission} on AWS)"
                );
                let detail = client::failure(&operation, &e);
                Err(anyhow::Error::new(e.into_service_error()).context(detail))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn overlap_distinguishes_exact_keys_from_prefixes() {
        let keys = |values: &[(&str, bool)]| {
            values
                .iter()
                .map(|(key, prefix)| ((*key).to_owned(), *prefix))
                .collect::<Vec<_>>()
        };
        for (sources, targets, overlap) in [
            (vec![("a/child", false)], vec![("a", false)], false),
            (vec![("a", false)], vec![("a/child", false)], false),
            (vec![("a/", false)], vec![("a/child", false)], false),
            (vec![("a", false)], vec![("a", false)], true),
            (vec![("a/", true)], vec![("a/child", false)], true),
            (vec![("a/child", false)], vec![("a/", true)], true),
            (vec![("a/", true)], vec![("a/sub/", true)], true),
            (vec![("a/", true)], vec![("ab/", true)], false),
            (vec![("a", false)], vec![("", true)], true),
            (vec![("", true)], vec![("a", false)], true),
        ] {
            assert_eq!(
                check_overlap(&keys(&sources), &keys(&targets)).is_err(),
                overlap,
                "{sources:?} {targets:?}"
            );
        }
        // Exercise manifest-sized input; the former nested loop had 400M pairs.
        let sources: Vec<_> = (0..20_000)
            .map(|i| (format!("source/{i}"), false))
            .collect();
        let targets: Vec<_> = (0..20_000)
            .map(|i| (format!("target/{i}"), false))
            .collect();
        check_overlap(&sources, &targets).unwrap();
    }

    #[test]
    fn syq_hashes_then_sha256_then_crc64nvme_decide_matching_contents() {
        let object = |etag: &str, hash: Option<(&str, HashAlgorithm)>| Object {
            key: "data".into(),
            size: 4,
            etag: etag.into(),
            version: None,
            metadata: hash.map(|(hash, algorithm)| Metadata {
                kind: ObjectKind::File,
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: 10,
                nsec: 0,
                hash: Some(hash.into()),
                hash_algorithm: algorithm,
            }),
            checksums: Default::default(),
            mtime: 10,
            revision: None,
        };
        let blake3 = |hash| Some((hash, HashAlgorithm::Blake3));
        let none = HeadObjectOutput::builder().build();
        let full = |kind: ChecksumType, sha256: Option<&str>, crc: Option<&str>| {
            HeadObjectOutput::builder()
                .checksum_type(kind)
                .set_checksum_sha256(sha256.map(str::to_owned))
                .set_checksum_crc32_c(crc.map(str::to_owned))
                .set_checksum_crc32(crc.map(str::to_owned))
                .set_checksum_sha1(crc.map(str::to_owned))
                .build()
        };
        let sha = |value| full(ChecksumType::FullObject, Some(value), None);
        // 32-bit CRCs and SHA-1, without CRC64NVME.
        let crc = |value| full(ChecksumType::FullObject, None, Some(value));
        let crc64 = |sha256: Option<&str>, value: &str| {
            HeadObjectOutput::builder()
                .checksum_type(ChecksumType::FullObject)
                .set_checksum_sha256(sha256.map(str::to_owned))
                .checksum_crc64_nvme(value)
                .checksum_crc32("same")
                .build()
        };
        for (case, source, old, quick, same) in [
            (
                "equal hashes match whatever else differs",
                (object("a", blake3("h")), sha("x")),
                (object("b", blake3("h")), sha("y")),
                false,
                true,
            ),
            (
                "different hashes differ whatever else agrees",
                (object("a", blake3("h")), sha("x")),
                (object("a", blake3("i")), sha("x")),
                true,
                false,
            ),
            (
                "SHA-256 decides when a hash is missing: equal",
                (object("a", blake3("h")), sha("x")),
                (object("b", None), sha("x")),
                false,
                true,
            ),
            (
                "SHA-256 decides when a hash is missing: different",
                (object("a", None), sha("x")),
                (object("a", None), sha("y")),
                true,
                false,
            ),
            (
                "hashes of different kinds leave it to SHA-256",
                (object("a", blake3("h")), sha("x")),
                (object("b", Some(("i", HashAlgorithm::Sha256))), sha("x")),
                false,
                true,
            ),
            (
                "a composite SHA-256 depends on parts and never decides",
                (
                    object("a", None),
                    full(ChecksumType::Composite, Some("x"), None),
                ),
                (
                    object("b", None),
                    full(ChecksumType::Composite, Some("x"), None),
                ),
                false,
                false,
            ),
            (
                "a multipart source and its single-request copy match by CRC64NVME",
                (object("a-3", None), crc64(None, "c")),
                (object("b", None), crc64(None, "c")),
                false,
                true,
            ),
            (
                "different CRC64NVME differ whatever the ETags and times say",
                (object("a", None), crc64(None, "c")),
                (object("a", None), crc64(None, "d")),
                true,
                false,
            ),
            (
                "SHA-256 decides before CRC64NVME",
                (object("a", None), crc64(Some("x"), "c")),
                (object("a", None), crc64(Some("y"), "c")),
                false,
                false,
            ),
            (
                "a composite CRC64NVME never decides",
                (
                    object("a", None),
                    HeadObjectOutput::builder()
                        .checksum_type(ChecksumType::Composite)
                        .checksum_crc64_nvme("c")
                        .build(),
                ),
                (object("b", None), crc64(None, "c")),
                false,
                false,
            ),
            (
                "equal 32-bit CRCs and SHA-1 never decide",
                (object("a", None), crc("c")),
                (object("b", None), crc("c")),
                false,
                false,
            ),
            (
                "different 32-bit CRCs never decide either",
                (object("a", None), crc("c")),
                (object("a", None), crc("d")),
                false,
                true,
            ),
            (
                "without hashes or SHA-256, equal ETags match",
                (object("a", None), none.clone()),
                (object("a", None), none.clone()),
                false,
                true,
            ),
            (
                "without hashes or SHA-256, different ETags differ",
                (object("a", None), none.clone()),
                (object("b", None), sha("x")),
                false,
                false,
            ),
            (
                "the stored-time quick check applies without hashes or SHA-256",
                (object("a", blake3("h")), none.clone()),
                (object("b", None), none.clone()),
                true,
                true,
            ),
        ] {
            assert_eq!(
                same_contents(
                    (&source.0, &source.1),
                    (&old.0, &old.1),
                    CopyCompare::Metadata,
                    true,
                    quick
                ),
                same,
                "{case}"
            );
        }
        let mut larger = object("a", blake3("h"));
        larger.size += 1;
        assert!(!same_contents(
            (&larger, &none),
            (&object("a", blake3("h")), &none),
            CopyCompare::Metadata,
            true,
            true
        ));
        // A move counts no ETag, only a hash or checksum, as proof.
        let etag_only = (object("a", None), none.clone());
        assert!(!same_contents(
            (&etag_only.0, &etag_only.1),
            (&etag_only.0, &etag_only.1),
            CopyCompare::Metadata,
            false,
            false
        ));
        assert!(same_contents(
            (&object("a", None), &sha("x")),
            (&object("b", None), &sha("x")),
            CopyCompare::Metadata,
            false,
            false
        ));
        // Checksums are worth asking for only when they could decide.
        assert!(checksums_could_decide(
            &object("a", None),
            &object("b", blake3("h")),
            CopyCompare::Metadata
        ));
        assert!(!checksums_could_decide(
            &object("a", blake3("h")),
            &object("b", blake3("i")),
            CopyCompare::Metadata
        ));
        assert!(!checksums_could_decide(
            &larger,
            &object("b", None),
            CopyCompare::Metadata
        ));
    }
}
