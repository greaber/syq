//! Copies between buckets of two storage services, such as `s3://` and
//! `r2://`. Neither service can read the other's objects, so this machine
//! reads each object from the source and writes it to the destination, with
//! each service's own client, credentials, request limit, retries and outage
//! stop. Object data passes through memory only, within [`BUFFER_BYTES`]
//! across all objects, and never touches the disk.
//!
//! An object of up to one part takes one GET and one PUT; its contents are
//! hashed on the way, checked against a hash the source stores, and stored
//! with the destination. A larger object is copied in parts: ranged GETs,
//! each checking its response ETag against the first, feed UploadPart requests
//! while they still arrive, and the parts pass through a hash of the whole
//! contents in order when the source stores one to check.
//!
//! A multipart upload is saved with the copy's checkpoints (`checkpoint`),
//! and each part as the destination acknowledges it. A copy that is
//! cancelled, or fails in a way a rerun may not, leaves the upload for the
//! rerun, which uploads only the parts the destination does not hold. Any
//! other failure, and any failure of an upload that could not be saved,
//! aborts the upload, so that its parts do not stay billed for nothing.
//!
//! A saved upload that no run will go on with is aborted too: before the
//! object starts again, and when the object now takes one request or is
//! left as it is. A record is forgotten only once its upload is gone, and an
//! object does not start again while its old upload cannot be aborted.
use super::checkpoint::Checkpoints;
use super::*;
use crate::s3::arriving::{arriving, Arriving, Intake};
use aws_sdk_s3::operation::{get_object::GetObjectOutput, head_object::HeadObjectOutput};

/// The most object data held in memory at once: parts read from the source
/// and not yet written to the destination, across every object in flight.
pub(super) const BUFFER_BYTES: u64 = 1 << 30;
/// The memory budget counts in units of this many bytes.
const BUFFER_UNIT: u64 = 64 << 10;
const BUFFER_UNITS: u64 = BUFFER_BYTES / BUFFER_UNIT;

/// The source service of a copy between two prefixes.
pub(super) struct Source {
    pub options: Options,
    pub client: Client,
    pub tuning: crate::s3::tuning::Tuning,
    pub outage: Arc<crate::s3::outage::Outage>,
    pub checksum_unsupported: std::sync::atomic::AtomicBool,
    buffers: Arc<tokio::sync::Semaphore>,
}

impl Source {
    pub async fn connect(
        mut options: Options,
        args: &Args,
        progress: &Progress,
        uploads: Arc<crate::s3::cancel::Cancellation>,
    ) -> Result<Self> {
        let control = Arc::<crate::s3::tuning::ControlSamples>::default();
        let outage = Arc::new(crate::s3::outage::Outage::default());
        let (client, note, _) = client::connect_authorized(
            &mut options,
            control.clone(),
            uploads,
            None,
            Some(outage.clone()),
        )
        .await?;
        if let Some(note) = note.filter(|_| args.verbose > 0) {
            progress.println(&format!("source: {note}"));
        }
        Ok(Self {
            tuning: crate::s3::tuning::Tuning::new(&options, args, control),
            options,
            client,
            outage,
            checksum_unsupported: Default::default(),
            buffers: Arc::new(tokio::sync::Semaphore::new(BUFFER_UNITS as usize)),
        })
    }

    /// Room in memory for `bytes` of object data.
    async fn buffer(&self, bytes: u64) -> Result<tokio::sync::OwnedSemaphorePermit> {
        let units = bytes.div_ceil(BUFFER_UNIT).clamp(1, BUFFER_UNITS) as u32;
        Ok(self.buffers.clone().acquire_many_owned(units).await?)
    }
}

/// One object to copy between services.
pub(super) struct Relay {
    /// The destination key.
    pub key: String,
    pub source_key: String,
    pub version: Option<String>,
    pub size: u64,
    /// The source's ETag when a HEAD found it; otherwise the first GET
    /// supplies it.
    pub etag: Option<String>,
    /// The source's attributes, as the destination should have them, when a
    /// HEAD found them; otherwise the first GET supplies them.
    pub head: Option<HeadObjectOutput>,
    pub must_be_new: bool,
    /// The tags to give the destination, encoded, when selected.
    pub tags: Option<String>,
    /// Whether `size` is a mapping's word for it, which no request has seen
    /// at the source. An upload that an earlier run saved may be of the
    /// object as it is now, so it is neither aborted nor gone on with until
    /// the source has shown its size.
    pub mapped_size: bool,
}

/// The attributes a GET reports, as a HEAD would.
fn head_from_get(output: &GetObjectOutput) -> HeadObjectOutput {
    HeadObjectOutput::builder()
        .set_metadata(output.metadata().cloned())
        .set_content_type(output.content_type().map(str::to_owned))
        .set_content_encoding(output.content_encoding().map(str::to_owned))
        .set_content_language(output.content_language().map(str::to_owned))
        .set_content_disposition(output.content_disposition().map(str::to_owned))
        .set_cache_control(output.cache_control().map(str::to_owned))
        .set_expires_string(output.expires_string().map(str::to_owned))
        .set_website_redirect_location(output.website_redirect_location().map(str::to_owned))
        .set_last_modified(output.last_modified().cloned())
        .set_e_tag(output.e_tag().map(str::to_owned))
        .set_storage_class(output.storage_class().cloned())
        .set_version_id(output.version_id().map(str::to_owned))
        .set_missing_meta(output.missing_meta())
        .build()
}

/// The syq metadata the destination object stores: the source's, or for an
/// object without it, what downloading and uploading it would store, with
/// its Last-Modified time as the modification time. Later copies compare
/// these. With the contents in `body`, also check them against a hash the
/// source stores, or add a file's hash, with `algorithm`. Returns the head
/// to write, without `body` the stored hash the whole contents must match,
/// and the kind of object syq stored.
pub(super) fn relay_metadata(
    key: &str,
    size: u64,
    mut head: HeadObjectOutput,
    body: Option<&[u8]>,
    algorithm: HashAlgorithm,
) -> Result<(HeadObjectOutput, Option<Digest>, ObjectKind)> {
    let stored = Metadata::decode(head.metadata())?;
    client::check_marker_kind(key, size, stored.as_ref())?;
    let mut metadata = match stored {
        Some(metadata) => metadata,
        None => {
            let directory = client::is_directory_marker(key, size);
            Metadata {
                kind: if directory {
                    ObjectKind::Dir
                } else {
                    ObjectKind::File
                },
                mode: if directory { 0o755 } else { 0o644 },
                uid: unsafe { libc::geteuid() },
                gid: unsafe { libc::getegid() },
                mtime: head.last_modified().map_or(0, |time| time.secs()),
                nsec: 0,
                hash: None,
                hash_algorithm: HashAlgorithm::Blake3,
            }
        }
    };
    let mut check = None;
    if matches!(metadata.kind, ObjectKind::File | ObjectKind::Symlink) {
        match (&metadata.hash, body) {
            (Some(stored), Some(body)) => {
                let algorithm = metadata.hash_algorithm;
                let computed = Digest::from_hash(algorithm, &algorithm.hash(body)).value;
                anyhow::ensure!(
                    computed == *stored,
                    "the contents read from the source do not match the {} hash stored with it",
                    algorithm.as_str()
                );
            }
            (Some(stored), None) => {
                check = Some(Digest {
                    algorithm: metadata.hash_algorithm,
                    value: stored.clone(),
                });
            }
            (None, Some(body)) if metadata.kind == ObjectKind::File => {
                metadata.hash = Some(Digest::from_hash(algorithm, &algorithm.hash(body)).value);
                metadata.hash_algorithm = algorithm;
            }
            (None, _) => {}
        }
    }
    let kind = metadata.kind;
    let fields = head.metadata.get_or_insert_with(Default::default);
    fields.retain(|name, _| !name.starts_with("syq-"));
    fields.extend(metadata.encode());
    Ok((head, check, kind))
}

/// Read a response body of `length` bytes into one buffer of that size,
/// failing as soon as it holds more, and if it ends with less.
async fn read_body(mut body: ByteStream, length: u64) -> Result<bytes::Bytes> {
    let mut buffer = Vec::with_capacity(length as usize);
    while let Some(chunk) = client::body_read(body.try_next()).await?? {
        anyhow::ensure!(
            buffer.len() + chunk.len() <= length as usize,
            "S3 GET returned more than the {length} bytes it announced"
        );
        buffer.extend_from_slice(&chunk);
    }
    anyhow::ensure!(
        buffer.len() as u64 == length,
        "S3 GET returned {} bytes of {length}",
        buffer.len()
    );
    Ok(buffer.into())
}

/// The checksum of all contents of a part, which have to be there first.
async fn checksum(contents: &Arriving, algorithm: Algorithm) -> Result<Option<String>> {
    let Some(mut hasher) = algorithm.hasher() else {
        return Ok(None);
    };
    let pieces = contents.complete().await;
    let pieces = pieces.context("the source did not send all of a part")?;
    let hash = move || {
        pieces.iter().for_each(|piece| hasher.update(piece));
        hasher.finish()
    };
    Ok(Some(tokio::task::spawn_blocking(hash).await?))
}

/// Why a copy in parts stopped.
struct Stopped {
    error: anyhow::Error,
    /// Whether a rerun may not meet the failure again: a request that was
    /// throttled, that a service in trouble refused, or that got no answer,
    /// after its retries. A source that changed, a refused write and
    /// contents that do not match their hash fail a rerun the same way.
    transient: bool,
}

impl From<anyhow::Error> for Stopped {
    fn from(error: anyhow::Error) -> Self {
        Self {
            error,
            transient: false,
        }
    }
}

impl Reading {
    /// Take a slot for a request to the source.
    async fn start(source: &Source) -> Self {
        Self {
            slot: source.tuning.requests.acquire().await,
            attempt: 0,
        }
    }
}

impl Stopped {
    /// Keep the first failure as the one reported. An upload is left for a
    /// rerun only if every failure may pass.
    fn join(failure: &mut Option<Self>, stopped: Self) {
        match failure {
            Some(first) => first.transient &= stopped.transient,
            None => *failure = Some(stopped),
        }
    }
}

/// What a copy in parts knows before the parts are copied.
struct Started {
    /// The source's ETag, which every read names.
    etag: String,
    upload: Upload,
    /// The hash the source stores, which the whole contents must match.
    check: Option<Digest>,
    /// The first part, when asking for it is what showed the source's
    /// attributes: its body, which is yet to arrive, and its room in memory.
    first: Option<(ByteStream, Reading, tokio::sync::OwnedSemaphorePermit)>,
    /// The parts the destination holds from an earlier run, by their place
    /// in the object.
    held: HashMap<u64, CompletedPart>,
}

/// The multipart upload the parts belong to.
enum Upload {
    /// One an earlier run saved, and where.
    Left(String, i64),
    /// One to begin, with these headers.
    New(Vec<(String, String)>),
}

/// A read of the source under way: its slot, and how often it went again.
struct Reading {
    slot: crate::s3::tuning::Permit,
    attempt: u32,
}

/// One part to copy.
struct Part<'a> {
    source: &'a Source,
    relay: &'a Relay,
    etag: &'a str,
    index: u64,
    offset: u64,
    length: u64,
    /// The part if the destination holds it, which is then read for the hash
    /// alone.
    held: Option<CompletedPart>,
    /// The ID of the upload, once it has begun.
    upload: tokio::sync::watch::Receiver<Option<Arc<str>>>,
}

/// What the destination holds of a multipart upload an earlier run began.
enum Uploaded {
    /// Each part's ETag, SHA-256 checksum and size, by its number.
    Parts(HashMap<i32, (String, Option<String>, Option<u64>)>),
    /// The destination has no such upload.
    Gone,
    /// The destination will not say.
    Refused,
}

/// The name a saved upload keeps for the checksum its parts were sent with.
pub(super) fn checksum_name(algorithm: Algorithm) -> &'static str {
    match algorithm {
        Algorithm::Sha256 => "sha256",
        Algorithm::Md5 => "md5",
        Algorithm::None => "none",
    }
}

/// A hash of the headers that give a destination object its attributes, in
/// the order of their names. An upload begun with others makes another
/// object, and their values never reach the disk.
fn attributes_hash(headers: &[(String, String)]) -> String {
    let mut hasher = blake3::Hasher::new();
    for (name, value) in headers {
        for field in [name, value] {
            hasher.update(&(field.len() as u64).to_le_bytes());
            hasher.update(field.as_bytes());
        }
    }
    hasher.finalize().to_hex().to_string()
}

impl Engine {
    /// The client that reads the copy's source bucket.
    pub(super) fn source_client(&self) -> &Client {
        self.source
            .as_ref()
            .map_or(&self.client, |source| &source.client)
    }

    /// The custom endpoint the source client uses, if any.
    pub(super) fn source_endpoint(&self) -> Option<&str> {
        match &self.source {
            Some(source) => source.options.endpoint.as_deref(),
            None => self.options.endpoint.as_deref(),
        }
    }

    /// Whether the copy's source and destination are one storage service,
    /// so that buckets of one name are one bucket. A copy within a prefix
    /// has one client. Between two prefixes, the clients know the endpoints
    /// they actually reach and the regions they sign for.
    pub(super) fn same_storage_service(&self) -> bool {
        fn reached<'a>(client: &'a Client, endpoint: Option<&'a str>) -> Reached<'a> {
            Reached {
                endpoint,
                region: client.config().region().map(AsRef::as_ref),
            }
        }
        use crate::s3::prefix::{same_storage, Reached};
        self.options.route.is_server_copy()
            || same_storage(
                reached(self.source_client(), self.source_endpoint()),
                reached(&self.client, self.options.endpoint.as_deref()),
            )
    }

    /// The request limit that the source's requests share.
    pub(super) fn source_requests(&self) -> &Arc<crate::s3::tuning::Budget> {
        self.source
            .as_ref()
            .map_or(&self.tuning.requests, |source| &source.tuning.requests)
    }

    /// Whether the source's service has shown that it does not report
    /// checksums.
    pub(super) fn source_checksum_unsupported(&self) -> &std::sync::atomic::AtomicBool {
        self.source
            .as_ref()
            .map_or(&self.checksum_unsupported, |source| {
                &source.checksum_unsupported
            })
    }

    /// Start the source's request limit where the destination's starts.
    pub(super) fn configure_source(&self, initial: usize, ceiling: usize, gradual: bool) {
        if let Some(source) = &self.source {
            source.tuning.configure(initial, ceiling, gradual);
        }
    }

    /// Copy one object between services, returning its size. `kind`
    /// becomes the kind of object syq stored at the source as soon as a GET
    /// shows it, before anything is written, so that a failed write reports
    /// it too. Boxed, so that its futures are known to be `Send` where copies
    /// of many objects run at once.
    pub(super) fn relay<'a>(
        &'a self,
        relay: Relay,
        kind: &'a mut ObjectKind,
    ) -> futures_util::future::BoxFuture<'a, Result<u64>> {
        Box::pin(self.relay_object(relay, kind))
    }

    async fn relay_object(&self, relay: Relay, kind: &mut ObjectKind) -> Result<u64> {
        let source = self
            .source
            .as_ref()
            .context("a copy between services needs its source client")?;
        let part_size = self.part_size(relay.size);
        if part_size > BUFFER_BYTES {
            if relay.mapped_size {
                return Err(Resized(format!(
                    "S3 source object {:?} is not the size its mapping gave",
                    relay.source_key
                ))
                .into());
            }
            anyhow::bail!(
                "parts of {part_size} bytes do not fit the {BUFFER_BYTES}-byte memory budget of a copy between services"
            );
        }
        let _interval = self.progress.copying_interval();
        let result = if relay.size <= part_size {
            // As when the object was larger in an earlier run. A size that
            // only a mapping gives is first seen in the object's GET.
            if !relay.mapped_size {
                self.forget_relay(&relay.source_key, &relay.key).await;
            }
            self.relay_single(source, relay, kind).await
        } else {
            self.relay_parts(source, relay, part_size, kind).await
        };
        match result {
            Err((error, key)) => Err(self.archive_error(&key, error).await),
            Ok(copied) => Ok(copied),
        }
    }

    /// Wait `delay` before sending `slot`'s request again, or for its turn if
    /// the service refused it. Wait no longer once the copy is cancelled, so
    /// that a cancelled copy still aborts its multipart uploads within the
    /// grace that cancellation leaves them.
    pub(super) async fn back_off(
        &self,
        slot: &crate::s3::tuning::Permit,
        delay: std::time::Duration,
    ) {
        let notified = self.cancel_wake.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.cancelled.load(Relaxed) {
            return;
        }
        tokio::select! {
            () = slot.back_off(delay) => {}
            () = notified => {}
        }
    }

    /// The checksum each write sends: none over HTTPS unless
    /// `--integrity-checking` asks for a transfer check, as for uploads that
    /// another machine signs. Plain HTTP sends Content-MD5 regardless.
    pub(super) fn relay_checksums(&self) -> Algorithm {
        if self.args.hashing.transfer_integrity {
            Algorithm::cryptographic(self.options.endpoint.as_deref())
        } else {
            Algorithm::None
        }
    }

    /// The algorithm of the hash stored with a file whose source has none.
    fn relay_hash(&self) -> HashAlgorithm {
        self.args
            .hashing
            .transfer_hash_type
            .filter(|_| self.args.hashing.transfer_integrity)
            .unwrap_or(HashAlgorithm::Blake3)
    }

    /// Ask the source for `length` bytes of the object from `offset`, or with
    /// `whole`, for the whole object, pinned to `etag` when given. An error is
    /// retried within the source's retries.
    async fn ask_source(
        &self,
        source: &Source,
        relay: &Relay,
        etag: Option<&str>,
        (offset, length): (u64, u64),
        whole: bool,
        reading: &mut Reading,
    ) -> std::result::Result<GetObjectOutput, Stopped> {
        let bucket = self.options.route.source_bucket().unwrap();
        let range = (!whole).then(|| format!("bytes={}-{}", offset, offset + length - 1));
        let expected_range =
            (!whole).then(|| format!("bytes {}-{}/{}", offset, offset + length - 1, relay.size));
        loop {
            self.check_cancelled()?;
            let send = source
                .client
                .get_object()
                .bucket(bucket)
                .key(&relay.source_key)
                .set_version_id(relay.version.clone())
                .set_range(range.clone())
                .customize()
                .config_override(client::without_sdk_retries())
                .send();
            let error = match reading.slot.run(send).await {
                Ok(output) => {
                    client::check_version(relay.version.as_deref(), output.version_id())?;
                    if etag.is_some_and(|expected| output.e_tag() != Some(expected)) {
                        source.outage.responded();
                        return Err(anyhow::anyhow!(
                            "S3 source object {:?} changed during the copy; rerun the command",
                            relay.source_key
                        )
                        .into());
                    }
                    if output.content_length() != Some(length as i64)
                        || output.content_range() != expected_range.as_deref()
                    {
                        source.outage.responded();
                        return Err(anyhow::Error::new(Resized(format!(
                            "S3 source object {:?} changed during the copy: expected {length} bytes at offset {offset} of {}; rerun the command",
                            relay.source_key,
                            relay.size
                        )))
                        .into());
                    }
                    return Ok(output);
                }
                Err(error) => error,
            };
            let transient = retryable(&error);
            if reading.attempt < self.source_retries() && transient {
                let delay = crate::s3::retry::error_delay(reading.attempt, &error);
                self.back_off(&reading.slot, delay).await;
                reading.attempt += 1;
                continue;
            }
            if !crate::s3::retry::permanent(&error) {
                source.outage.failed(transient);
            }
            // The object no longer reaches the range asked for.
            let shorter = error
                .raw_response()
                .is_some_and(|response| response.status().as_u16() == 416);
            return Err(Stopped {
                error: if shorter {
                    anyhow::Error::new(Resized(format!(
                        "S3 source object {:?} changed during the copy: it no longer holds {length} bytes at offset {offset}; rerun the command",
                        relay.source_key
                    )))
                } else {
                    client::get_error(error)
                },
                transient,
            });
        }
    }

    /// An answer of the source failed after its headers arrived. Wait before
    /// it is asked again, if it may be.
    async fn broke_off(
        &self,
        source: &Source,
        relay: &Relay,
        reading: &mut Reading,
        failure: anyhow::Error,
    ) -> std::result::Result<(), Stopped> {
        if reading.attempt >= self.source_retries() {
            source.outage.exhausted();
            return Err(Stopped {
                error: failure.context(format!("S3 GET of {:?} failed", relay.source_key)),
                transient: true,
            });
        }
        let delay = crate::s3::retry::delay(reading.attempt, false);
        self.back_off(&reading.slot, delay).await;
        reading.attempt += 1;
        Ok(())
    }

    /// Read the whole source object, pinned to `etag` when given. A body that
    /// fails is retried within the source's retries, like an error.
    async fn read_source(
        &self,
        source: &Source,
        relay: &Relay,
        etag: Option<&str>,
    ) -> std::result::Result<(GetObjectOutput, bytes::Bytes), Stopped> {
        let mut reading = Reading::start(source).await;
        loop {
            let mut output = self
                .ask_source(source, relay, etag, (0, relay.size), true, &mut reading)
                .await?;
            let body = std::mem::replace(&mut output.body, ByteStream::from_static(b""));
            // One buffer of the expected length, which the memory budget
            // counts, holds the body as it arrives.
            match read_body(body, relay.size).await {
                Ok(bytes) => {
                    reading.slot.completed(relay.size);
                    source.outage.responded();
                    return Ok((output, bytes));
                }
                Err(failure) => self.broke_off(source, relay, &mut reading, failure).await?,
            }
        }
    }

    /// Take in a part of the source object, whose answer brings `body`. If that
    /// breaks off, the source is asked for the rest, within its retries.
    async fn receive(
        &self,
        part: &Part<'_>,
        mut body: ByteStream,
        mut reading: Reading,
        mut contents: Intake,
    ) -> std::result::Result<(), Stopped> {
        let Part { source, relay, .. } = *part;
        loop {
            let Err(failure) = contents.fill(body).await else {
                reading.slot.completed(part.length);
                source.outage.responded();
                return Ok(());
            };
            self.broke_off(source, relay, &mut reading, failure).await?;
            let missing = contents.missing();
            let rest = (part.offset + part.length - missing, missing);
            body = self
                .ask_source(source, relay, Some(part.etag), rest, false, &mut reading)
                .await?
                .body;
        }
    }

    fn source_retries(&self) -> u32 {
        self.source
            .as_ref()
            .map_or(self.options.retries, |source| source.options.retries)
    }

    /// The headers that give the destination object its attributes:
    /// content headers, user metadata and the website redirect, and when
    /// selected, the storage class and tags. Headers the command adds
    /// replace them, as the client adds those to every request.
    fn relay_headers(&self, head: &HeadObjectOutput, tags: Option<&str>) -> Vec<(String, String)> {
        let mut headers = crate::s3::metadata_copy::object_headers(head);
        if self.args.storage.metadata.storage_class {
            headers.insert(
                "x-amz-storage-class".into(),
                crate::s3::metadata_fields::storage_class(head).into(),
            );
        }
        if let Some(tags) = tags.filter(|tags| !tags.is_empty()) {
            headers.insert("x-amz-tagging".into(), tags.into());
        }
        for crate::s3::Header(name, value) in self.options.headers_for("PUT", []) {
            headers.insert(name.clone(), value.clone());
        }
        headers.into_iter().collect()
    }

    /// Copy an object of up to one part: one GET and one PUT. An error
    /// comes with the source key, for the advice an archived object needs.
    async fn relay_single(
        &self,
        source: &Source,
        relay: Relay,
        kind: &mut ObjectKind,
    ) -> std::result::Result<u64, (anyhow::Error, String)> {
        let source_key = relay.source_key.clone();
        self.relay_single_inner(source, relay, kind)
            .await
            .map_err(|error| (error, source_key))
    }

    async fn relay_single_inner(
        &self,
        source: &Source,
        mut relay: Relay,
        kind: &mut ObjectKind,
    ) -> Result<u64> {
        let size = relay.size;
        let _buffer = source.buffer(size).await?;
        let etag = relay.etag.take();
        let (output, body) = self
            .read_source(source, &relay, etag.as_deref())
            .await
            .map_err(|stopped| stopped.error)?;
        if relay.mapped_size {
            // The object is the size its mapping gave, and takes one
            // request.
            self.forget_relay(&relay.source_key, &relay.key).await;
        }
        let head = match relay.head.take() {
            Some(head) => head,
            None => head_from_get(&output),
        };
        let key = relay.key.clone();
        let hashed = body.clone();
        let (algorithm, hash) = (self.relay_checksums(), self.relay_hash());
        let (head, stored, checksum) = tokio::task::spawn_blocking(move || {
            let (head, _, kind) = relay_metadata(&key, size, head, Some(&hashed), hash)?;
            Ok::<_, anyhow::Error>((head, kind, algorithm.digest(&hashed)))
        })
        .await??;
        *kind = stored;
        let headers = Arc::new(self.relay_headers(&head, relay.tags.as_deref()));
        let mut slot = self.tuning.requests.acquire().await;
        let md5_body = body.clone();
        let md5 = async move { Ok(Algorithm::Md5.digest(&md5_body).unwrap()) };
        self.upload_request(&relay.key, None, algorithm, checksum.as_deref(), &slot)
            .send(md5, |content_md5| {
                let (body, headers, relay) = (body.clone(), headers.clone(), &relay);
                let checksum = checksum.as_deref();
                async move {
                    self.check_cancelled()?;
                    self.pace(size).await?;
                    Ok(self
                        .client
                        .put_object()
                        .bucket(&self.options.bucket)
                        .key(&relay.key)
                        .body(ByteStream::from(body))
                        .content_length(size as i64)
                        .set_checksum_sha256(algorithm.header(Algorithm::Sha256, checksum))
                        .set_content_md5(content_md5)
                        .set_if_none_match(relay.must_be_new.then(|| "*".into()))
                        .customize()
                        .config_override(client::upload_config())
                        .mutate_request(move |request| {
                            for (name, value) in headers.iter() {
                                request.headers_mut().insert(name.clone(), value.clone());
                            }
                        })
                        .disable_payload_signing()
                        .send()
                        .await)
                }
            })
            .await?
            .map_err(client::put_error)?;
        slot.completed(size);
        self.progress.add_bytes(size);
        Ok(size)
    }

    /// Copy an object in parts: its first part brings the attributes the
    /// multipart upload starts with and the ETag that pins the other parts.
    async fn relay_parts(
        &self,
        source: &Source,
        relay: Relay,
        part_size: u64,
        kind: &mut ObjectKind,
    ) -> std::result::Result<u64, (anyhow::Error, String)> {
        let source_key = relay.source_key.clone();
        self.relay_parts_inner(source, relay, part_size, kind)
            .await
            .map_err(|error| (error, source_key))
    }

    async fn relay_parts_inner(
        &self,
        source: &Source,
        mut relay: Relay,
        part_size: u64,
        kind: &mut ObjectKind,
    ) -> Result<u64> {
        let size = relay.size;
        let count = size.div_ceil(part_size);
        if count > 10_000 {
            // A mapping's size may be out of date: the object is looked up
            // before it is refused for its size.
            if relay.mapped_size {
                return Err(Resized(format!(
                    "S3 source object {:?} has yet to show the size its mapping gave",
                    relay.source_key
                ))
                .into());
            }
            bail!(
                "{:?} needs {count} parts of {part_size} bytes; S3 allows 10,000",
                relay.source_key
            );
        }
        let checkpoints = self.checkpoints().await?;
        let left = checkpoints.left_upload(&relay.source_key, &relay.key);
        // The automatic size depends on the rest of the batch, which may have
        // changed since: the upload goes on with the parts it began with.
        let saved = left.as_ref().map(|(_, saved)| saved.part_size);
        let part_size = saved
            .filter(|&part| {
                self.options.automatic_part_size
                    && crate::s3::tuning::automatic_upload_part(part, size)
            })
            .unwrap_or(part_size);
        let resumed = match left {
            Some((row, saved)) => {
                self.resume_relay(&mut relay, part_size, kind, checkpoints, row, saved)
                    .await?
            }
            None => None,
        };
        let started = match resumed {
            Some(started) => started,
            None => {
                self.start_relay(source, &mut relay, part_size, kind)
                    .await?
            }
        };
        let mut upload = None;
        let result = self
            .relay_upload(source, &relay, started, part_size, checkpoints, &mut upload)
            .await;
        match (result, upload) {
            (Ok(()), Some((_, row))) => {
                if let Some(row) = row {
                    checkpoints.remove_upload(row);
                }
                Ok(size)
            }
            (Ok(()), None) => unreachable!("a completed upload has begun"),
            (Err(stopped), None) => Err(stopped.error),
            (Err(stopped), Some((upload_id, row))) => {
                // A saved upload stays for a rerun that could go on with
                // it: after a cancellation, or a failure that may pass.
                let cancelled = self.cancelled.load(Relaxed);
                if row.is_none() || !(stopped.transient || cancelled) {
                    self.discard_relay(&relay.key, &upload_id, checkpoints, row)
                        .await;
                    return Err(stopped.error);
                }
                // A cancelled copy says once that a rerun continues it.
                Err(if cancelled {
                    stopped.error
                } else {
                    stopped.error.context(
                        "the unfinished multipart upload stays at the destination; rerun the command to resume it",
                    )
                })
            }
        }
    }

    /// Find what the upload starts with: the object's attributes, and the ETag
    /// that pins its parts. Unless a HEAD found them, the object's first part is
    /// asked for, whose headers bring them.
    async fn start_relay(
        &self,
        source: &Source,
        relay: &mut Relay,
        part_size: u64,
        kind: &mut ObjectKind,
    ) -> Result<Started> {
        let (etag, head, first) = match (relay.etag.take(), relay.head.take()) {
            (Some(etag), Some(head)) => (etag, head, None),
            (etag, head) => {
                let room = source.buffer(part_size).await?;
                let mut reading = Reading::start(source).await;
                let range = (0, part_size);
                let mut output = self
                    .ask_source(source, relay, etag.as_deref(), range, false, &mut reading)
                    .await
                    .map_err(|stopped| stopped.error)?;
                let body = std::mem::replace(&mut output.body, ByteStream::from_static(b""));
                let etag = match etag {
                    Some(etag) => etag,
                    None => output.e_tag().context("S3 GET omitted ETag")?.to_owned(),
                };
                let head = head.unwrap_or_else(|| head_from_get(&output));
                (etag, head, Some((body, reading, room)))
            }
        };
        let (head, check, stored) =
            relay_metadata(&relay.key, relay.size, head, None, self.relay_hash())?;
        *kind = stored;
        Ok(Started {
            etag,
            upload: Upload::New(self.relay_headers(&head, relay.tags.as_deref())),
            check,
            first,
            held: HashMap::new(),
        })
    }

    /// Begin a multipart upload, and save it. Returns its ID and where it is
    /// saved.
    async fn begin_upload(
        &self,
        relay: &Relay,
        etag: &str,
        part_size: u64,
        headers: Vec<(String, String)>,
        checkpoints: &Checkpoints,
    ) -> Result<(String, Option<i64>)> {
        let attributes = attributes_hash(&headers);
        let slot = self.tuning.requests.acquire().await;
        self.check_cancelled()?;
        let create = self
            .client
            .create_multipart_upload()
            .bucket(&self.options.bucket)
            .key(&relay.key)
            .set_checksum_algorithm(
                self.relay_checksums()
                    .is_sha256()
                    .then_some(aws_sdk_s3::types::ChecksumAlgorithm::Sha256),
            )
            .customize()
            .mutate_request(move |request| {
                for (name, value) in &headers {
                    request.headers_mut().insert(name.clone(), value.clone());
                }
            })
            .send();
        let upload_id = slot
            .run(create)
            .await
            .map_err(|error| client::request_error("S3 CreateMultipartUpload", error))
            .context("start multipart upload")?
            .upload_id
            .context("S3 omitted the multipart upload ID")?;
        // An upload that cannot be saved is copied all the same, and
        // aborted if the copy fails: no rerun would find it.
        let row = checkpoints.save_upload(
            &relay.source_key,
            &relay.key,
            &checkpoint::Upload {
                upload_id: upload_id.clone(),
                source_etag: etag.to_owned(),
                source_size: relay.size,
                part_size,
                checksum: checksum_name(self.relay_checksums()).into(),
                attributes,
                parts: BTreeMap::new(),
            },
        );
        Ok((upload_id, row))
    }

    /// Go on with the multipart upload an earlier run saved, when it is
    /// still the upload this copy would make. `None` when it is not: the
    /// upload is aborted, and the copy begins another.
    ///
    /// The source's attributes come from a HEAD here, not from its first
    /// part, which the destination may already hold.
    async fn resume_relay(
        &self,
        relay: &mut Relay,
        part_size: u64,
        kind: &mut ObjectKind,
        checkpoints: &Checkpoints,
        row: i64,
        saved: checkpoint::Upload,
    ) -> Result<Option<Started>> {
        let size = relay.size;
        // An upload this copy cannot go on with is aborted before another
        // begins. One that cannot be aborted keeps its record, which is all
        // that would find it again, and fails the object until it is gone:
        // beginning another would leave its parts billed with nothing left
        // to say so.
        let discard = || async {
            let aborted = self
                .discard_relay(&relay.key, &saved.upload_id, checkpoints, Some(row))
                .await;
            anyhow::ensure!(
                aborted,
                "the multipart upload {:?} that an earlier run left unfinished could not be aborted; let the copy abort it, or abort it with provider tools or a lifecycle rule, and rerun the command",
                saved.upload_id
            );
            Ok(())
        };
        if relay.etag.is_none() || relay.head.is_none() {
            match self.source_head(&relay.source_key, false).await? {
                // The saved upload may be of the object as it is, when the
                // size is a mapping's: the copy looks the object up and
                // comes back with its size.
                Some((object, _)) if object.size != size && relay.mapped_size => {
                    return Err(Resized(format!(
                        "S3 source object {:?} is not the size its mapping gave",
                        relay.source_key
                    ))
                    .into());
                }
                // The copy that begins afresh reports a source that changed
                // after it was listed.
                Some((object, _)) if object.size != size => {
                    discard().await?;
                    return Ok(None);
                }
                Some((object, head)) => {
                    relay.etag = Some(object.etag);
                    relay.head = Some(head);
                }
                None => {
                    let _ = discard().await;
                    return Err(anyhow::Error::new(Disappeared).context(format!(
                        "S3 source object {:?} is missing",
                        relay.source_key
                    )));
                }
            }
        }
        let (Some(etag), Some(head)) = (relay.etag.clone(), relay.head.clone()) else {
            unreachable!("a resumed copy knows its source's attributes")
        };
        let (head, check, stored) =
            match relay_metadata(&relay.key, size, head, None, self.relay_hash()) {
                Ok(metadata) => metadata,
                Err(error) => {
                    let _ = discard().await;
                    return Err(error);
                }
            };
        *kind = stored;
        let algorithm = self.relay_checksums();
        let headers = self.relay_headers(&head, relay.tags.as_deref());
        // The same source object, cut into the same parts, sent with the
        // same checksums, to make the same destination object.
        if saved.source_etag != etag
            || saved.source_size != size
            || saved.part_size != part_size
            || saved.checksum != checksum_name(algorithm)
            || saved.attributes != attributes_hash(&headers)
        {
            discard().await?;
            return Ok(None);
        }
        let listed = match self.uploaded_parts(&relay.key, &saved.upload_id).await? {
            Uploaded::Parts(listed) => listed,
            Uploaded::Gone => {
                checkpoints.remove_upload(row);
                return Ok(None);
            }
            Uploaded::Refused => {
                discard().await?;
                return Ok(None);
            }
        };
        // A part is the destination's when it lists the part as this copy
        // saved it: an ETag alone is opaque, and a part listed that no run
        // saved may be one whose upload never finished.
        let mut held = HashMap::new();
        for (number, part) in &saved.parts {
            let (Some((listed_etag, listed_checksum, listed_size)), Some(index)) = (
                listed.get(number),
                u64::try_from(*number).ok().and_then(|n| n.checked_sub(1)),
            ) else {
                continue;
            };
            if index >= size.div_ceil(part_size) {
                continue;
            }
            let length = part_size.min(size - index * part_size);
            let same_checksum = match algorithm {
                Algorithm::Sha256 => {
                    part.checksum_sha256.is_some() && *listed_checksum == part.checksum_sha256
                }
                Algorithm::Md5 | Algorithm::None => true,
            };
            if *listed_etag == part.etag
                && *listed_size == Some(length)
                && part.size == length
                && same_checksum
            {
                held.insert(
                    index,
                    CompletedPart::builder()
                        .part_number(*number)
                        .e_tag(listed_etag)
                        .set_checksum_sha256(
                            algorithm.header(Algorithm::Sha256, part.checksum_sha256.as_deref()),
                        )
                        .build(),
                );
            }
        }
        Ok(Some(Started {
            etag,
            upload: Upload::Left(saved.upload_id, row),
            check,
            first: None,
            held,
        }))
    }

    /// Every part the destination holds of a multipart upload. A request
    /// that may succeed later fails the copy and leaves the upload as it
    /// is, for a rerun.
    async fn uploaded_parts(&self, key: &str, upload_id: &str) -> Result<Uploaded> {
        let mut parts = HashMap::new();
        let mut marker: Option<String> = None;
        loop {
            let slot = self.tuning.requests.acquire().await;
            self.check_cancelled()?;
            let list = self
                .client
                .list_parts()
                .bucket(&self.options.bucket)
                .key(key)
                .upload_id(upload_id)
                .set_part_number_marker(marker.clone())
                .send();
            let output = match slot.run(list).await {
                Ok(output) => output,
                Err(error)
                    if error
                        .raw_response()
                        .is_some_and(|response| response.status().as_u16() == 404) =>
                {
                    return Ok(Uploaded::Gone)
                }
                Err(error) if retryable(&error) || self.cancelled.load(Relaxed) => {
                    return Err(client::request_error("S3 ListParts", error))
                        .context("list the parts of an unfinished multipart upload; rerun the command to resume it")
                }
                // Such as a policy that lets this copy upload parts but not
                // list them: no rerun could go on with the upload.
                Err(error) => {
                    self.progress.warning(&format!(
                        "cannot list the parts of the unfinished multipart upload of {key:?} ({}); uploading it again from the start",
                        aws_smithy_types::error::display::DisplayErrorContext(&error)
                    ));
                    return Ok(Uploaded::Refused);
                }
            };
            for part in output.parts() {
                if let (Some(number), Some(etag)) = (part.part_number(), part.e_tag()) {
                    parts.insert(
                        number,
                        (
                            etag.to_owned(),
                            part.checksum_sha256().map(str::to_owned),
                            part.size().and_then(|size| u64::try_from(size).ok()),
                        ),
                    );
                }
            }
            if output.is_truncated() != Some(true) {
                return Ok(Uploaded::Parts(parts));
            }
            let next = output
                .next_part_number_marker()
                .context("S3 parts listing omitted continuation")?
                .to_owned();
            anyhow::ensure!(
                marker.as_ref() != Some(&next),
                "S3 parts listing repeated its continuation marker"
            );
            marker = Some(next);
        }
    }

    /// Copy the parts the destination lacks, then complete the upload. Each part
    /// written is saved with the upload, where that is saved. `upload` is set to
    /// the upload's ID, and where it is saved, once it has begun.
    async fn relay_upload<'a>(
        &'a self,
        source: &'a Source,
        relay: &'a Relay,
        started: Started,
        part_size: u64,
        checkpoints: &'a Checkpoints,
        upload: &mut Option<(String, Option<i64>)>,
    ) -> std::result::Result<(), Stopped> {
        use futures_util::{future::BoxFuture, stream::FuturesUnordered};
        type Failed<T> = std::result::Result<T, Stopped>;
        let size = relay.size;
        let count = size.div_ceil(part_size);
        let length = move |index: u64| part_size.min(size - index * part_size);
        let (etag, mut held) = (started.etag, started.held);
        let (begun, wait_for_upload) = tokio::sync::watch::channel(None::<Arc<str>>);
        let mut beginning: Option<BoxFuture<'_, _>> = None;
        match started.upload {
            Upload::Left(id, row) => {
                begun.send_replace(Some(id.as_str().into()));
                *upload = Some((id, Some(row)));
            }
            Upload::New(headers) => {
                let begin = self.begin_upload(relay, &etag, part_size, headers, checkpoints);
                beginning = Some(Box::pin(begin));
            }
        }
        // With a hash to check, the parts pass through it in order. The hasher
        // comes back after each, unless it broke off.
        let check = started.check;
        let mut hasher = check.as_ref().map(|check| check.algorithm.hasher());
        let mut unhashed = std::collections::VecDeque::<Arriving>::new();
        let mut hashing: Option<BoxFuture<'_, Option<crate::hashing::Hasher>>> = None;
        let workers = self.part_workers().max(1);
        // Parts take their room in memory one at a time and in order, so
        // the earliest part an object waits for never waits behind its later
        // ones. Each is written while it is read, and gives up its room as soon
        // as it is written, and hashed.
        let mut room: Option<BoxFuture<'_, (u64, Result<tokio::sync::OwnedSemaphorePermit>)>> =
            None;
        let mut copying: FuturesUnordered<BoxFuture<'_, Failed<CompletedPart>>> =
            FuturesUnordered::new();
        let copy = |index: u64,
                    held: Option<CompletedPart>,
                    room: tokio::sync::OwnedSemaphorePermit,
                    answer: Option<(ByteStream, Reading)>,
                    unhashed: &mut std::collections::VecDeque<Arriving>| {
            let (intake, contents) = arriving(length(index), room);
            if check.is_some() {
                unhashed.push_back(contents.clone());
            }
            let part = Part {
                source,
                relay,
                etag: &etag,
                index,
                offset: index * part_size,
                length: length(index),
                held,
                upload: wait_for_upload.clone(),
            };
            Box::pin(self.relay_part(part, answer, intake, contents)) as BoxFuture<'_, _>
        };
        let mut next = 0;
        if let Some((body, reading, room)) = started.first {
            let answer = Some((body, reading));
            copying.push(copy(0, None, room, answer, &mut unhashed));
            next = 1;
        }
        let mut parts = Vec::new();
        let mut failure = None;
        loop {
            // A part the destination holds is not read again, unless the
            // source stores a hash: then the whole contents pass through it
            // here, as in a copy that was never interrupted, and a part held
            // is read for the hash alone.
            while check.is_none() && next < count {
                let Some(done) = held.remove(&next) else {
                    break;
                };
                self.progress
                    .bytes_unchanged
                    .fetch_add(length(next), Relaxed);
                parts.push(done);
                next += 1;
            }
            // Parts after a slow one stay in memory until they can be hashed,
            // which has to leave room for other objects.
            let admits = copying.len() < workers && unhashed.len() < workers.div_ceil(2);
            if room.is_none() && failure.is_none() && next < count && admits {
                let index = next;
                next += 1;
                room = Some(Box::pin(async move {
                    (index, source.buffer(length(index)).await)
                }));
            }
            if failure.is_some() {
                hashing = None;
                hasher = None;
            }
            if hashing.is_none() && !unhashed.is_empty() {
                if let Some(mut hasher) = hasher.take() {
                    let contents = unhashed.pop_front().unwrap();
                    hashing = Some(Box::pin(async move {
                        let whole = contents.each(|piece| hasher.update(piece)).await;
                        whole.then_some(hasher)
                    }));
                }
            }
            if beginning.is_none() && room.is_none() && copying.is_empty() && hashing.is_none() {
                break;
            }
            tokio::select! {
                begin = async { beginning.as_mut().unwrap().await }, if beginning.is_some() => {
                    beginning = None;
                    // Without an upload, there is nothing to finish.
                    let (id, row) = begin?;
                    begun.send_replace(Some(id.as_str().into()));
                    *upload = Some((id, row));
                }
                (index, granted) = async { room.as_mut().unwrap().await }, if room.is_some() => {
                    room = None;
                    if failure.is_none() {
                        let held = held.remove(&index);
                        copying.push(copy(index, held, granted?, None, &mut unhashed));
                    }
                }
                Some(copied) = copying.next(), if !copying.is_empty() => match copied {
                    Ok(completed) => {
                        if let (Some((_, Some(row))), Some(number), Some(etag)) =
                            (&*upload, completed.part_number(), completed.e_tag())
                        {
                            checkpoints.save_part(
                                *row,
                                number,
                                &checkpoint::Part {
                                    size: length(number as u64 - 1),
                                    etag: etag.to_owned(),
                                    checksum_sha256: completed.checksum_sha256().map(str::to_owned),
                                },
                            );
                        }
                        parts.push(completed);
                    }
                    Err(stopped) => Stopped::join(&mut failure, stopped),
                },
                hashed = async { hashing.as_mut().unwrap().await }, if hashing.is_some() => {
                    hashing = None;
                    hasher = hashed;
                }
            }
        }
        if let Some(stopped) = failure {
            return Err(stopped);
        }
        let mut completed = parts;
        if completed.len() as u64 != count {
            return Err(anyhow::anyhow!(
                "S3 copy of {:?} stopped before its last part",
                relay.source_key
            )
            .into());
        }
        if let (Some(hasher), Some(check)) = (hasher, check) {
            let computed = Digest::from_hash(check.algorithm, &hasher.finalize()).value;
            if computed != check.value {
                return Err(anyhow::anyhow!(
                    "the contents read from the source do not match the {} hash stored with it",
                    check.algorithm.as_str()
                )
                .into());
            }
        }
        self.check_cancelled()?;
        completed.sort_by_key(|part| part.part_number());
        let slot = self.tuning.requests.acquire().await;
        self.check_cancelled()?;
        let complete = self
            .client
            .complete_multipart_upload()
            .bucket(&self.options.bucket)
            .key(&relay.key)
            .set_upload_id(upload.as_ref().map(|(id, _)| id.clone()))
            .multipart_upload(
                CompletedMultipartUpload::builder()
                    .set_parts(Some(completed))
                    .build(),
            )
            .set_if_none_match(relay.must_be_new.then(|| "*".into()))
            .customize()
            .config_override(client::long_response_timeouts())
            .send();
        slot.run(complete).await.map(drop).map_err(|error| Stopped {
            transient: retryable(&error),
            error: client::request_error("S3 CompleteMultipartUpload", error)
                .context("complete multipart upload"),
        })
    }

    /// Read one part, unless `answer` brings it already, and write it while it
    /// arrives. All of it stays in `contents` until it is written, so that it
    /// can be sent again.
    async fn relay_part(
        &self,
        part: Part<'_>,
        answer: Option<(ByteStream, Reading)>,
        intake: Intake,
        contents: Arriving,
    ) -> std::result::Result<CompletedPart, Stopped> {
        let (body, reading) = match answer {
            Some(answer) => answer,
            None => {
                let mut reading = Reading::start(part.source).await;
                let (etag, range) = (Some(part.etag), (part.offset, part.length));
                let output = self
                    .ask_source(part.source, part.relay, etag, range, false, &mut reading)
                    .await?;
                (output.body, reading)
            }
        };
        let receive = self.receive(&part, body, reading, intake);
        if let Some(held) = part.held.clone() {
            receive.await?;
            self.progress
                .bytes_unchanged
                .fetch_add(part.length, Relaxed);
            return Ok(held);
        }
        // Whichever fails first says why, and ends the other.
        let ((), written) = tokio::try_join!(receive, self.write_part(&part, contents))?;
        Ok(written)
    }

    /// Write one part, as it arrives in `contents`.
    async fn write_part(
        &self,
        part: &Part<'_>,
        contents: Arriving,
    ) -> std::result::Result<CompletedPart, Stopped> {
        let (relay, number) = (part.relay, part.index as i32 + 1);
        let algorithm = self.relay_checksums();
        let checksum = checksum(&contents, algorithm).await?;
        let mut upload = part.upload.clone();
        let upload_id = upload.wait_for(Option::is_some).await;
        let upload_id = upload_id.map_err(anyhow::Error::from)?.clone().unwrap();
        // Under a limit for the requests to both services, writes that wait for
        // their part could take every place, and the reads would never get one.
        // An MD5 of the part has to go first.
        let mut wait_for_all =
            self.tuning.requests.shares_ceiling() || self.content_md5.load(Relaxed);
        if wait_for_all {
            contents.complete().await;
        }
        let sent = Arc::<std::sync::atomic::AtomicBool>::default();
        let mut slot = self.tuning.requests.acquire().await;
        let md5 = async {
            let md5 = self::checksum(&contents, Algorithm::Md5).await?;
            Ok(md5.unwrap())
        };
        let output = self
            .upload_request(
                &relay.key,
                Some(number),
                algorithm,
                checksum.as_deref(),
                &slot,
            )
            .send(md5, |content_md5| {
                let body = ByteStream::new(contents.body(sent.clone()));
                let (checksum, upload_id) = (checksum.as_deref(), &upload_id);
                // A service closes a connection on which nothing comes for a
                // while, as when the source is stuck. That costs one attempt.
                let wait_for_all = std::mem::replace(&mut wait_for_all, true);
                let contents = &contents;
                async move {
                    if wait_for_all {
                        contents.complete().await;
                    }
                    self.check_cancelled()?;
                    self.pace(part.length).await?;
                    Ok(self
                        .client
                        .upload_part()
                        .bucket(&self.options.bucket)
                        .key(&relay.key)
                        .upload_id(&**upload_id)
                        .part_number(number)
                        .body(body)
                        .content_length(part.length as i64)
                        .set_checksum_sha256(algorithm.header(Algorithm::Sha256, checksum))
                        .set_content_md5(content_md5)
                        .customize()
                        .config_override(client::upload_config())
                        .disable_payload_signing()
                        .send()
                        .await)
                }
            })
            .await?
            .map_err(|error| Stopped {
                transient: retryable(&error),
                error: client::request_error("S3 UploadPart", error)
                    .context(format!("upload part {number}")),
            })?;
        let sent = sent.load(Relaxed);
        if !sent {
            return Err(anyhow::anyhow!("S3 accepted a part before all of it was sent").into());
        }
        slot.completed(part.length);
        self.progress.add_bytes(part.length);
        Ok(CompletedPart::builder()
            .part_number(number)
            .e_tag(output.e_tag().context("S3 part omitted ETag")?)
            .set_checksum_sha256(algorithm.header(Algorithm::Sha256, checksum.as_deref()))
            .build())
    }

    /// Abort the multipart upload that an earlier run left unfinished for an
    /// object this run copies in one request, or leaves as it is: no run
    /// would go on with it, and its parts would stay billed.
    pub(super) async fn forget_relay(&self, source_key: &str, key: &str) {
        let Some(checkpoints) = self.earlier_checkpoints().await else {
            return;
        };
        if let Some((row, saved)) = checkpoints.left_upload(source_key, key) {
            self.discard_relay(key, &saved.upload_id, checkpoints, Some(row))
                .await;
        }
    }

    /// Abort an upload that no rerun will go on with, and forget it once the
    /// destination has: until then its record is what finds it again.
    /// Returns whether the destination holds it no longer.
    async fn discard_relay(
        &self,
        key: &str,
        upload_id: &str,
        checkpoints: &Checkpoints,
        row: Option<i64>,
    ) -> bool {
        let aborted = self.abort_relay(key, upload_id).await;
        if let Some(row) = row.filter(|_| aborted) {
            checkpoints.remove_upload(row);
        }
        aborted
    }

    /// Remove the parts of a copy that failed, which would otherwise stay
    /// billed in the destination bucket. Returns whether the destination
    /// holds them no longer.
    async fn abort_relay(&self, key: &str, upload_id: &str) -> bool {
        let slot = self.tuning.requests.acquire().await;
        let abort =
            crate::s3::cancel::abort_upload(&self.client, &self.options.bucket, key, upload_id);
        let Err(error) = slot.run(abort).await else {
            return true;
        };
        if error
            .raw_response()
            .is_some_and(|response| response.status().as_u16() == 404)
        {
            return true;
        }
        crate::output::diagnostic!(
            "syq: warning: could not abort the unfinished multipart upload of {key:?} ({}); remove it with provider tools or a lifecycle rule",
            aws_smithy_types::error::display::DisplayErrorContext(&error)
        );
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(metadata: Option<Metadata>) -> HeadObjectOutput {
        HeadObjectOutput::builder()
            .set_metadata(metadata.map(|metadata| metadata.encode()))
            .last_modified(aws_smithy_types::DateTime::from_secs(1_700_000_000))
            .build()
    }

    fn stored(kind: ObjectKind, algorithm: HashAlgorithm, body: &[u8]) -> Metadata {
        Metadata {
            kind,
            mode: 0o600,
            uid: 7,
            gid: 8,
            mtime: 5,
            nsec: 6,
            hash: Some(Digest::from_hash(algorithm, &algorithm.hash(body)).value),
            hash_algorithm: algorithm,
        }
    }

    #[test]
    fn objects_without_syq_metadata_get_their_time_and_hash() {
        let blake3 = HashAlgorithm::Blake3;
        let (written, check, kind) =
            relay_metadata("a/file", 3, head(None), Some(b"abc"), blake3).unwrap();
        assert!(check.is_none());
        assert_eq!(kind, ObjectKind::File);
        let metadata = Metadata::decode(written.metadata()).unwrap().unwrap();
        assert_eq!(metadata.kind, ObjectKind::File);
        assert_eq!(metadata.mode, 0o644);
        assert_eq!((metadata.mtime, metadata.nsec), (1_700_000_000, 0));
        assert_eq!(
            metadata.hash.as_deref(),
            Some(blake3::hash(b"abc").to_hex().as_str())
        );
        // A requested transfer algorithm chooses the hash a file gets.
        let (written, _, _) =
            relay_metadata("a/file", 3, head(None), Some(b"abc"), HashAlgorithm::Sha256).unwrap();
        let metadata = Metadata::decode(written.metadata()).unwrap().unwrap();
        assert_eq!(metadata.hash_algorithm, HashAlgorithm::Sha256);
        assert_eq!(
            metadata.hash,
            Some(Digest::hash_bytes(HashAlgorithm::Sha256, b"abc").value)
        );
        // A part-by-part copy cannot know the hash before it starts.
        let (written, check, _) = relay_metadata("a/file", 3, head(None), None, blake3).unwrap();
        assert!(check.is_none());
        assert!(Metadata::decode(written.metadata())
            .unwrap()
            .unwrap()
            .hash
            .is_none());
        let (written, _, kind) =
            relay_metadata("a/dir/", 0, head(None), Some(b""), blake3).unwrap();
        let metadata = Metadata::decode(written.metadata()).unwrap().unwrap();
        assert_eq!(
            (metadata.kind, metadata.mode, kind),
            (ObjectKind::Dir, 0o755, ObjectKind::Dir)
        );
        assert!(metadata.hash.is_none());
    }

    #[test]
    fn stored_hashes_are_kept_and_checked() {
        for algorithm in [HashAlgorithm::Blake3, HashAlgorithm::Sha256] {
            let source = stored(ObjectKind::File, algorithm, b"contents");
            let (written, check, _) = relay_metadata(
                "k",
                8,
                head(Some(source.clone())),
                Some(b"contents"),
                HashAlgorithm::Blake3,
            )
            .unwrap();
            assert!(check.is_none());
            assert_eq!(Metadata::decode(written.metadata()).unwrap(), Some(source));
            let error = relay_metadata(
                "k",
                8,
                head(Some(stored(ObjectKind::File, algorithm, b"other"))),
                Some(b"contents"),
                HashAlgorithm::Blake3,
            )
            .unwrap_err();
            assert!(error.to_string().contains("do not match"), "{error:#}");
            // In parts, the hash is checked once every part has been read.
            let (_, check, _) = relay_metadata(
                "k",
                8,
                head(Some(stored(ObjectKind::File, algorithm, b"contents"))),
                None,
                HashAlgorithm::Blake3,
            )
            .unwrap();
            let check = check.unwrap();
            assert_eq!(check.algorithm, algorithm);
            let mut hasher = algorithm.hasher();
            hasher.update(b"cont");
            hasher.update(b"ents");
            assert_eq!(
                Digest::from_hash(algorithm, &hasher.finalize()).value,
                check.value
            );
        }
    }

    #[test]
    fn symlinks_keep_their_kind_and_have_their_targets_checked() {
        let link = stored(ObjectKind::Symlink, HashAlgorithm::Blake3, b"target");
        let (written, _, kind) = relay_metadata(
            "link",
            6,
            head(Some(link.clone())),
            Some(b"target"),
            HashAlgorithm::Blake3,
        )
        .unwrap();
        assert_eq!(kind, ObjectKind::Symlink);
        assert_eq!(
            Metadata::decode(written.metadata()).unwrap(),
            Some(link.clone())
        );
        let changed = relay_metadata(
            "link",
            6,
            head(Some(stored(
                ObjectKind::Symlink,
                HashAlgorithm::Blake3,
                b"other",
            ))),
            Some(b"target"),
            HashAlgorithm::Blake3,
        )
        .unwrap_err();
        assert!(changed.to_string().contains("do not match"), "{changed:#}");
        // A symlink without a stored hash gets none.
        let mut unhashed = link;
        unhashed.hash = None;
        let (written, _, _) = relay_metadata(
            "link",
            6,
            head(Some(unhashed)),
            Some(b"target"),
            HashAlgorithm::Blake3,
        )
        .unwrap();
        assert!(Metadata::decode(written.metadata())
            .unwrap()
            .unwrap()
            .hash
            .is_none());
        // syq never stores a file or symlink under a marker key, nor a
        // directory under another.
        for (key, kind) in [
            ("a/", ObjectKind::File),
            ("a/", ObjectKind::Symlink),
            ("a", ObjectKind::Dir),
        ] {
            let mut metadata = stored(kind, HashAlgorithm::Blake3, b"");
            if kind == ObjectKind::Dir {
                metadata.hash = None;
            }
            assert!(
                relay_metadata(
                    key,
                    0,
                    head(Some(metadata)),
                    Some(b""),
                    HashAlgorithm::Blake3
                )
                .is_err(),
                "{key} {kind:?}"
            );
        }
    }
}
