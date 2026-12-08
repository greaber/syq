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
//! each pinned to the ETag the first one returned with `If-Match`, feed
//! UploadPart requests, and the parts pass through a hash of the whole
//! contents in order when the source stores one to check. A failed or
//! cancelled copy aborts its multipart upload.
use super::*;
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
    /// The memory budget, in [`BUFFER_UNIT`]s.
    units: u64,
}

/// The memory budget in [`BUFFER_UNIT`]s: [`BUFFER_BYTES`], or in a debug
/// build what `SYQ_TEST_S3_RELAY_BUFFER_BYTES` sets, so that tests can reach
/// its limit with small objects.
fn budget_units() -> u64 {
    #[cfg(debug_assertions)]
    if let Some(bytes) = std::env::var("SYQ_TEST_S3_RELAY_BUFFER_BYTES")
        .ok()
        .and_then(|bytes| bytes.parse::<u64>().ok())
    {
        return (bytes / BUFFER_UNIT).clamp(1, BUFFER_UNITS);
    }
    BUFFER_UNITS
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
            tuning: crate::s3::tuning::Tuning::new(&options, args, control, outage.clone()),
            options,
            client,
            outage,
            checksum_unsupported: Default::default(),
            buffers: Arc::new(tokio::sync::Semaphore::new(budget_units() as usize)),
            units: budget_units(),
        })
    }

    /// Room in memory for `bytes` of object data.
    async fn buffer(&self, bytes: u64) -> Result<tokio::sync::OwnedSemaphorePermit> {
        let units = bytes.div_ceil(BUFFER_UNIT).clamp(1, self.units) as u32;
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
}

/// A part of an unfinished upload, as the destination lists it.
struct ListedPart {
    etag: String,
    length: u64,
    checksum: Option<String>,
}

/// A hash of the headers that give a destination object its attributes,
/// which a continued upload must still give it.
fn attributes_fingerprint(headers: &[(String, String)]) -> String {
    let mut sorted: Vec<_> = headers.iter().collect();
    sorted.sort();
    let mut hash = blake3::Hasher::new();
    for (name, value) in sorted {
        for field in [name, value] {
            hash.update(&(field.len() as u64).to_le_bytes());
            hash.update(field.as_bytes());
        }
    }
    hash.finalize().to_hex().to_string()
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
/// failing as soon as it holds more.
async fn read_body(mut body: ByteStream, length: u64) -> Result<bytes::Bytes> {
    let mut buffer = Vec::with_capacity(length as usize);
    while let Some(chunk) = body.try_next().await? {
        anyhow::ensure!(
            buffer.len() + chunk.len() <= length as usize,
            "S3 GET returned more than the {length} bytes it announced"
        );
        buffer.extend_from_slice(&chunk);
    }
    Ok(buffer.into())
}

fn content_md5(bytes: &[u8]) -> String {
    use base64::Engine as _;
    use md5::Digest as _;
    base64::engine::general_purpose::STANDARD.encode(md5::Md5::digest(bytes))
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
        let budget = source.units * BUFFER_UNIT;
        anyhow::ensure!(
            part_size <= budget,
            "parts of {part_size} bytes do not fit the {budget}-byte memory budget of a copy between services"
        );
        let _interval = self.progress.copying_interval();
        let result = if relay.size <= part_size {
            self.relay_single(source, relay, kind).await
        } else {
            self.relay_parts(source, relay, part_size, kind).await
        };
        match result {
            Err((error, key)) => Err(self.archive_error(&key, error).await),
            Ok(copied) => Ok(copied),
        }
    }

    /// Wait `delay`, or less once the copy is cancelled, so that a cancelled
    /// copy still aborts its multipart uploads within the grace that
    /// cancellation leaves them.
    async fn wait_unless_cancelled(&self, delay: std::time::Duration) {
        let notified = self.cancel_wake.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.cancelled.load(Relaxed) {
            return;
        }
        tokio::select! {
            () = tokio::time::sleep(delay) => {}
            () = notified => {}
        }
    }

    /// The checksum each write sends: none over HTTPS unless
    /// `--integrity-checking` asks for a transfer check, as for uploads that
    /// another machine signs. Plain HTTP sends Content-MD5 regardless.
    fn relay_checksums(&self) -> Algorithm {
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

    /// Read `length` bytes of the source object from `offset`, or with
    /// `whole`, the whole object, pinned to `etag` when given. A service
    /// error is retried within the source's retries, like a failed body.
    async fn read_source(
        &self,
        source: &Source,
        relay: &Relay,
        etag: Option<&str>,
        offset: u64,
        length: u64,
        whole: bool,
    ) -> Result<(GetObjectOutput, bytes::Bytes)> {
        let bucket = self.options.route.source_bucket().unwrap();
        let range = (!whole).then(|| format!("bytes={}-{}", offset, offset + length - 1));
        let expected_range =
            (!whole).then(|| format!("bytes {}-{}/{}", offset, offset + length - 1, relay.size));
        let mut attempt = 0;
        loop {
            let mut slot = source.tuning.requests.acquire().await;
            self.check_cancelled()?;
            let sent = source
                .client
                .get_object()
                .bucket(bucket)
                .key(&relay.source_key)
                .set_version_id(relay.version.clone())
                .set_if_match(etag.map(str::to_owned))
                .set_range(range.clone())
                .customize()
                .config_override(client::without_sdk_retries())
                .send()
                .await;
            let failure = match sent {
                Ok(mut output) => {
                    client::check_version(relay.version.as_deref(), output.version_id())?;
                    if output.content_length() != Some(length as i64)
                        || output.content_range() != expected_range.as_deref()
                    {
                        source.outage.responded();
                        bail!(
                            "S3 source object {:?} changed during the copy: expected {length} bytes at offset {offset} of {}; rerun the command",
                            relay.source_key,
                            relay.size
                        );
                    }
                    let body = std::mem::replace(&mut output.body, ByteStream::from_static(b""));
                    // One buffer of the expected length, which the memory
                    // budget counts, holds the body as it arrives.
                    match read_body(body, length).await {
                        Ok(bytes) if bytes.len() as u64 == length => {
                            slot.completed(length);
                            source.outage.responded();
                            return Ok((output, bytes));
                        }
                        Ok(bytes) => anyhow::anyhow!(
                            "S3 GET returned {} bytes of {length} for {:?}",
                            bytes.len(),
                            relay.source_key
                        ),
                        Err(error) => {
                            error.context(format!("S3 GET of {:?} failed", relay.source_key))
                        }
                    }
                }
                Err(error) => {
                    let status = error.raw_response().map(|r| r.status().as_u16());
                    if status == Some(412) {
                        source.outage.responded();
                        bail!(
                            "S3 source object {:?} changed during the copy; rerun the command",
                            relay.source_key
                        );
                    }
                    if attempt < self.source_retries() && retryable(&error) {
                        self.wait_unless_cancelled(crate::s3::retry::error_delay(attempt, &error))
                            .await;
                        attempt += 1;
                        continue;
                    }
                    if !crate::s3::retry::permanent(&error) {
                        source.outage.failed(retryable(&error));
                    }
                    return Err(client::get_error(error));
                }
            };
            // The response failed after its headers arrived.
            if attempt >= self.source_retries() {
                source.outage.exhausted();
                return Err(failure);
            }
            self.wait_unless_cancelled(crate::s3::retry::delay(attempt, false))
                .await;
            attempt += 1;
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
            .read_source(source, &relay, etag.as_deref(), 0, size, true)
            .await?;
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
        self.upload_request(&relay.key, None, algorithm, checksum.as_deref())
            .send(async move { Ok(content_md5(&md5_body)) }, |content_md5| {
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
                        .config_override(client::without_sdk_retries())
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
            .map_err(|error| error.into_service_error())
            .context("S3 PUT failed")?;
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
        anyhow::ensure!(
            count <= 10_000,
            "{:?} needs {count} parts of {part_size} bytes; S3 allows 10,000",
            relay.source_key
        );
        let first_buffer = source.buffer(part_size).await?;
        let (output, first) = self
            .read_source(source, &relay, relay.etag.as_deref(), 0, part_size, false)
            .await?;
        let etag = match relay.etag.take() {
            Some(etag) => etag,
            None => output.e_tag().context("S3 GET omitted ETag")?.to_owned(),
        };
        let head = match relay.head.take() {
            Some(head) => head,
            None => head_from_get(&output),
        };
        let (head, check, stored) =
            relay_metadata(&relay.key, size, head, None, self.relay_hash())?;
        *kind = stored;
        let headers = self.relay_headers(&head, relay.tags.as_deref());
        // A copy that keeps a recovery record continues the upload an
        // interrupted run of it left, if the source is unchanged.
        let checkpoint = self
            .checkpoint
            .get()
            .filter(|checkpoint| checkpoint.active())
            .cloned();
        let fingerprint = attributes_fingerprint(&headers);
        let started = crate::s3::checkpoint::RelayUpload {
            upload_id: String::new(),
            source_etag: etag.clone(),
            fingerprint,
            size,
            part_size,
            parts: BTreeMap::new(),
        };
        let resumed = match &checkpoint {
            // A failure to learn what the destination holds, other than the
            // upload being gone, leaves the upload and its record for a
            // rerun.
            Some(checkpoint) => {
                self.resumable_relay(checkpoint, &relay.key, &started)
                    .await?
            }
            None => None,
        };
        let (upload_id, done) = match resumed {
            Some(resumed) => resumed,
            None => (self.start_relay(&relay, headers).await?, BTreeMap::new()),
        };
        let recorded = checkpoint.filter(|checkpoint| {
            !done.is_empty()
                || checkpoint.start_upload(
                    &relay.key,
                    &crate::s3::checkpoint::RelayUpload {
                        upload_id: upload_id.clone(),
                        ..started.clone()
                    },
                )
        });
        let result = self
            .relay_upload(
                source,
                &relay,
                &etag,
                &upload_id,
                part_size,
                (first, first_buffer),
                check,
                &done,
                recorded.as_deref(),
            )
            .await;
        match (&result, &recorded) {
            (Ok(()), Some(checkpoint)) => checkpoint.forget_upload(&relay.key),
            // An interrupted copy keeps its upload for the rerun.
            (Err(_), Some(_)) if self.cancelled.load(Relaxed) => {}
            (Err(_), recorded) => {
                self.abort_relay(&relay.key, &upload_id).await;
                if let Some(checkpoint) = recorded {
                    checkpoint.forget_upload(&relay.key);
                }
            }
            (Ok(()), None) => {}
        }
        result.map(|()| size)
    }

    /// Start the multipart upload of `relay`, with the destination
    /// attributes `headers` give it.
    async fn start_relay(&self, relay: &Relay, headers: Vec<(String, String)>) -> Result<String> {
        let upload_id = {
            let _slot = self.tuning.requests.acquire().await;
            self.check_cancelled()?;
            self.client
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
                .send()
                .await
                .map_err(|error| error.into_service_error())
                .context("start multipart upload")?
                .upload_id
                .context("S3 omitted the multipart upload ID")?
        };
        Ok(upload_id)
    }

    /// The upload an earlier run of this copy left for `key`, and the parts
    /// of it the destination still holds, when it copied the same source
    /// object, with the same attributes, in the same parts. Otherwise remove
    /// what is left of it. Fails, keeping the upload and its record, when
    /// the destination cannot say whether it still holds the upload.
    async fn resumable_relay(
        &self,
        checkpoint: &crate::s3::checkpoint::Checkpoint,
        key: &str,
        expected: &crate::s3::checkpoint::RelayUpload,
    ) -> Result<Option<(String, BTreeMap<i32, CompletedPart>)>> {
        let Some(recorded) = checkpoint.upload(key) else {
            return Ok(None);
        };
        let listed = if recorded.source_etag == expected.source_etag
            && recorded.fingerprint == expected.fingerprint
            && recorded.size == expected.size
            && recorded.part_size == expected.part_size
        {
            self.relay_parts_listed(key, &recorded.upload_id).await?
        } else {
            None
        };
        let Some(listed) = listed else {
            self.abort_relay(key, &recorded.upload_id).await;
            checkpoint.forget_upload(key);
            return Ok(None);
        };
        let done: BTreeMap<_, _> = recorded
            .parts
            .into_iter()
            .filter(|(number, part)| {
                listed.get(number).is_some_and(|listed| {
                    listed.etag == part.etag
                        && listed.length == part.length
                        && (listed.checksum.is_none()
                            || part.checksum.is_empty()
                            || listed.checksum.as_deref() == Some(part.checksum.as_str()))
                })
            })
            .map(|(number, part)| {
                let completed = CompletedPart::builder()
                    .part_number(number)
                    .e_tag(part.etag)
                    .set_checksum_sha256(Some(part.checksum).filter(|sum| !sum.is_empty()))
                    .build();
                (number, completed)
            })
            .collect();
        if self.args.verbose > 0 {
            self.progress.println(&format!(
                "continuing the upload of {key} with {} of its parts",
                done.len()
            ));
        }
        Ok(Some((recorded.upload_id, done)))
    }

    /// The parts the destination holds of an upload, or `None` when it no
    /// longer has the upload, which expired or was aborted.
    async fn relay_parts_listed(
        &self,
        key: &str,
        upload_id: &str,
    ) -> Result<Option<HashMap<i32, ListedPart>>> {
        let mut parts = HashMap::new();
        let mut marker: Option<String> = None;
        loop {
            let _slot = self.tuning.requests.acquire().await;
            self.check_cancelled()?;
            let sent = self
                .client
                .list_parts()
                .bucket(&self.options.bucket)
                .key(key)
                .upload_id(upload_id)
                .set_part_number_marker(marker.clone())
                .send()
                .await;
            let page = match sent {
                Ok(page) => page,
                Err(error)
                    if error
                        .raw_response()
                        .is_some_and(|r| r.status().as_u16() == 404)
                        || aws_sdk_s3::error::ProvideErrorMetadata::code(&error)
                            == Some("NoSuchUpload") =>
                {
                    return Ok(None);
                }
                Err(error) => {
                    return Err(anyhow::Error::from(error.into_service_error())
                        .context("list the parts of an unfinished upload"))
                }
            };
            for part in page.parts() {
                if let (Some(number), Some(etag), Some(length)) =
                    (part.part_number(), part.e_tag(), part.size())
                {
                    parts.insert(
                        number,
                        ListedPart {
                            etag: etag.to_owned(),
                            length: length.max(0) as u64,
                            checksum: part.checksum_sha256().map(str::to_owned),
                        },
                    );
                }
            }
            marker = match page.next_part_number_marker() {
                Some(next)
                    if page.is_truncated() == Some(true) && marker.as_deref() != Some(next) =>
                {
                    Some(next.to_owned())
                }
                _ => return Ok(Some(parts)),
            };
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn relay_upload<'a>(
        &'a self,
        source: &'a Source,
        relay: &'a Relay,
        etag: &'a str,
        upload_id: &'a str,
        part_size: u64,
        first: (bytes::Bytes, tokio::sync::OwnedSemaphorePermit),
        check: Option<Digest>,
        done: &'a BTreeMap<i32, CompletedPart>,
        record: Option<&'a crate::s3::checkpoint::Checkpoint>,
    ) -> Result<()> {
        use futures_util::{
            future::BoxFuture,
            stream::{FuturesOrdered, FuturesUnordered},
        };
        type Read = (u64, bytes::Bytes, tokio::sync::OwnedSemaphorePermit);
        let size = relay.size;
        let count = size.div_ceil(part_size);
        let mut hasher = check.as_ref().map(|digest| digest.algorithm.hasher());
        if let Some(hasher) = hasher.as_mut() {
            hasher.update(&first.0);
        }
        let workers = self.part_workers().max(1);
        let part = move |index: u64,
                         bytes: bytes::Bytes,
                         buffer: tokio::sync::OwnedSemaphorePermit|
              -> BoxFuture<'a, Result<CompletedPart>> {
            Box::pin(self.relay_part(relay, upload_id, index as i32 + 1, bytes, buffer, record))
        };
        // A part an earlier run uploaded is not sent again. It is read only
        // when the whole contents must pass through a hash.
        let earlier = |index: u64| done.get(&(index as i32 + 1));
        // Parts take their room in memory one at a time and in order, so
        // the earliest part an object waits for never waits behind its later
        // ones. They are read in parallel, hashed in order, and written in
        // parallel.
        let mut room: Option<BoxFuture<'a, (u64, Result<tokio::sync::OwnedSemaphorePermit>)>> =
            None;
        let mut reads: FuturesOrdered<BoxFuture<'a, Result<Read>>> = FuturesOrdered::new();
        let mut writes: FuturesUnordered<BoxFuture<'a, Result<CompletedPart>>> =
            FuturesUnordered::new();
        let mut parts = Vec::new();
        match earlier(0) {
            // Its room in memory goes back at once, for the parts to send.
            Some(completed) => {
                parts.push(completed.clone());
                self.progress.add_bytes(first.0.len() as u64);
                drop(first);
            }
            None => writes.push(part(0, first.0, first.1)),
        }
        let mut next = 1;
        let mut failure = None;
        loop {
            while hasher.is_none() && next < count {
                let Some(completed) = earlier(next) else {
                    break;
                };
                parts.push(completed.clone());
                self.progress
                    .add_bytes(part_size.min(size - next * part_size));
                next += 1;
            }
            if room.is_none()
                && failure.is_none()
                && next < count
                && reads.len() < workers
                && writes.len() < workers
            {
                let index = next;
                next += 1;
                let length = part_size.min(size - index * part_size);
                room = Some(Box::pin(
                    async move { (index, source.buffer(length).await) },
                ));
            }
            if room.is_none() && reads.is_empty() && writes.is_empty() {
                break;
            }
            tokio::select! {
                (index, buffer) = async { room.as_mut().unwrap().await }, if room.is_some() => {
                    room = None;
                    if failure.is_some() {
                        continue;
                    }
                    reads.push_back(Box::pin(async move {
                        let buffer = buffer?;
                        let offset = index * part_size;
                        let length = part_size.min(size - offset);
                        let (_, bytes) = self
                            .read_source(source, relay, Some(etag), offset, length, false)
                            .await?;
                        Ok((index, bytes, buffer))
                    }));
                }
                Some(read) = reads.next(), if !reads.is_empty() => match read {
                    Ok((index, bytes, buffer)) => {
                        if let Some(hasher) = hasher.as_mut() {
                            hasher.update(&bytes);
                        }
                        match earlier(index) {
                            Some(completed) => {
                                parts.push(completed.clone());
                                self.progress.add_bytes(bytes.len() as u64);
                            }
                            None => writes.push(part(index, bytes, buffer)),
                        }
                    }
                    Err(error) => {
                        failure.get_or_insert(error);
                    }
                },
                Some(written) = writes.next(), if !writes.is_empty() => match written {
                    Ok(completed) => parts.push(completed),
                    Err(error) => {
                        failure.get_or_insert(error);
                    }
                },
            }
        }
        if let Some(error) = failure {
            return Err(error);
        }
        let mut completed = parts;
        anyhow::ensure!(
            completed.len() as u64 == count,
            "S3 copy of {:?} stopped before its last part",
            relay.source_key
        );
        if let (Some(hasher), Some(check)) = (hasher, check) {
            let computed = Digest::from_hash(check.algorithm, &hasher.finalize()).value;
            anyhow::ensure!(
                computed == check.value,
                "the contents read from the source do not match the {} hash stored with it",
                check.algorithm.as_str()
            );
        }
        self.check_cancelled()?;
        completed.sort_by_key(|part| part.part_number());
        let _slot = self.tuning.requests.acquire().await;
        let complete = self
            .client
            .complete_multipart_upload()
            .bucket(&self.options.bucket)
            .key(&relay.key)
            .upload_id(upload_id)
            .multipart_upload(
                CompletedMultipartUpload::builder()
                    .set_parts(Some(completed))
                    .build(),
            )
            .set_if_none_match(relay.must_be_new.then(|| "*".into()))
            .send();
        // The SDK's retry waits outlast cancellation by the abort grace;
        // stop at cancellation itself, so that the abort still fits in it.
        let cancelled = self.cancel_wake.notified();
        tokio::pin!(cancelled);
        cancelled.as_mut().enable();
        self.check_cancelled()?;
        tokio::select! {
            result = complete => {
                result
                    .map_err(|error| error.into_service_error())
                    .context("complete multipart upload")?;
            }
            () = cancelled => bail!("S3 copy cancelled"),
        }
        Ok(())
    }

    /// Write one part, then give up its room in memory.
    async fn relay_part(
        &self,
        relay: &Relay,
        upload_id: &str,
        number: i32,
        bytes: bytes::Bytes,
        _buffer: tokio::sync::OwnedSemaphorePermit,
        record: Option<&crate::s3::checkpoint::Checkpoint>,
    ) -> Result<CompletedPart> {
        let length = bytes.len() as u64;
        let algorithm = self.relay_checksums();
        let checksum = match algorithm {
            Algorithm::None => None,
            _ => {
                let hashed = bytes.clone();
                tokio::task::spawn_blocking(move || algorithm.digest(&hashed)).await?
            }
        };
        let mut slot = self.tuning.requests.acquire().await;
        let md5_bytes = bytes.clone();
        let output = self
            .upload_request(&relay.key, Some(number), algorithm, checksum.as_deref())
            .send(async move { Ok(content_md5(&md5_bytes)) }, |content_md5| {
                let body = bytes.clone();
                let checksum = checksum.as_deref();
                async move {
                    self.check_cancelled()?;
                    self.pace(length).await?;
                    Ok(self
                        .client
                        .upload_part()
                        .bucket(&self.options.bucket)
                        .key(&relay.key)
                        .upload_id(upload_id)
                        .part_number(number)
                        .body(ByteStream::from(body))
                        .content_length(length as i64)
                        .set_checksum_sha256(algorithm.header(Algorithm::Sha256, checksum))
                        .set_content_md5(content_md5)
                        .customize()
                        .config_override(client::without_sdk_retries())
                        .disable_payload_signing()
                        .send()
                        .await)
                }
            })
            .await?
            .map_err(|error| error.into_service_error())
            .with_context(|| format!("upload part {number}"))?;
        slot.completed(length);
        self.progress.add_bytes(length);
        let etag = output.e_tag().context("S3 part omitted ETag")?;
        let checksum = algorithm.header(Algorithm::Sha256, checksum.as_deref());
        if let Some(record) = record {
            record.add_part(
                &relay.key,
                number,
                &crate::s3::checkpoint::RecordedPart {
                    etag: etag.to_owned(),
                    length,
                    checksum: checksum.clone().unwrap_or_default(),
                },
            );
        }
        Ok(CompletedPart::builder()
            .part_number(number)
            .e_tag(etag)
            .set_checksum_sha256(checksum)
            .build())
    }

    /// Remove the parts of a copy that failed, which would otherwise stay
    /// billed in the destination bucket.
    async fn abort_relay(&self, key: &str, upload_id: &str) {
        let _slot = self.tuning.requests.acquire().await;
        if let Err(error) = self
            .client
            .abort_multipart_upload()
            .bucket(&self.options.bucket)
            .key(key)
            .upload_id(upload_id)
            .send()
            .await
        {
            if error
                .raw_response()
                .is_none_or(|response| response.status().as_u16() != 404)
            {
                crate::output::diagnostic!(
                    "syq: warning: could not abort the unfinished multipart upload of {key:?} ({}); remove it with provider tools or a lifecycle rule",
                    aws_smithy_types::error::display::DisplayErrorContext(&error)
                );
            }
        }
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
