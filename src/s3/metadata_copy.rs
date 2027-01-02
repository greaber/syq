//! Server-side object copies: a single CopyObject, or a multipart upload whose
//! parts are UploadPartCopy requests. They change metadata by copying an object
//! onto itself, and copy between keys or buckets. Each copy is described once,
//! and the same description is authorized and executed, so receivers whose
//! requests must all be authorized before the source connection closes sign
//! exactly what is later sent.
use super::{
    authorization::Unsigned, client, condition::Condition, google::IF_GENERATION, transfer::LASTS,
    tuning::Slot,
};
use anyhow::{Context, Result};
use aws_sdk_s3::{
    operation::head_object::HeadObjectOutput,
    types::{CompletedMultipartUpload, CompletedPart, Tag},
    Client,
};
use futures_util::{stream, StreamExt};
use std::{
    collections::{BTreeMap, HashMap},
    future::Future,
    sync::atomic::{AtomicBool, Ordering::Relaxed},
};

const SINGLE_LIMIT: u64 = 5 * 1024 * 1024 * 1024;

const IF_MATCH: &str = "x-amz-copy-source-if-match";

/// The headers of a copy request that only a single CopyObject or
/// UploadPartCopy takes, not CreateMultipartUpload.
const COPY_HEADERS: [&str; 4] = [
    "x-amz-copy-source",
    IF_MATCH,
    "x-amz-metadata-directive",
    "x-amz-tagging-directive",
];

/// The largest object that `options` have copied in one request, where its parts
/// would be of `part_size`. Google Cloud Storage takes one of any size, and cannot
/// copy parts.
pub(super) fn single_limit(options: &super::Options, part_size: u64) -> u64 {
    if options.is_google() {
        u64::MAX
    } else if options.automatic_part_size {
        SINGLE_LIMIT
    } else {
        part_size.min(SINGLE_LIMIT)
    }
}

pub(super) struct Desired {
    pub head: HeadObjectOutput,
    /// None keeps destination tags; Some(empty) removes them all.
    pub tags: Option<Vec<Tag>>,
}

/// The `x-amz-copy-source` header for an object. Backblaze B2 looks for the
/// bucket under the name as it is written there, so characters that need no
/// encoding, such as the hyphen, must stay as they are.
pub(super) fn copy_source(bucket: &str, key: &str, version: Option<&str>) -> String {
    const UNSAFE: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'_')
        .remove(b'.')
        .remove(b'~');
    let encode = |text| percent_encoding::utf8_percent_encode(text, UNSAFE);
    let mut source = format!("{}/{}", encode(bucket), encode(key));
    if let Some(version) = version {
        source.push_str(&format!("?versionId={}", encode(version)));
    }
    source
}

/// Tags as the `x-amz-tagging` header value.
pub(super) fn encode_tags<'a>(tags: impl IntoIterator<Item = &'a Tag>) -> String {
    let mut encoded = url::form_urlencoded::Serializer::new(String::new());
    for tag in tags {
        encoded.append_pair(tag.key(), tag.value());
    }
    encoded.finish().replace('+', "%20")
}

/// The object attributes a copy that replaces metadata repeats: content
/// headers, user metadata and the website redirect. Storage class and
/// encryption depend on the kind of copy.
pub(super) fn object_headers(desired: &HeadObjectOutput) -> BTreeMap<String, String> {
    let mut headers = BTreeMap::new();
    for (name, value) in desired.metadata().into_iter().flat_map(|m| m.iter()) {
        headers.insert(format!("x-amz-meta-{name}"), value.clone());
    }
    for (name, value) in [
        ("content-type", desired.content_type()),
        ("content-encoding", desired.content_encoding()),
        ("content-language", desired.content_language()),
        ("content-disposition", desired.content_disposition()),
        ("cache-control", desired.cache_control()),
        // Expires is an opaque HTTP hint. Providers can retain values such as
        // "0" which the SDK's typed date setter cannot represent.
        ("expires", desired.expires_string()),
        (
            "x-amz-website-redirect-location",
            desired.website_redirect_location(),
        ),
    ] {
        if let Some(value) = value {
            headers.insert(name.to_owned(), value.to_owned());
        }
    }
    headers
}

/// Part numbers and inclusive byte ranges of a multipart copy.
fn parts(size: u64, part_size: u64) -> impl Iterator<Item = (i32, u64, u64)> {
    (0..size.div_ceil(part_size)).map(move |index| {
        let start = index * part_size;
        let end = (start + part_size).min(size) - 1;
        ((index + 1) as i32, start, end)
    })
}

#[derive(Clone)]
struct Multipart {
    id: String,
    part_size: u64,
}

/// A source to look at once more when all parts are copied, since the service copies each
/// from whatever is there. Tigris does, although it keeps the condition for a copy in one
/// request.
#[derive(Clone)]
struct CheckedLast {
    head: Unsigned,
    /// When it was stored, in seconds. Someone can replace an object and put it back.
    stored: i64,
}

#[derive(Clone)]
pub(crate) struct Prepared {
    /// The single CopyObject request. A multipart copy takes its copy source
    /// and source condition for every part.
    request: Unsigned,
    /// The ETag of the source.
    etag: String,
    /// Whether the request names the version of its source, which is gone once
    /// another object replaces it.
    by_version: bool,
    pub(super) size: u64,
    /// The condition CompleteMultipartUpload carries in place of the single
    /// request's own destination condition.
    complete: Option<Condition>,
    multipart: Option<Multipart>,
    checked_last: Option<Box<CheckedLast>>,
    /// The user metadata of the copy, if it is to be looked for once it is complete, and whether
    /// that is so even if a single request does not [take long](LASTS).
    looked_for: Option<(HashMap<String, String>, bool)>,
    /// Held while this goes in parts, though [one request](Self::go_in_one) would do.
    pub(super) turn: Option<std::sync::Arc<tokio::sync::OwnedSemaphorePermit>>,
}

impl Prepared {
    /// The caller holds its request permit during setup.
    pub(super) async fn prepare(
        client: &Client,
        options: &super::Options,
        key: &str,
        head: &HeadObjectOutput,
        metadata: HashMap<String, String>,
        part_size: u64,
        single_limit: u64,
    ) -> Result<Self> {
        let mut desired = head.clone();
        desired.metadata = Some(metadata);
        Self::prepare_selected(
            client,
            options,
            key,
            head,
            Desired {
                head: desired,
                tags: None,
            },
            part_size,
            single_limit,
        )
        .await
    }

    /// A metadata update: a copy of the object onto itself.
    pub(super) async fn prepare_selected(
        client: &Client,
        options: &super::Options,
        key: &str,
        head: &HeadObjectOutput,
        desired: Desired,
        part_size: u64,
        single_limit: u64,
    ) -> Result<Self> {
        let size = u64::try_from(head.content_length().context("S3 omitted object size")?)?;
        let bucket = &options.bucket;
        // A metadata update is a self-copy, so it takes the object-writing headers.
        let overrides = options.headers_for("PUT", []).cloned().collect::<Vec<_>>();
        let mut request =
            client::metadata_update_request(bucket, key, head, &desired.head, &overrides)?;
        if let Some(tags) = &desired.tags {
            request = request
                .header("x-amz-tagging-directive", "REPLACE")
                .header("x-amz-tagging", &encode_tags(tags));
        }
        let unchanged = Condition::Etag(request.headers[IF_MATCH].clone());
        let mut prepared = Self::new(request, size, Some(unchanged));
        if prepared.needs_version(options) {
            let version = prepared.name_version(client, (bucket, key)).await?;
            // A bucket that keeps old versions would copy this one also after another
            // client has replaced it, and bring it back.
            if let Some(version) = version {
                let headers = &mut prepared.request.headers;
                headers.insert(IF_GENERATION.into(), version);
            }
        }
        if size <= single_limit {
            return Ok(prepared);
        }
        // Enlarge parts for large objects without depending on upload tuning.
        let part_size = part_size.max(size.div_ceil(10_000)).max(5 << 20);
        let tagging = async {
            Ok(if let Some(tags) = &desired.tags {
                encode_tags(tags)
            } else if head.tag_count() == Some(0) || options.is_cloudflare() {
                // Cloudflare R2 has no tags, and refuses the question.
                String::new()
            } else {
                let tags = client
                    .get_object_tagging()
                    .bucket(bucket)
                    .key(key)
                    .set_version_id(head.version_id().map(str::to_owned))
                    .send()
                    .await
                    .context("read destination tags before updating metadata")?;
                encode_tags(tags.tag_set())
            })
        };
        let mut headers = prepared.request.headers.clone();
        headers.retain(|name, _| !COPY_HEADERS.contains(&name.as_str()));
        prepared
            .start_multipart(client, bucket, part_size, headers, tagging)
            .await?;
        Ok(prepared)
    }

    /// A copy whose single form is `request`, of a source that it names by its ETag.
    /// `complete` is the condition a multipart form completes under.
    pub(super) fn new(request: Unsigned, size: u64, complete: Option<Condition>) -> Self {
        let etag = request.headers[IF_MATCH].clone();
        Self {
            request,
            etag,
            by_version: false,
            size,
            complete,
            multipart: None,
            checked_last: None,
            looked_for: None,
            turn: None,
        }
    }

    /// Copy parts only from the object that this names, `source` in `bucket`, also where
    /// the service doesn't see to that. `own` is the bucket that this copies to. An
    /// update of an object in place needs no more: the request that completes it has a
    /// condition for the same object.
    ///
    /// This looks at the present object, also where the bucket keeps old versions.
    pub(super) fn check_last(&mut self, bucket: &str, source: &client::Object, own: &str) {
        self.checked_last = Some(Box::new(CheckedLast {
            head: Unsigned::new("HEAD", &source.key).bucket(bucket, own),
            stored: source.mtime,
        }));
    }

    /// Fail if the copy, which gets this user `metadata`, is complete, but
    /// [not there](super::multipart::Superseded). If a single request does not [take long](LASTS),
    /// that is only seen to `in_any_case`.
    pub(super) fn look_for_it(&mut self, metadata: HashMap<String, String>, in_any_case: bool) {
        self.looked_for = Some((metadata, in_any_case));
    }
    /// Look for a copy that is to be looked for even if it does not take long.
    pub(super) fn look_in_any_case(&mut self) {
        if let Some((_, in_any_case)) = &mut self.looked_for {
            *in_any_case = true;
        }
    }

    /// Whether the service cannot tell the source by its ETag. Google Cloud Storage
    /// refuses any but an MD5 digest there. But it copies the version of an object
    /// that a request names, and no other.
    pub(super) fn needs_version(&self, options: &super::Options) -> bool {
        options.is_google() && !super::seen::can_be_md5(&self.etag)
    }

    /// Name the version of the source, `key` in `bucket`, if the request does not, and
    /// return it. The caller holds a request permit.
    pub(super) async fn name_version(
        &mut self,
        client: &Client,
        (bucket, key): (&str, &str),
    ) -> Result<Option<String>> {
        let mut named = None;
        if !self.header("x-amz-copy-source").contains("?versionId=") {
            let version = super::google::version(client, bucket, key, &self.etag).await?;
            let source = copy_source(bucket, key, Some(&version));
            self.request
                .headers
                .insert("x-amz-copy-source".into(), source);
            named = Some(version);
        }
        self.request.headers.remove(IF_MATCH);
        self.by_version = true;
        Ok(named)
    }

    /// Copy in parts instead, creating the destination with `headers` and
    /// the encoded tags `tagging` yields. The caller holds its request permit.
    pub(super) async fn start_multipart(
        &mut self,
        client: &Client,
        bucket: &str,
        part_size: u64,
        headers: BTreeMap<String, String>,
        tagging: impl Future<Output = Result<String>>,
    ) -> Result<()> {
        anyhow::ensure!(
            part_size <= SINGLE_LIMIT,
            "object exceeds the S3 multipart size limit"
        );
        let tagging = tagging.await?;
        let create = client
            .create_multipart_upload()
            .bucket(bucket)
            .key(&self.request.key)
            .set_tagging((!tagging.is_empty()).then_some(tagging))
            .customize()
            .map_request(move |mut request| {
                for (name, value) in &headers {
                    request
                        .headers_mut()
                        .try_insert(name.clone(), value.clone())?;
                }
                Ok::<_, aws_smithy_runtime_api::http::HttpError>(request)
            })
            .send();
        // Only its answer names the upload, which is then aborted, also if the user has cancelled.
        let created = super::cancel::to_its_end(create)
            .await
            .map_err(|e| client::request_error("S3 CreateMultipartUpload", e))
            .context("prepare multipart server-side copy")?;
        self.multipart = Some(Multipart {
            id: created
                .upload_id()
                .context("S3 omitted multipart upload ID")?
                .to_owned(),
            part_size,
        });
        Ok(())
    }

    /// What its destination must be.
    pub(super) fn condition(&self) -> Option<&Condition> {
        self.complete.as_ref()
    }

    /// Copy in one request after all.
    pub(super) fn go_in_one(&mut self) {
        (self.multipart, self.checked_last, self.turn) = (None, None, None);
    }

    pub(super) fn is_multipart(&self) -> bool {
        self.multipart.is_some()
    }

    pub(super) fn matches(&self, etag: &str) -> bool {
        self.etag == etag
    }

    fn header(&self, name: &str) -> &str {
        &self.request.headers[name]
    }

    pub(super) fn requests(&self) -> Vec<Unsigned> {
        let Some(Multipart { id, part_size }) = &self.multipart else {
            let look = self.looked_for.iter();
            let look = look.map(|_| Unsigned::new("HEAD", &self.request.key));
            return std::iter::once(self.request.clone()).chain(look).collect();
        };
        let key = &self.request.key;
        let mut requests = vec![Unsigned::new("DELETE", key).query("uploadId", id)];
        for (number, start, end) in parts(self.size, *part_size) {
            requests.push(
                Unsigned::new("PUT", key)
                    .query("uploadId", id)
                    .query("partNumber", &number.to_string())
                    .header("x-amz-copy-source", self.header("x-amz-copy-source"))
                    .header(IF_MATCH, self.header(IF_MATCH))
                    .header("x-amz-copy-source-range", &format!("bytes={start}-{end}")),
            );
        }
        requests.extend(self.checked_last.iter().map(|last| last.head.clone()));
        let complete = Unsigned::new("POST", key).query("uploadId", id);
        requests.push(match &self.complete {
            Some(condition) => complete.under(condition),
            None => complete,
        });
        requests.extend(self.looked_for.iter().map(|_| Unsigned::new("HEAD", key)));
        requests
    }

    /// Abandon a multipart copy's parts. The caller decides whether this needs
    /// a request permit.
    pub(crate) async fn abort(&self, client: &Client, bucket: &str) {
        if let Some(Multipart { id, .. }) = &self.multipart {
            let abort = super::cancel::abort_upload(client, bucket, &self.request.key, id);
            if let Err(error) = abort.await {
                crate::output::diagnostic!(
                    "S3 multipart cleanup failed for {:?}, upload {id:?}: {}",
                    self.request.key,
                    error.into_service_error()
                );
            }
        }
    }

    pub(super) async fn execute<F, A, P>(
        &self,
        client: &Client,
        bucket: &str,
        workers: usize,
        acquire: F,
    ) -> Result<()>
    where
        F: Fn() -> A,
        A: Future<Output = Result<P>>,
        P: Slot,
    {
        self.execute_counted(client, bucket, workers, acquire, || async {}, |_, _| {})
            .await
    }

    /// Run the copy, holding a permit from `acquire` for each request and
    /// reporting each copied range's length to `copied` with its permit. A
    /// failed multipart copy drains its started parts, then aborts while
    /// holding what `cleanup` yields, even after cancellation.
    pub(super) async fn execute_counted<F, A, P, C, Q>(
        &self,
        client: &Client,
        bucket: &str,
        workers: usize,
        acquire: F,
        cleanup: impl FnOnce() -> C,
        copied: impl Fn(&mut P, u64),
    ) -> Result<()>
    where
        F: Fn() -> A,
        A: Future<Output = Result<P>>,
        P: Slot,
        C: Future<Output = Q>,
        Q: Slot,
    {
        let Some(Multipart { id, part_size }) = &self.multipart else {
            let mut permit = acquire().await?;
            // The object is its own source if Google is to replace this version, unless
            // that was asked for because of what is there.
            let updates = self.request.headers.contains_key(IF_GENERATION)
                && !matches!(self.complete, Some(Condition::Generation(_)));
            let request = self.request.clone();
            let copy = copy_object(client, bucket, request, (self.by_version, updates));
            let began = std::time::Instant::now();
            let etag = permit.run(copy).await?;
            let lasted = began.elapsed() >= LASTS;
            copied(&mut permit, self.size);
            drop(permit);
            if !lasted && !matches!(self.looked_for, Some((_, true))) {
                return Ok(());
            }
            return self.look(client, bucket, etag.as_deref(), acquire).await;
        };
        let key = &self.request.key;
        let failed = AtomicBool::new(false);
        let result = async {
            let mut parts = stream::iter(parts(self.size, *part_size))
                .take_while(|_| std::future::ready(!failed.load(Relaxed)))
                .map(|(number, start, end)| {
                    let acquire = &acquire;
                    let failed = &failed;
                    let copied = &copied;
                    async move {
                        anyhow::ensure!(!failed.load(Relaxed), "another server-copy part failed");
                        let mut permit = acquire().await?;
                        anyhow::ensure!(!failed.load(Relaxed), "another server-copy part failed");
                        let copy = client
                            .upload_part_copy()
                            .bucket(bucket)
                            .key(key)
                            .upload_id(id)
                            .part_number(number)
                            .copy_source(self.header("x-amz-copy-source"))
                            .copy_source_if_match(self.header(IF_MATCH))
                            .copy_source_range(format!("bytes={start}-{end}"))
                            .customize()
                            .config_override(super::client::long_response_timeouts())
                            .send();
                        let output = permit
                            .run(copy)
                            .await
                            .map_err(|error| copy_error(error, true))?;
                        let part = CompletedPart::builder()
                            .part_number(number)
                            .e_tag(
                                output
                                    .copy_part_result()
                                    .and_then(|p| p.e_tag())
                                    .context("S3 omitted copied part ETag")?,
                            )
                            .build();
                        copied(&mut permit, end - start + 1);
                        Ok(part)
                    }
                })
                .buffer_unordered(workers.max(1))
                .inspect(|result: &Result<CompletedPart>| {
                    if result.is_err() {
                        failed.store(true, Relaxed);
                    }
                })
                // Drain started requests before aborting: dropping their futures
                // could leave provider-side parts racing cleanup.
                .collect::<Vec<_>>()
                .await
                .into_iter()
                .collect::<Result<Vec<_>>>()?;
            parts.sort_by_key(|part| part.part_number());
            if let Some(last) = &self.checked_last {
                let from = last.head.bucket.as_deref().unwrap_or(bucket);
                let head = client::copy_head_output(client, from, &last.head.key, None);
                let now = acquire().await?.run(head).await?;
                let same = now.is_some_and(|now| {
                    now.e_tag() == Some(&self.etag)
                        && now.last_modified().map_or(0, |time| time.secs()) == last.stored
                });
                if !same {
                    return Err(client::source_changed("S3 server-side copy"));
                }
            }
            let permit = acquire().await?;
            let condition = self.complete.as_ref().map(Condition::header);
            let complete = client
                .complete_multipart_upload()
                .bucket(bucket)
                .key(key)
                .upload_id(id)
                .multipart_upload(
                    CompletedMultipartUpload::builder()
                        .set_parts(Some(parts))
                        .build(),
                )
                .customize()
                .mutate_request(move |request| {
                    if let Some((name, value)) = condition.clone() {
                        request.headers_mut().insert(name, value);
                    }
                })
                .config_override(super::client::long_response_timeouts())
                .send();
            let completed = permit.run(complete).await;
            completed.map_err(|e| client::request_error("S3 server-side copy", e))
        }
        .await;
        if result.is_err() {
            cleanup().await.run(self.abort(client, bucket)).await;
        }
        self.look(client, bucket, result?.e_tag(), acquire).await
    }

    /// Whether the copy is there, which has this `etag`, if that is to be seen to.
    async fn look<F, A, P>(
        &self,
        client: &Client,
        bucket: &str,
        etag: Option<&str>,
        acquire: F,
    ) -> Result<()>
    where
        F: Fn() -> A,
        A: Future<Output = Result<P>>,
        P: Slot,
    {
        let Some((metadata, _)) = &self.looked_for else {
            return Ok(());
        };
        let uploaded = super::multipart::Uploaded {
            key: &self.request.key,
            etag,
            size: self.size,
            metadata,
        };
        let look = super::multipart::is_there(client, bucket, uploaded);
        acquire().await?.run(look).await
    }
}

/// Send a single CopyObject with exactly the described headers. Returns the copy's ETag.
async fn copy_object(
    client: &Client,
    bucket: &str,
    request: Unsigned,
    (by_version, updates): (bool, bool),
) -> Result<Option<String>> {
    // If both ends have preconditions, a 412 could be a destination
    // policy refusal. Only identify a changed source when unambiguous.
    let destination = ["if-none-match", "if-match", IF_GENERATION];
    let source_only = !destination
        .iter()
        .any(|name| request.headers.contains_key(*name));
    let copied = client
        .copy_object()
        .bucket(bucket)
        .key(&request.key)
        .copy_source(request.headers["x-amz-copy-source"].clone())
        .customize()
        .config_override(super::client::long_response_timeouts())
        .map_request(move |mut http| {
            for (name, value) in &request.headers {
                http.headers_mut().try_insert(name.clone(), value.clone())?;
            }
            Ok::<_, aws_smithy_runtime_api::http::HttpError>(http)
        })
        .send()
        .await
        .map_err(|error| {
            use aws_sdk_s3::error::ProvideErrorMetadata as _;
            let code = error.as_service_error().and_then(|error| error.code());
            if by_version && code == Some("NoSuchKey")
                || updates && code == Some("PreconditionFailed")
            {
                return client::source_changed("S3 server-side copy");
            }
            copy_error(error, source_only)
        })?;
    Ok(copied.copy_object_result.and_then(|result| result.e_tag))
}

/// A copy cannot read an archived source until it is restored.
fn copy_error<E>(error: aws_sdk_s3::error::SdkError<E>, source_only: bool) -> anyhow::Error
where
    E: aws_sdk_s3::error::ProvideErrorMetadata
        + aws_smithy_runtime_api::client::result::CreateUnhandledError
        + std::error::Error
        + Send
        + Sync
        + 'static,
{
    if super::client::archived(&error) {
        return super::client::Archived.into();
    }
    let mut detail = client::failure("S3 server-side copy", &error);
    if source_only && detail.classification == ("conflict", "no", None) {
        // A fresh run can re-read the source ETag.
        detail.classification = ("conflict", "unknown", None);
    }
    anyhow::Error::new(error.into_service_error()).context(detail)
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_copy_source_encodes_only_what_it_must() {
        assert_eq!(
            super::copy_source("my-bucket.name", "a-b_c.d~e/f g+h%/é", None),
            "my-bucket.name/a-b_c.d~e%2Ff%20g%2Bh%25%2F%C3%A9"
        );
        assert_eq!(
            super::copy_source("my-bucket", "key", Some("4_z+1.v-2")),
            "my-bucket/key?versionId=4_z%2B1.v-2"
        );
        let head = aws_sdk_s3::operation::head_object::HeadObjectOutput::builder()
            .e_tag("\"tag\"")
            .build();
        let update =
            super::client::metadata_update_request("my-bucket", "a/b", &head, &head, &[]).unwrap();
        assert_eq!(update.headers["x-amz-copy-source"], "my-bucket/a%2Fb");
    }

    /// Where requests are signed ahead, this is what may be sent.
    #[test]
    fn a_source_to_look_at_last_is_among_the_requests() {
        let source = |key: &str| {
            let head = aws_sdk_s3::operation::head_object::HeadObjectOutput::builder();
            super::client::from_head(key, &head.e_tag("\"tag\"").content_length(9).build()).unwrap()
        };
        for (bucket, named) in [("other", Some("other")), ("own", None)] {
            let request = super::Unsigned::new("PUT", "to")
                .header("x-amz-copy-source", "other/from")
                .header(super::IF_MATCH, "\"tag\"");
            let mut copy = super::Prepared::new(request, 9, None);
            copy.multipart = Some(super::Multipart {
                id: "id".into(),
                part_size: 5,
            });
            let heads = |copy: &super::Prepared| {
                let mut requests = copy.requests();
                requests.retain(|request| request.method == "HEAD");
                let named = requests.into_iter().map(|head| (head.bucket, head.key));
                named.collect::<Vec<_>>()
            };
            assert_eq!(heads(&copy), []);
            copy.check_last(bucket, &source("from"), "own");
            assert_eq!(heads(&copy), [(named.map(str::to_owned), "from".into())]);
        }
    }

    #[test]
    fn parts_cover_the_object_once_in_order() {
        assert_eq!(
            super::parts(11, 5).collect::<Vec<_>>(),
            [(1, 0, 4), (2, 5, 9), (3, 10, 10)]
        );
        assert_eq!(super::parts(10, 5).count(), 2);
    }
}
