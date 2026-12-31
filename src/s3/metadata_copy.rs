//! Server-side object copies: a single CopyObject, or a multipart upload whose
//! parts are UploadPartCopy requests. They change metadata by copying an object
//! onto itself, and copy between keys or buckets. Each copy is described once,
//! and the same description is authorized and executed, so receivers whose
//! requests must all be authorized before the source connection closes sign
//! exactly what is later sent.
use super::{authorization::Unsigned, client, tuning::Slot};
use anyhow::{Context, Result};
use aws_sdk_s3::{
    operation::head_object::HeadObjectOutput,
    primitives::{DateTime, DateTimeFormat},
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
const IF_UNMODIFIED: &str = "x-amz-copy-source-if-unmodified-since";

/// The headers of a copy request that only a single CopyObject or
/// UploadPartCopy takes, not CreateMultipartUpload.
const COPY_HEADERS: [&str; 5] = [
    "x-amz-copy-source",
    IF_MATCH,
    IF_UNMODIFIED,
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

/// Whether `etag` is that of an object uploaded at once (`Some(false)`), which is an
/// MD5 digest, or in parts (`Some(true)`), which is one followed by their number.
fn in_parts(etag: &str) -> Option<bool> {
    let etag = etag.strip_prefix('"')?.strip_suffix('"')?;
    let (digest, parts) = etag
        .split_once('-')
        .map_or((etag, None), |(digest, parts)| (digest, Some(parts)));
    let digest = digest.len() == 32 && digest.bytes().all(|b| b.is_ascii_hexdigit());
    let number = |parts: &str| parts.parse::<u32>().is_ok();
    (digest && parts.is_none_or(number)).then_some(parts.is_some())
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

/// The condition a multipart copy completes under.
#[derive(Clone)]
pub(super) enum Condition {
    /// The destination still has this ETag.
    Unchanged(String),
    /// The destination does not exist.
    New,
}

#[derive(Clone)]
struct Multipart {
    id: String,
    part_size: u64,
}

#[derive(Clone)]
pub(crate) struct Prepared {
    /// The single CopyObject request. A multipart copy takes its copy source
    /// and source condition for every part.
    request: Unsigned,
    /// The ETag of the source, and whether the copy must have it too.
    etag: String,
    keeps_etag: bool,
    pub(super) size: u64,
    /// The condition CompleteMultipartUpload carries in place of the single
    /// request's own destination condition.
    complete: Option<Condition>,
    multipart: Option<Multipart>,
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
        let unchanged = Condition::Unchanged(request.headers[IF_MATCH].clone());
        let modified = head.last_modified();
        let mut prepared = Self::new(options, request, modified, size, Some(unchanged))?;
        if size <= single_limit {
            return Ok(prepared);
        }
        // Enlarge parts for large objects without depending on upload tuning.
        let part_size = part_size.max(size.div_ceil(10_000)).max(5 << 20);
        let tagging = async {
            Ok(if let Some(tags) = &desired.tags {
                encode_tags(tags)
            } else if head.tag_count() == Some(0) {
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

    /// A copy whose single form is `request`, of a source that it names by its ETag
    /// and that was last written at `modified`. `complete` is the condition a
    /// multipart form completes under.
    pub(super) fn new(
        options: &super::Options,
        mut request: Unsigned,
        modified: Option<&DateTime>,
        size: u64,
        complete: Option<Condition>,
    ) -> Result<Self> {
        let etag = request.headers[IF_MATCH].clone();
        let mut keeps_etag = false;
        // Google Cloud Storage refuses any ETag here but an MD5 digest, though it
        // enforces that the source has not been written since. That leaves what
        // was written in the same second.
        if options.is_google() && in_parts(&etag) != Some(false) {
            let modified = modified.context("S3 omitted Last-Modified")?;
            let modified = modified.fmt(DateTimeFormat::HttpDate)?;
            request.headers.remove(IF_MATCH);
            request.headers.insert(IF_UNMODIFIED.into(), modified);
            // A copy of all of the source is good even then. One with metadata of
            // its own must be of the contents that these belong to. It has the ETag
            // of its source if that was uploaded in parts, and otherwise a new one.
            let replaces = request.headers.get("x-amz-metadata-directive");
            keeps_etag = replaces.is_some_and(|directive| directive == "REPLACE");
            anyhow::ensure!(
                !keeps_etag || in_parts(&etag) == Some(true),
                "cannot change the metadata of S3 object {:?}: Google Cloud Storage cannot tell whether its contents stay the same meanwhile, since it was put together from other objects or is encrypted with a key of yours",
                request.key
            );
        }
        Ok(Self {
            request,
            etag,
            keeps_etag,
            size,
            complete,
            multipart: None,
        })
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
        let created = client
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
            .send()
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
            return vec![self.request.clone()];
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
        let complete = Unsigned::new("POST", key).query("uploadId", id);
        requests.push(match &self.complete {
            Some(Condition::Unchanged(etag)) => complete.header("if-match", etag),
            Some(Condition::New) => complete.header("if-none-match", "*"),
            None => complete,
        });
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
            permit
                .run(copy_object(
                    client,
                    bucket,
                    self.request.clone(),
                    self.keeps_etag.then_some(&self.etag),
                ))
                .await?;
            copied(&mut permit, self.size);
            return Ok(());
        };
        let key = &self.request.key;
        let failed = AtomicBool::new(false);
        let result: Result<()> = async {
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
            let permit = acquire().await?;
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
                .set_if_match(match &self.complete {
                    Some(Condition::Unchanged(etag)) => Some(etag.clone()),
                    _ => None,
                })
                .set_if_none_match(
                    matches!(self.complete, Some(Condition::New)).then(|| "*".to_owned()),
                )
                .customize()
                .config_override(super::client::long_response_timeouts())
                .send();
            permit
                .run(complete)
                .await
                .map_err(|e| client::request_error("S3 server-side copy", e))?;
            Ok(())
        }
        .await;
        if result.is_err() {
            cleanup().await.run(self.abort(client, bucket)).await;
        }
        result
    }
}

/// Send a single CopyObject with exactly the described headers. The copy must have
/// the ETag `keeps`, if any.
async fn copy_object(
    client: &Client,
    bucket: &str,
    request: Unsigned,
    keeps: Option<&String>,
) -> Result<()> {
    // If both ends have preconditions, a 412 could be a destination
    // policy refusal. Only identify a changed source when unambiguous.
    let source_only =
        !request.headers.contains_key("if-none-match") && !request.headers.contains_key("if-match");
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
        .map_err(|error| copy_error(error, source_only))?;
    let etag = copied.copy_object_result().and_then(|copy| copy.e_tag());
    if keeps.is_some_and(|keeps| etag != Some(keeps)) {
        return Err(client::source_changed("S3 server-side copy"));
    }
    Ok(())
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

    #[test]
    fn a_copy_names_its_source_as_the_service_can_compare_it() {
        use super::*;
        const MD5: &str = "\"398533d48111e9f664b1f64cb10c4b63\"";
        const PARTS: &str = "\"5534f1b09fbb75c5390fdccfe0391d5e-2\"";
        const COMPOSED: &str = "\"-CPKMieGe/pgDEAE=\"";
        const GOOGLE: &str = "https://storage.googleapis.com";
        const OTHER: &str = "https://t3.storage.dev";
        let modified = DateTime::from_secs(1_600_000_000);
        // Whether the source is named by its ETag, and whether the copy must have it.
        // There is none that would bring its own metadata to a composed object.
        for (endpoint, etag, directive, expected) in [
            (GOOGLE, MD5, "COPY", Some((true, false))),
            (GOOGLE, MD5, "REPLACE", Some((true, false))),
            (GOOGLE, PARTS, "COPY", Some((false, false))),
            (GOOGLE, PARTS, "REPLACE", Some((false, true))),
            (GOOGLE, COMPOSED, "COPY", Some((false, false))),
            (GOOGLE, COMPOSED, "REPLACE", None),
            (OTHER, PARTS, "REPLACE", Some((true, false))),
        ] {
            let endpoint = format!("--s3-endpoint={endpoint}");
            let command = ["cp", "a", "--to", "s3://bucket", "--as", "b", &endpoint];
            let args = crate::cli::Args::parse_args(&command.map(Into::into)).unwrap();
            let options = args.storage.options.unwrap();
            let request = Unsigned::new("PUT", "key")
                .header(IF_MATCH, etag)
                .header("x-amz-metadata-directive", directive);
            let copy = Prepared::new(&options, request, Some(&modified), 1, None);
            let case = format!("{endpoint} {etag} {directive}");
            let Some((named, keeps)) = expected else {
                assert!(copy.is_err(), "{case}");
                continue;
            };
            let copy = copy.unwrap();
            let headers = &copy.request.headers;
            let (name, value) = match named {
                true => (IF_MATCH, etag),
                false => (IF_UNMODIFIED, "Sun, 13 Sep 2020 12:26:40 GMT"),
            };
            assert_eq!(headers.get(name).map(String::as_str), Some(value), "{case}");
            assert_eq!(headers.contains_key(IF_MATCH), named, "{case}");
            assert_eq!(copy.keeps_etag, keeps, "{case}");
            assert!(copy.matches(etag), "{case}");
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
