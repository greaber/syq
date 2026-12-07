use super::{environment, express, uri::service_url, Input, REQUEST_TIMEOUT};
use anyhow::{anyhow, bail, ensure, Context, Result};
use aws_config::{profile::ProfileFileCredentialsProvider, provider_config::ProviderConfig};
use aws_sdk_s3::{
    config::{
        retry::RetryConfig, timeout::TimeoutConfig, Region, RequestChecksumCalculation,
        StalledStreamProtectionConfig,
    },
    error::{ProvideErrorMetadata, SdkError},
    primitives::ByteStream,
    types::{
        BucketLocationConstraint, ChecksumAlgorithm, ChecksumType, CompletedMultipartUpload,
        CompletedPart, SessionMode,
    },
    Client,
};
use aws_smithy_checksums::http::HttpChecksum;
use aws_smithy_runtime_api::client::{
    interceptors::{context::BeforeDeserializationInterceptorContextRef, Intercept},
    orchestrator::HttpResponse,
    runtime_components::RuntimeComponents,
};
use aws_smithy_types::config_bag::ConfigBag;
use std::time::Duration;

/// Larger objects use multipart uploads, so each request carries a bounded
/// number of bytes within REQUEST_TIMEOUT.
const SINGLE_PUT_LIMIT: u64 = 64 << 20;
const MIN_PART: u64 = 16 << 20;
const ABORT_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub(super) struct S3Object {
    client: Client,
    bucket: String,
    key: String,
}

/// A multipart upload in progress, which an interrupted stream aborts so its
/// parts do not remain stored and billed.
#[derive(Default)]
pub(super) struct Unfinished(std::sync::Mutex<Option<(S3Object, String)>>);

impl Unfinished {
    fn start(&self, object: &S3Object, id: &str) {
        *self.0.lock().unwrap() = Some((object.clone(), id.to_owned()));
    }

    fn finish(&self) {
        self.0.lock().unwrap().take();
    }

    pub async fn cancel(&self) -> Result<()> {
        Err(self.abort(anyhow!("object stream cancelled")).await)
    }

    async fn abort(&self, failure: anyhow::Error) -> anyhow::Error {
        // A signal can drop an in-flight abort. Keep the ID available so
        // the cancellation handler can issue the abort again.
        let pending = self.0.lock().unwrap().clone();
        if let Some((object, id)) = pending {
            let failure = object.aborted(id, failure).await;
            self.finish();
            failure
        } else {
            failure
        }
    }
}

impl S3Object {
    pub async fn connect(
        bucket: &str,
        key: &str,
        endpoint: Option<String>,
        write: bool,
    ) -> Result<Self> {
        let side = if write { "DEST" } else { "SOURCE" };
        let profile = environment(&format!("SYQ_{side}_S3_PROFILE"))?;
        let mut loader = aws_config::defaults(aws_config::BehaviorVersion::latest());
        if let Some(profile) = &profile {
            loader = loader.profile_name(profile);
        }
        if let Some(region) = environment(&format!("SYQ_{side}_S3_REGION"))? {
            loader = loader.region(Region::new(region));
        }
        let shared = loader.load().await;
        let region = shared
            .region()
            .cloned()
            .unwrap_or_else(|| Region::new("us-east-1"));
        let mut config = settings(aws_sdk_s3::config::Builder::from(&shared))
            .region(region.clone())
            .timeout_config(
                TimeoutConfig::builder()
                    .connect_timeout(Duration::from_secs(15))
                    .operation_timeout(REQUEST_TIMEOUT)
                    .build(),
            );
        if let Some(profile) = profile {
            // Use this profile even when AWS_* keys are set, and assume its
            // role through STS in this side's region, as AWS_PROFILE does.
            config = config.credentials_provider(
                ProfileFileCredentialsProvider::builder()
                    .configure(&ProviderConfig::without_region().with_region(Some(region)))
                    .profile_name(profile)
                    .build(),
            );
        }
        if let Some(endpoint) = crate::s3::configured_endpoint(&shared, endpoint) {
            service_url(&endpoint)?;
            config = config
                .endpoint_url(endpoint)
                .force_path_style(!express::directory_bucket(bucket));
        }
        let mode = if write {
            SessionMode::ReadWrite
        } else {
            SessionMode::ReadOnly
        };
        Ok(Self {
            client: express::client(config, bucket, mode),
            bucket: bucket.into(),
            key: key.into(),
        })
    }

    pub async fn get(&self) -> Result<Input> {
        let response = self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(&self.key)
            .customize()
            .interceptor(WholeObject)
            .send()
            .await
            .map_err(|e| status_error("GET", e))?;
        ensure!(
            response.content_range().is_none(),
            "unexpected partial S3 response"
        );
        let length = response
            .content_length()
            .and_then(|n| n.try_into().ok())
            .context("S3 GET requires a valid Content-Length")?;
        Ok(Input::new(length, response.body.into_async_read()))
    }

    pub async fn put(&self, input: Input, unfinished: &Unfinished) -> Result<()> {
        self.put_with_limit(input, SINGLE_PUT_LIMIT, MIN_PART, unfinished)
            .await
    }

    /// S3 checks each request's trailing checksum against the bytes it
    /// received, and returns the checksum it stored. Syq compares that with
    /// its own checksum of the source bytes, so a destination that ignores
    /// the checksum cannot report success. Nothing is read back.
    async fn put_with_limit(
        &self,
        mut input: Input,
        single_limit: u64,
        min_part: u64,
        unfinished: &Unfinished,
    ) -> Result<()> {
        let native = Native::for_bucket(&self.bucket);
        let length = input.length;
        if length <= single_limit {
            input.checksums = Some(Checksums::new(native, false));
            let (source, response) = input
                .send(length, |body| async move {
                    self.client
                        .put_object()
                        .bucket(&self.bucket)
                        .key(&self.key)
                        .content_length(length as i64)
                        .checksum_algorithm(native.algorithm())
                        .body(ByteStream::new(body))
                        .customize()
                        .disable_payload_signing()
                        .send()
                        .await
                        .map_err(|e| status_error("PUT", e))
                })
                .await?;
            let (sent, _) = source.checksums.expect("single PUT checksum").finish();
            return native.confirm(
                "PUT",
                &sent,
                response.checksum_crc64_nvme(),
                response.checksum_crc32(),
                true,
            );
        }
        let part_size = min_part.max(length.div_ceil(10_000));
        ensure!(
            part_size <= 5 << 30,
            "object exceeds the S3 multipart size limit"
        );
        let mut create = self
            .client
            .create_multipart_upload()
            .bucket(&self.bucket)
            .key(&self.key)
            .checksum_algorithm(native.algorithm());
        if native == Native::Crc64Nvme {
            create = create.checksum_type(ChecksumType::FullObject);
        }
        let id = create
            .send()
            .await
            .map_err(|e| status_error("CreateMultipartUpload", e))?
            .upload_id
            .context("missing S3 upload ID")?;
        unfinished.start(self, &id);
        input.checksums = Some(Checksums::new(native, true));
        match self
            .upload_parts(input, &id, part_size, native, unfinished)
            .await
        {
            Ok(()) => Ok(()),
            Err(failure) => Err(unfinished.abort(failure).await),
        }
    }

    /// Abort a failed multipart upload, adding any abort failure to `failure`.
    async fn aborted(&self, id: String, failure: anyhow::Error) -> anyhow::Error {
        let request = self
            .client
            .abort_multipart_upload()
            .bucket(&self.bucket)
            .key(&self.key)
            .upload_id(id)
            .send();
        let abort = match tokio::time::timeout(ABORT_TIMEOUT, request).await {
            Ok(Ok(_)) => return failure,
            Ok(Err(e)) => status_error("AbortMultipartUpload", e),
            Err(_) => anyhow!("S3 AbortMultipartUpload timed out"),
        };
        failure.context(format!("{abort:#}; uploaded parts may remain"))
    }

    async fn upload_parts(
        &self,
        mut source: Input,
        id: &str,
        part_size: u64,
        native: Native,
        unfinished: &Unfinished,
    ) -> Result<()> {
        let mut parts = Vec::new();
        while source.remaining > 0 {
            let n = parts.len() as i32 + 1;
            let len = source.remaining.min(part_size);
            let request = self
                .client
                .upload_part()
                .bucket(&self.bucket)
                .key(&self.key)
                .upload_id(id)
                .part_number(n)
                .content_length(len as i64)
                .checksum_algorithm(native.algorithm());
            let (mut next, response) = source
                .send(len, |body| async move {
                    request
                        .body(ByteStream::new(body))
                        .customize()
                        .disable_payload_signing()
                        .send()
                        .await
                        .map_err(|e| status_error("UploadPart", e))
                })
                .await?;
            let sent = next.checksums.as_mut().expect("multipart checksums").part();
            native.confirm(
                "UploadPart",
                &sent,
                response.checksum_crc64_nvme(),
                response.checksum_crc32(),
                false,
            )?;
            let part = CompletedPart::builder()
                .part_number(n)
                .e_tag(response.e_tag.context("missing S3 part ETag")?);
            parts.push(
                match native {
                    Native::Crc64Nvme => part.checksum_crc64_nvme(sent),
                    Native::Crc32 => part.checksum_crc32(sent),
                }
                .build(),
            );
            source = next;
        }
        source.check_unchanged()?;
        let (object, composite) = source.checksums.expect("multipart checksums").finish();
        let composite = composite.expect("multipart composite checksum");
        let mut complete = self
            .client
            .complete_multipart_upload()
            .bucket(&self.bucket)
            .key(&self.key)
            .upload_id(id)
            .multipart_upload(
                CompletedMultipartUpload::builder()
                    .set_parts(Some(parts))
                    .build(),
            );
        // S3 checks a full-object CRC64NVME against the assembled parts. A
        // directory bucket's CRC32 is composite: S3 checks each part above and
        // returns the multipart checksum on completion.
        if native == Native::Crc64Nvme {
            complete = complete
                .checksum_type(ChecksumType::FullObject)
                .checksum_crc64_nvme(&object);
        }
        let response = complete
            .send()
            .await
            .map_err(|e| status_error("CompleteMultipartUpload", e))?;
        // Completion already committed the object on the server, so never
        // call AbortMultipartUpload if the returned checksum check fails.
        unfinished.finish();
        let expected = match (native, response.checksum_type()) {
            (Native::Crc64Nvme, None | Some(ChecksumType::FullObject)) => object.as_str(),
            (Native::Crc32, Some(ChecksumType::FullObject)) => object.as_str(),
            (Native::Crc32, None | Some(ChecksumType::Composite)) => composite.as_str(),
            (_, Some(other)) => bail!(
                "destination S3 CompleteMultipartUpload returned unexpected checksum type {}; \
                 the destination may already contain the uploaded object",
                other.as_str()
            ),
        };
        native.confirm(
            "CompleteMultipartUpload",
            expected,
            response.checksum_crc64_nvme(),
            response.checksum_crc32(),
            true,
        )?;
        Ok(())
    }
}

/// Client settings that the tests share.
fn settings(config: aws_sdk_s3::config::Builder) -> aws_sdk_s3::config::Builder {
    config
        .retry_config(RetryConfig::disabled())
        // The SDK's default fails a transfer after 20 s without progress.
        // Input allows READ_TIMEOUT for each read and send instead.
        .stalled_stream_protection(StalledStreamProtectionConfig::disabled())
        // Compute the checksum that each write names. With WhenRequired, the
        // SDK sends a PutObject or UploadPart algorithm header but computes
        // no checksum, because the S3 model does not require one there, and
        // S3 Express rejects the header without its checksum.
        .request_checksum_calculation(RequestChecksumCalculation::WhenSupported)
}

/// The checksum that S3 verifies on each write. The SDK computes it while
/// the body streams and sends it as an aws-chunked trailer. General purpose
/// buckets use CRC64NVME, S3's default, which also covers a whole multipart
/// object. Directory buckets support CRC32 but not CRC64NVME.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Native {
    Crc64Nvme,
    Crc32,
}

impl Native {
    fn for_bucket(bucket: &str) -> Self {
        if express::directory_bucket(bucket) {
            Self::Crc32
        } else {
            Self::Crc64Nvme
        }
    }

    fn algorithm(self) -> ChecksumAlgorithm {
        match self {
            Self::Crc64Nvme => ChecksumAlgorithm::Crc64Nvme,
            Self::Crc32 => ChecksumAlgorithm::Crc32,
        }
    }

    fn hasher(self) -> Box<dyn HttpChecksum> {
        match self {
            Self::Crc64Nvme => aws_smithy_checksums::ChecksumAlgorithm::Crc64Nvme,
            Self::Crc32 => aws_smithy_checksums::ChecksumAlgorithm::Crc32,
        }
        .into_impl()
    }

    /// Require the destination to return the checksum of the source bytes.
    fn confirm(
        self,
        operation: &str,
        sent: &str,
        crc64nvme: Option<&str>,
        crc32: Option<&str>,
        committed: bool,
    ) -> Result<()> {
        let (name, stored) = match self {
            Self::Crc64Nvme => ("CRC64NVME", crc64nvme),
            Self::Crc32 => ("CRC32", crc32),
        };
        let published = if committed {
            "; the destination may already contain the uploaded object"
        } else {
            ""
        };
        match stored {
            Some(stored) if stored == sent => Ok(()),
            Some(_) => bail!("destination S3 {operation} checksum differs from source{published}"),
            None => bail!(
                "destination S3 {operation} returned no {name} checksum; \
                 it may not support upload checksums{published}"
            ),
        }
    }
}

/// Checksums of the source bytes released to an S3 upload, for the whole
/// object, the current multipart part, and the multipart composite checksum.
pub(super) struct Checksums {
    native: Native,
    object: Box<dyn HttpChecksum>,
    part: Option<Box<dyn HttpChecksum>>,
    composite: Option<Box<dyn HttpChecksum>>,
    parts: usize,
}

impl Checksums {
    fn new(native: Native, multipart: bool) -> Self {
        Self {
            native,
            object: native.hasher(),
            part: multipart.then(|| native.hasher()),
            composite: multipart.then(|| native.hasher()),
            parts: 0,
        }
    }

    pub fn update(&mut self, bytes: &[u8]) {
        self.object.update(bytes);
        if let Some(part) = &mut self.part {
            part.update(bytes);
        }
    }

    /// The finished part's checksum, starting the next part's.
    fn part(&mut self) -> String {
        let next = self.native.hasher();
        let raw = self
            .part
            .replace(next)
            .expect("multipart checksum")
            .finalize();
        if let Some(composite) = &mut self.composite {
            composite.update(&raw);
        }
        self.parts += 1;
        aws_smithy_types::base64::encode(raw)
    }

    fn finish(self) -> (String, Option<String>) {
        let full = encoded(self.object);
        let composite = self
            .composite
            .map(|checksum| format!("{}-{}", encoded(checksum), self.parts));
        (full, composite)
    }
}

fn encoded(checksum: Box<dyn HttpChecksum>) -> String {
    aws_smithy_types::base64::encode(checksum.finalize())
}

/// Only a complete object may be streamed. S3 GET has no Range, so any
/// other success status, such as 206 without Content-Range, is refused.
#[derive(Debug)]
struct WholeObject;

impl Intercept for WholeObject {
    fn name(&self) -> &'static str {
        "WholeObject"
    }

    fn read_before_deserialization(
        &self,
        context: &BeforeDeserializationInterceptorContextRef<'_>,
        _: &RuntimeComponents,
        _: &mut ConfigBag,
    ) -> Result<(), aws_smithy_runtime_api::box_error::BoxError> {
        let status = context.response().status();
        if status.is_success() && status.as_u16() != 200 {
            return Err("unexpected success status for a whole object".into());
        }
        Ok(())
    }
}

const S3_ERROR_CODES: &[&str] = &[
    "AccessDenied",
    "AuthorizationHeaderMalformed",
    "BadDigest",
    "EntityTooLarge",
    "EntityTooSmall",
    "ExpiredToken",
    "InternalError",
    "InvalidAccessKeyId",
    "InvalidArgument",
    "InvalidObjectState",
    "InvalidPart",
    "InvalidPartOrder",
    "InvalidRequest",
    "InvalidToken",
    "NoSuchBucket",
    "NoSuchKey",
    "NoSuchUpload",
    "PermanentRedirect",
    "PreconditionFailed",
    "RequestTimeTooSkewed",
    "RequestTimeout",
    "ServiceUnavailable",
    "SignatureDoesNotMatch",
    "SlowDown",
    "XAmzContentChecksumMismatch",
];

fn status_error<E: ProvideErrorMetadata>(
    operation: &str,
    error: SdkError<E, HttpResponse>,
) -> anyhow::Error {
    let Some(response) = error.raw_response() else {
        return anyhow!("S3 {operation} failed before receiving a response");
    };
    let mut message = format!("S3 {operation} failed (HTTP {}", response.status().as_u16());
    if let Some(code) = error.code().filter(|code| S3_ERROR_CODES.contains(code)) {
        message += &format!(", {code}");
    }
    if let Some(region) = response
        .headers()
        .get("x-amz-bucket-region")
        // The SDK omits us-east-1 from the CreateBucket location constraints.
        .filter(|region| {
            *region == "us-east-1" || BucketLocationConstraint::values().contains(region)
        })
    {
        message += &format!(", bucket region {region}");
    }
    anyhow!("{message})")
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_smithy_runtime_api::client::{
        http::{http_client_fn, HttpConnector, HttpConnectorFuture, SharedHttpConnector},
        orchestrator::HttpRequest,
    };
    use aws_smithy_types::body::SdkBody;
    use http_body_util::BodyExt;
    use std::{
        str::FromStr,
        sync::{Arc, Mutex},
    };
    use tokio::{io::AsyncWriteExt, sync::oneshot};

    /// How the fixture mishandles object bytes.
    #[derive(Clone, Copy, Debug, Default, PartialEq)]
    enum Fault {
        #[default]
        None,
        /// The bytes change in transit; the service checks them, as S3 does.
        Corrupt,
        /// The service checks nothing and stores changed bytes.
        Unchecked,
        /// The service stores the bytes but returns no checksum.
        Silent,
        /// Parts succeed, then CompleteMultipartUpload returns a wrong checksum.
        BadComplete,
        /// Parts succeed, then CompleteMultipartUpload returns no checksum.
        SilentComplete,
    }

    // Method, path and query, and lowercase header names and values.
    type Request = (String, String, Vec<(String, String)>);

    #[derive(Debug, Default)]
    struct Upload {
        parts: Vec<Vec<u8>>,
        part_checksums: Vec<Vec<u8>>,
        checksum_name: Option<String>,
        requests: Vec<Request>,
        // Without a status, a GET of the object is denied, as in a
        // write-only bucket.
        get_status: Option<u16>,
        fault: Fault,
        completed: bool,
        aborted: bool,
        hold_response: Option<(&'static str, oneshot::Sender<()>, oneshot::Receiver<()>)>,
    }

    #[derive(Clone, Debug, Default)]
    struct Service(Arc<Mutex<Upload>>);
    impl Service {
        fn hold_next_response(
            &self,
            method: &'static str,
        ) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
            let (started, request) = oneshot::channel();
            let (resume, wait) = oneshot::channel();
            self.0.lock().unwrap().hold_response = Some((method, started, wait));
            (request, resume)
        }

        fn object_reads(&self) -> usize {
            let upload = self.0.lock().unwrap();
            upload
                .requests
                .iter()
                .filter(|(method, uri, _)| method == "GET" && !uri.contains("?session"))
                .count()
        }
    }

    fn raw_checksum(name: &str, data: &[u8]) -> Vec<u8> {
        let algorithm = name.strip_prefix("x-amz-checksum-").unwrap();
        let mut checksum = aws_smithy_checksums::ChecksumAlgorithm::from_str(algorithm)
            .unwrap()
            .into_impl();
        checksum.update(data);
        checksum.finalize().to_vec()
    }

    fn checksum(name: &str, data: &[u8]) -> String {
        aws_smithy_types::base64::encode(raw_checksum(name, data))
    }

    fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
        headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    fn bad_digest() -> (u16, SdkBody) {
        (
            400,
            SdkBody::from("<Error><Code>BadDigest</Code><Message>checksum</Message></Error>"),
        )
    }

    impl HttpConnector for Service {
        fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
            let uploads = self.0.clone();
            HttpConnectorFuture::new(async move {
                let method = request.method().to_owned();
                let uri = request.uri().to_owned();
                let headers: Vec<_> = request
                    .headers()
                    .iter()
                    .map(|(name, value)| (name.to_ascii_lowercase(), value.to_owned()))
                    .collect();
                let bytes = request.into_body().collect().await;
                let hold = uploads
                    .lock()
                    .unwrap()
                    .hold_response
                    .take_if(|(m, _, _)| *m == method);
                if let Some((_, started, wait)) = hold {
                    started.send(()).unwrap();
                    wait.await.unwrap();
                }
                let mut upload = uploads.lock().unwrap();
                upload
                    .requests
                    .push((method.clone(), uri.clone(), headers.clone()));
                let fault = upload.fault;
                let mut status = 200;
                let mut echo = None;
                let body = match method.as_str() {
                    "GET" if uri.contains("?session") => SdkBody::from("<CreateSessionResult><Credentials><AccessKeyId>session</AccessKeyId><SecretAccessKey>secret</SecretAccessKey><SessionToken>token</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials></CreateSessionResult>"),
                    "POST" if uri.contains("uploads") => SdkBody::from("<InitiateMultipartUploadResult><UploadId>fixture</UploadId></InitiateMultipartUploadResult>"),
                    "PUT" => match bytes {
                        Ok(bytes) => {
                            let bytes = bytes.to_bytes();
                            let chunked = header(&headers, "content-encoding")
                                .is_some_and(|value| value.contains("aws-chunked"));
                            let (mut data, mut sent) = if chunked {
                                crate::test_support::aws_chunked::decode(&bytes)
                            } else {
                                (bytes.to_vec(), Vec::new())
                            };
                            sent.extend(
                                headers
                                    .iter()
                                    .filter(|(name, _)| name.starts_with("x-amz-checksum-"))
                                    .cloned(),
                            );
                            if matches!(fault, Fault::Corrupt | Fault::Unchecked | Fault::Silent)
                                && !data.is_empty()
                            {
                                data[0] ^= 1;
                            }
                            let [(name, value)] = sent.as_slice() else {
                                panic!("{method} {uri} sent checksums {sent:?}");
                            };
                            let raw = raw_checksum(name, &data);
                            let stored = aws_smithy_types::base64::encode(&raw);
                            if fault == Fault::Corrupt && *value != stored {
                                let (code, body) = bad_digest();
                                status = code;
                                body
                            } else {
                                upload.checksum_name = Some(name.clone());
                                upload.part_checksums.push(raw);
                                upload.parts.push(data);
                                echo = Some((name.clone(), stored));
                                SdkBody::empty()
                            }
                        }
                        Err(_) => {
                            status = 400;
                            SdkBody::empty()
                        }
                    },
                    "POST" => {
                        let object = upload.parts.concat();
                        let sent = header(&headers, "x-amz-checksum-crc64nvme");
                        let stored = checksum("x-amz-checksum-crc64nvme", &object);
                        if sent.is_some_and(|sent| sent != stored) && fault != Fault::Unchecked {
                            let (code, body) = bad_digest();
                            status = code;
                            body
                        } else {
                            upload.completed = true;
                            let checksum_xml = match (
                                sent.is_some(),
                                upload.checksum_name.as_deref(),
                                fault,
                            ) {
                                (_, _, Fault::Silent | Fault::SilentComplete) => String::new(),
                                (true, _, Fault::BadComplete) => {
                                    let wrong =
                                        checksum("x-amz-checksum-crc64nvme", b"different");
                                    format!(
                                        "<ChecksumCRC64NVME>{wrong}</ChecksumCRC64NVME>\
                                         <ChecksumType>FULL_OBJECT</ChecksumType>"
                                    )
                                }
                                (true, _, _) => {
                                    format!(
                                        "<ChecksumCRC64NVME>{stored}</ChecksumCRC64NVME>\
                                         <ChecksumType>FULL_OBJECT</ChecksumType>"
                                    )
                                }
                                (false, Some("x-amz-checksum-crc32"), Fault::BadComplete) => {
                                    let wrong = format!(
                                        "{}-{}",
                                        checksum("x-amz-checksum-crc32", b"different"),
                                        upload.parts.len()
                                    );
                                    format!(
                                        "<ChecksumCRC32>{wrong}</ChecksumCRC32>\
                                         <ChecksumType>COMPOSITE</ChecksumType>"
                                    )
                                }
                                (false, Some("x-amz-checksum-crc32"), _) => {
                                    let concat = upload.part_checksums.concat();
                                    let composite = format!(
                                        "{}-{}",
                                        checksum("x-amz-checksum-crc32", &concat),
                                        upload.parts.len()
                                    );
                                    format!(
                                        "<ChecksumCRC32>{composite}</ChecksumCRC32>\
                                         <ChecksumType>COMPOSITE</ChecksumType>"
                                    )
                                }
                                _ => String::new(),
                            };
                            SdkBody::from(format!(
                                "<CompleteMultipartUploadResult><ETag>object</ETag>{checksum_xml}</CompleteMultipartUploadResult>"
                            ))
                        }
                    }
                    "DELETE" => {
                        upload.aborted = true;
                        status = 204;
                        SdkBody::empty()
                    }
                    "GET" => match upload.get_status {
                        Some(get) => {
                            status = get;
                            SdkBody::from(upload.parts.concat())
                        }
                        None => {
                            status = 403;
                            SdkBody::from("<Error><Code>AccessDenied</Code></Error>")
                        }
                    },
                    _ => panic!("unexpected operation"),
                };
                let len = body.content_length().unwrap();
                let mut response = HttpResponse::new(status.try_into().unwrap(), body);
                response
                    .headers_mut()
                    .insert("content-length", len.to_string());
                response.headers_mut().insert("etag", "fixture");
                if let Some((name, value)) = echo.filter(|_| fault != Fault::Silent) {
                    response.headers_mut().insert(name, value);
                }
                Ok(response)
            })
        }
    }

    fn object(service: &Service, bucket: &str) -> S3Object {
        let http = service.clone();
        let config = settings(aws_sdk_s3::config::Builder::new())
            .behavior_version_latest()
            .region(Region::new("us-west-2"))
            .credentials_provider(aws_credential_types::Credentials::new(
                "id", "secret", None, None, "fixture",
            ))
            .http_client(http_client_fn(move |_, _| {
                SharedHttpConnector::new(http.clone())
            }));
        S3Object {
            client: express::client(config, bucket, SessionMode::ReadWrite),
            bucket: bucket.into(),
            key: "key".into(),
        }
    }

    #[tokio::test]
    async fn multipart_sends_whole_object_checksum_and_aborts_on_truncation() {
        for truncated in [false, true] {
            let service = Service::default();
            let dest = object(&service, "bucket");
            let input = Input::new(if truncated { 11 } else { 10 }, &b"0123456789"[..]);
            let result = dest
                .put_with_limit(input, 3, 4, &Unfinished::default())
                .await;
            assert_eq!(result.is_err(), truncated, "{result:?}");
            assert_eq!(service.object_reads(), 0);
            let upload = service.0.lock().unwrap();
            assert_eq!(upload.aborted, truncated);
            assert_eq!(upload.completed, !truncated);
            let create = &upload.requests[0].2;
            assert_eq!(
                header(create, "x-amz-checksum-algorithm"),
                Some("CRC64NVME")
            );
            assert_eq!(header(create, "x-amz-checksum-type"), Some("FULL_OBJECT"));
            if !truncated {
                assert_eq!(
                    upload.parts,
                    [b"0123".to_vec(), b"4567".to_vec(), b"89".to_vec()]
                );
                let (method, _, complete) = upload.requests.last().unwrap();
                assert_eq!(method, "POST");
                assert_eq!(
                    header(complete, "x-amz-checksum-crc64nvme"),
                    Some(checksum("x-amz-checksum-crc64nvme", b"0123456789").as_str())
                );
            }
        }
    }

    // A write-only bucket: GET is denied, and nothing is read back.
    #[tokio::test]
    async fn writes_send_trailing_checksums_and_read_nothing_back() {
        for (bucket, trailer, algorithm) in [
            ("bucket", "x-amz-checksum-crc64nvme", "CRC64NVME"),
            ("data--usw2-az1--x-s3", "x-amz-checksum-crc32", "CRC32"),
        ] {
            for single_limit in [16, 3] {
                let service = Service::default();
                let dest = object(&service, bucket);
                dest.put_with_limit(
                    Input::new(10, &b"0123456789"[..]),
                    single_limit,
                    4,
                    &Unfinished::default(),
                )
                .await
                .unwrap();
                assert_eq!(service.object_reads(), 0);
                let upload = service.0.lock().unwrap();
                assert_eq!(upload.parts.concat(), b"0123456789");
                let writes: Vec<_> = upload
                    .requests
                    .iter()
                    .filter(|(method, uri, _)| !uri.contains("?session") && method != "GET")
                    .collect();
                assert_eq!(writes.len(), if single_limit == 16 { 1 } else { 5 });
                for (method, uri, headers) in writes {
                    if bucket != "bucket" {
                        assert!(header(headers, "x-amz-s3session-token").is_some());
                    }
                    if method == "PUT" {
                        assert_eq!(header(headers, "x-amz-trailer"), Some(trailer));
                        assert_eq!(
                            header(headers, "x-amz-sdk-checksum-algorithm"),
                            Some(algorithm)
                        );
                        assert_eq!(header(headers, "content-encoding"), Some("aws-chunked"));
                        assert!(header(headers, "x-amz-decoded-content-length").is_some());
                    } else {
                        // Never an algorithm header without its checksum.
                        assert!(
                            header(headers, "x-amz-sdk-checksum-algorithm").is_none(),
                            "{method} {uri}"
                        );
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn changed_or_unconfirmed_uploads_fail() {
        for (fault, single, expected) in [
            (Fault::Corrupt, true, "S3 PUT failed (HTTP 400, BadDigest)"),
            (
                Fault::Corrupt,
                false,
                "S3 UploadPart failed (HTTP 400, BadDigest)",
            ),
            (
                Fault::Unchecked,
                true,
                "destination S3 PUT checksum differs from source",
            ),
            (
                Fault::Unchecked,
                false,
                "destination S3 UploadPart checksum differs from source",
            ),
            (
                Fault::Silent,
                true,
                "destination S3 PUT returned no CRC64NVME checksum",
            ),
            (
                Fault::Silent,
                false,
                "destination S3 UploadPart returned no CRC64NVME checksum",
            ),
        ] {
            let service = Service::default();
            service.0.lock().unwrap().fault = fault;
            let failure = object(&service, "bucket")
                .put_with_limit(
                    Input::new(10, &b"0123456789"[..]),
                    if single { 16 } else { 3 },
                    4,
                    &Unfinished::default(),
                )
                .await
                .unwrap_err();
            assert!(
                format!("{failure:#}").starts_with(expected),
                "{fault:?}: {failure:#}"
            );
            if single && matches!(fault, Fault::Unchecked | Fault::Silent) {
                assert!(
                    format!("{failure:#}")
                        .contains("the destination may already contain the uploaded object"),
                    "{fault:?}: {failure:#}"
                );
            }
            let upload = service.0.lock().unwrap();
            assert!(!upload.completed);
            assert_eq!(upload.aborted, !single);
        }
    }

    #[tokio::test]
    async fn completion_checksum_failure_does_not_abort_committed_upload() {
        for (bucket, fault, expected) in [
            (
                "bucket",
                Fault::BadComplete,
                "destination S3 CompleteMultipartUpload checksum differs from source",
            ),
            (
                "bucket",
                Fault::SilentComplete,
                "destination S3 CompleteMultipartUpload returned no CRC64NVME checksum",
            ),
            (
                "data--usw2-az1--x-s3",
                Fault::BadComplete,
                "destination S3 CompleteMultipartUpload checksum differs from source",
            ),
            (
                "data--usw2-az1--x-s3",
                Fault::SilentComplete,
                "destination S3 CompleteMultipartUpload returned no CRC32 checksum",
            ),
        ] {
            let service = Service::default();
            service.0.lock().unwrap().fault = fault;
            let unfinished = Unfinished::default();
            let failure = object(&service, bucket)
                .put_with_limit(Input::new(10, &b"0123456789"[..]), 3, 4, &unfinished)
                .await
                .unwrap_err();
            let message = format!("{failure:#}");
            assert!(
                message.starts_with(expected),
                "{bucket} {fault:?}: {message}"
            );
            assert!(
                message.contains("the destination may already contain the uploaded object"),
                "{bucket} {fault:?}: {message}"
            );
            let upload = service.0.lock().unwrap();
            assert!(upload.completed, "{bucket} {fault:?}");
            assert!(
                !upload.aborted,
                "must not abort after CompleteMultipartUpload succeeded: {bucket} {fault:?}"
            );
        }
    }

    #[tokio::test]
    async fn multipart_checks_local_source_after_last_part_body() {
        let temp = crate::test_support::tempdir().unwrap();
        let path = temp.path().join("source");
        std::fs::write(&path, b"part").unwrap();
        let input = Input::file(std::fs::File::open(&path).unwrap()).unwrap();
        let service = Service::default();
        let dest = object(&service, "bucket");
        let unfinished = Unfinished::default();
        let (part_received, acknowledge) = service.hold_next_response("PUT");
        let edit = async {
            part_received.await.unwrap();
            std::fs::write(&path, b"changed").unwrap();
            acknowledge.send(()).unwrap();
        };
        let (result, ()) = tokio::join!(dest.put_with_limit(input, 3, 4, &unfinished), edit);
        assert_eq!(
            result.unwrap_err().to_string(),
            "source file changed during object stream"
        );
        let upload = service.0.lock().unwrap();
        assert_eq!(upload.parts, [b"part"]);
        assert!(upload.aborted && !upload.completed);
    }

    #[tokio::test]
    async fn interrupt_retries_an_inflight_abort() {
        let service = Service::default();
        let dest = object(&service, "bucket");
        let unfinished = Unfinished::default();
        let (abort_started, resume) = service.hold_next_response("DELETE");
        let truncated = Input::new(10, &b"short"[..]);
        tokio::select! {
            result = dest.put_with_limit(truncated, 3, 4, &unfinished) => panic!("upload ended: {result:?}"),
            result = abort_started => result.unwrap(),
        }
        let failure = unfinished.cancel().await.unwrap_err();
        assert_eq!(failure.to_string(), "object stream cancelled");
        assert!(resume.is_closed());
        let upload = service.0.lock().unwrap();
        assert!(upload.aborted && !upload.completed);
        assert!(upload
            .requests
            .iter()
            .any(|(method, uri, _)| method == "DELETE" && uri.contains("uploadId=fixture")));
    }

    #[test]
    fn s3_errors_only_show_known_codes_and_regions() {
        use aws_sdk_s3::{error::ErrorMetadata, operation::put_object::PutObjectError};
        let signature = "a".repeat(64);
        for (code, region, expected) in [
            (
                "AccessDenied",
                "eu-west-1",
                "HTTP 403, AccessDenied, bucket region eu-west-1",
            ),
            (
                "echoed-token",
                "us-east-1",
                "HTTP 403, bucket region us-east-1",
            ),
            ("SlowDown", signature.as_str(), "HTTP 403, SlowDown"),
            (signature.as_str(), "echoed-token", "HTTP 403"),
        ] {
            let error = PutObjectError::generic(ErrorMetadata::builder().code(code).build());
            let mut response = HttpResponse::new(403u16.try_into().unwrap(), SdkBody::empty());
            response
                .headers_mut()
                .insert("x-amz-bucket-region", region.to_owned());
            let failure = status_error("PUT", SdkError::service_error(error, response));
            assert_eq!(
                format!("{failure:#}"),
                format!("S3 PUT failed ({expected})")
            );
        }
    }

    #[tokio::test]
    async fn get_refuses_any_status_but_200() {
        let service = Service::default();
        service.0.lock().unwrap().parts.push(b"partial".to_vec());
        service.0.lock().unwrap().get_status = Some(206);
        let failure = object(&service, "bucket").get().await.err().unwrap();
        assert!(format!("{failure:#}").contains("HTTP 206"), "{failure:#}");
    }

    #[tokio::test]
    async fn interrupted_multipart_upload_is_aborted() {
        let service = Service::default();
        let dest = object(&service, "bucket");
        // The first part arrives; the rest of the source never does.
        let (mut writer, reader) = tokio::io::duplex(64);
        writer.write_all(b"0123").await.unwrap();
        let unfinished = Unfinished::default();
        let parts = async {
            while service.0.lock().unwrap().parts.is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::select! {
            result = dest.put_with_limit(Input::new(10, reader), 3, 4, &unfinished) => {
                panic!("upload ended: {result:?}")
            }
            () = parts => {}
        }
        let failure = unfinished.cancel().await.unwrap_err();
        assert_eq!(failure.to_string(), "object stream cancelled");
        let upload = service.0.lock().unwrap();
        assert!(upload.aborted && !upload.completed);
        drop(writer);
    }
}
