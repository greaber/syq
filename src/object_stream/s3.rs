use super::{environment, express, uri::service_url, Input, CHUNK, REQUEST_TIMEOUT};
use anyhow::{anyhow, ensure, Context, Result};
use aws_config::{profile::ProfileFileCredentialsProvider, provider_config::ProviderConfig};
use aws_sdk_s3::{
    config::{
        retry::RetryConfig, timeout::TimeoutConfig, Region, RequestChecksumCalculation,
        StalledStreamProtectionConfig,
    },
    error::{ProvideErrorMetadata, SdkError},
    primitives::ByteStream,
    types::{BucketLocationConstraint, CompletedMultipartUpload, CompletedPart, SessionMode},
    Client,
};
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
        let mut config = aws_sdk_s3::config::Builder::from(&shared)
            .region(region.clone())
            .retry_config(RetryConfig::disabled())
            .timeout_config(
                TimeoutConfig::builder()
                    .connect_timeout(Duration::from_secs(15))
                    .operation_timeout(REQUEST_TIMEOUT)
                    .build(),
            )
            // The SDK's default fails a transfer after 20 s without progress.
            // Input allows READ_TIMEOUT for each read and send instead.
            .stalled_stream_protection(StalledStreamProtectionConfig::disabled())
            .request_checksum_calculation(RequestChecksumCalculation::WhenRequired);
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

    pub async fn get(&self, etag: Option<String>) -> Result<Input> {
        let response = self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(&self.key)
            .set_if_match(etag)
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

    pub async fn put_verified(&self, input: Input, unfinished: &Unfinished) -> Result<()> {
        self.put_with_limit(input, SINGLE_PUT_LIMIT, MIN_PART, unfinished)
            .await
    }

    async fn put_with_limit(
        &self,
        input: Input,
        single_limit: u64,
        min_part: u64,
        unfinished: &Unfinished,
    ) -> Result<()> {
        let input = input.with_digest();
        let length = input.length;
        // No request names a checksum algorithm: with checksums calculated
        // only when required, the SDK would send the algorithm header without
        // a checksum, which S3 rejects. The read-back digest covers the data.
        let (source, etag) = if length <= single_limit {
            input
                .send(length, |body| async move {
                    self.client
                        .put_object()
                        .bucket(&self.bucket)
                        .key(&self.key)
                        .content_length(length as i64)
                        .body(ByteStream::new(body))
                        .customize()
                        .disable_payload_signing()
                        .send()
                        .await
                        .map(|r| r.e_tag)
                        .map_err(|e| status_error("PUT", e))
                })
                .await?
        } else {
            let part_size = min_part.max(length.div_ceil(10_000));
            ensure!(
                part_size <= 5 << 30,
                "object exceeds the S3 multipart size limit"
            );
            let id = self
                .client
                .create_multipart_upload()
                .bucket(&self.bucket)
                .key(&self.key)
                .send()
                .await
                .map_err(|e| status_error("CreateMultipartUpload", e))?
                .upload_id
                .context("missing S3 upload ID")?;
            unfinished.start(self, &id);
            match self.upload_parts(input, &id, part_size).await {
                Ok(uploaded) => {
                    unfinished.finish();
                    uploaded
                }
                Err(failure) => return Err(unfinished.abort(failure).await),
            }
        };
        let mut stored = self.get(etag).await?.with_digest();
        ensure!(
            stored.length == length,
            "destination S3 Content-Length differs from source"
        );
        while stored.chunk(CHUNK).await?.is_some() {}
        ensure!(
            stored.digest() == source.digest(),
            "destination S3 digest differs from source"
        );
        Ok(())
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
    ) -> Result<(Input, Option<String>)> {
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
                .content_length(len as i64);
            let (next, response) = source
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
            parts.push(
                CompletedPart::builder()
                    .part_number(n)
                    .e_tag(response.e_tag.context("missing S3 part ETag")?)
                    .build(),
            );
            source = next;
        }
        source.check_unchanged()?;
        let response = self
            .client
            .complete_multipart_upload()
            .bucket(&self.bucket)
            .key(&self.key)
            .upload_id(id)
            .multipart_upload(
                CompletedMultipartUpload::builder()
                    .set_parts(Some(parts))
                    .build(),
            )
            .send()
            .await
            .map_err(|e| status_error("CompleteMultipartUpload", e))?;
        Ok((source, response.e_tag))
    }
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
    use std::sync::{Arc, Mutex};
    use tokio::{io::AsyncWriteExt, sync::oneshot};

    #[derive(Debug, Default)]
    struct Upload {
        parts: Vec<Vec<u8>>,
        // Method, path and query, and lowercase header names of each request.
        requests: Vec<(String, String, Vec<String>)>,
        get_status: Option<u16>,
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
    }

    impl HttpConnector for Service {
        fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
            let uploads = self.0.clone();
            HttpConnectorFuture::new(async move {
                let method = request.method().to_owned();
                let uri = request.uri().to_owned();
                let names = request
                    .headers()
                    .iter()
                    .map(|(name, _)| name.to_ascii_lowercase())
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
                upload.requests.push((method.clone(), uri.clone(), names));
                let mut status = 200;
                let body = match method.as_str() {
                    "GET" if uri.contains("?session") => SdkBody::from("<CreateSessionResult><Credentials><AccessKeyId>session</AccessKeyId><SecretAccessKey>secret</SecretAccessKey><SessionToken>token</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials></CreateSessionResult>"),
                    "POST" if uri.contains("uploads") => SdkBody::from("<InitiateMultipartUploadResult><UploadId>fixture</UploadId></InitiateMultipartUploadResult>"),
                    "PUT" => {
                        if let Ok(bytes) = bytes {
                            upload.parts.push(bytes.to_bytes().to_vec());
                        } else {
                            status = 400;
                        }
                        SdkBody::empty()
                    }
                    "POST" => {
                        upload.completed = true;
                        SdkBody::from("<CompleteMultipartUploadResult><ETag>object</ETag></CompleteMultipartUploadResult>")
                    }
                    "DELETE" => {
                        upload.aborted = true;
                        status = 204;
                        SdkBody::empty()
                    }
                    "GET" => {
                        status = upload.get_status.unwrap_or(200);
                        SdkBody::from(upload.parts.concat())
                    }
                    _ => panic!("unexpected operation"),
                };
                let len = body.content_length().unwrap();
                let mut response = HttpResponse::new(status.try_into().unwrap(), body);
                response
                    .headers_mut()
                    .insert("content-length", len.to_string());
                response.headers_mut().insert("etag", "fixture");
                Ok(response)
            })
        }
    }

    fn object(service: &Service, bucket: &str) -> S3Object {
        let http = service.clone();
        let config = aws_sdk_s3::config::Builder::new()
            .behavior_version_latest()
            .region(Region::new("us-west-2"))
            .credentials_provider(aws_credential_types::Credentials::new(
                "id", "secret", None, None, "fixture",
            ))
            .request_checksum_calculation(RequestChecksumCalculation::WhenRequired)
            .stalled_stream_protection(StalledStreamProtectionConfig::disabled())
            .retry_config(RetryConfig::disabled())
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
    async fn multipart_verifies_complete_data_and_aborts_on_truncation() {
        for truncated in [false, true] {
            let service = Service::default();
            let dest = object(&service, "bucket");
            let input = Input::new(if truncated { 11 } else { 10 }, &b"0123456789"[..]);
            let result = dest
                .put_with_limit(input, 3, 4, &Unfinished::default())
                .await;
            assert_eq!(result.is_err(), truncated, "{result:?}");
            let upload = service.0.lock().unwrap();
            assert_eq!(upload.aborted, truncated);
            assert_eq!(upload.completed, !truncated);
            if !truncated {
                assert_eq!(
                    upload.parts,
                    [b"0123".to_vec(), b"4567".to_vec(), b"89".to_vec()]
                );
            }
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

    // Directory buckets reject an algorithm header without its checksum.
    #[tokio::test]
    async fn express_writes_carry_no_partial_checksum_headers() {
        for single_limit in [16, 3] {
            let service = Service::default();
            let dest = object(&service, "data--usw2-az1--x-s3");
            dest.put_with_limit(
                Input::new(10, &b"0123456789"[..]),
                single_limit,
                4,
                &Unfinished::default(),
            )
            .await
            .unwrap();
            let upload = service.0.lock().unwrap();
            let writes: Vec<_> = upload
                .requests
                .iter()
                .filter(|(method, _, _)| method != "GET")
                .collect();
            assert_eq!(writes.len(), if single_limit == 16 { 1 } else { 5 });
            for (method, uri, names) in writes {
                assert!(names.iter().any(|name| name == "x-amz-s3session-token"));
                for name in names {
                    assert!(
                        !name.starts_with("x-amz-checksum")
                            && !name.starts_with("x-amz-sdk-checksum")
                            && name != "x-amz-trailer"
                            && name != "content-encoding",
                        "{method} {uri} sent {name}"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn get_refuses_any_status_but_200() {
        let service = Service::default();
        service.0.lock().unwrap().parts.push(b"partial".to_vec());
        service.0.lock().unwrap().get_status = Some(206);
        let failure = object(&service, "bucket").get(None).await.err().unwrap();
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
