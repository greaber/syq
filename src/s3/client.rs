pub(super) mod path;
mod region;
mod transport;

use super::{
    listing::engine::{split::Expected, Store},
    Header, Options,
};
use anyhow::{bail, Context, Result};
use aws_sdk_s3::{
    config::{retry::RetryConfig, timeout::TimeoutConfig, Region, RequestChecksumCalculation},
    operation::get_object::GetObjectOutput,
    Client,
};
use aws_smithy_http_client::{
    proxy::ProxyConfig,
    tls::{self, rustls_provider::CryptoMode, TlsContext, TrustStore},
    ConnectorBuilder,
};
use aws_smithy_runtime_api::{
    box_error::BoxError,
    client::{
        http::{http_client_fn, HttpClient, SharedHttpClient},
        interceptors::{
            context::{
                BeforeDeserializationInterceptorContextMut,
                BeforeDeserializationInterceptorContextRef,
                BeforeSerializationInterceptorContextRef, BeforeTransmitInterceptorContextMut,
                BeforeTransmitInterceptorContextRef, FinalizerInterceptorContextRef,
                InterceptorContext,
            },
            Intercept,
        },
        retries::classifiers::{ClassifyRetry, RetryAction, RetryClassifierPriority},
        runtime_components::RuntimeComponents,
    },
};
use aws_smithy_types::config_bag::ConfigBag;
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, sync::atomic::AtomicBool, time::Duration};
#[cfg(test)]
pub(super) mod for_tests {
    pub(in crate::s3) use super::transport::{certified, http_client_for};
}
use transport::http_client_for;
pub(super) use transport::{
    callback_request, connect_directly, is_shortage, let_close, open_to, pile_up, shares_header,
    shares_upload, source_metadata, upload_try, used, waited_longest, whole_object, Ahead, Answers,
    Cost, Doubled, Next, NoAnswer, Socket, Waited,
};
#[cfg(test)]
pub(super) use transport::{client_with, http_client, left};

// The SDK retries throttling only by known error codes in an XML body. HEAD
// responses have no body, and some providers send HTTP 429 with other codes,
// so classify the status itself for every operation. A 429 response means the
// request was not processed, so a retry within the bounded budget is safe.
#[derive(Debug)]
pub(super) struct Throttling;
impl ClassifyRetry for Throttling {
    fn classify_retry(&self, context: &InterceptorContext) -> RetryAction {
        if let Some(response) = context.response().filter(|r| r.status().as_u16() == 429) {
            // R2 sends Retry-After seconds; the SDK only reads x-amz-retry-after.
            super::retry::server_delay(response)
                // A zero hint must not disable the SDK's normal backoff.
                .filter(|delay| !delay.is_zero())
                .map_or_else(RetryAction::throttling_error, |delay| {
                    RetryAction::retryable_error_with_explicit_delay(
                        aws_smithy_types::retry::ErrorKind::ThrottlingError,
                        delay,
                    )
                })
        } else {
            RetryAction::NoActionIndicated
        }
    }
    fn name(&self) -> &'static str {
        "S3 HTTP 429 throttling"
    }
    fn priority(&self) -> RetryClassifierPriority {
        // Run after AWS error-code and modeled-error classification so known
        // codes such as SlowDown cannot discard our Retry-After delay.
        RetryClassifierPriority::run_after(
            RetryClassifierPriority::modeled_as_retryable_classifier(),
        )
    }
}

/// Requests wrapped by their own retry loop run without SDK retries, so
/// `s3-retries` is one budget per request. Uploads need the loop because the
/// SDK cannot rewind a file body; downloads need it because a response body
/// can fail after the headers arrive. Every other request keeps SDK retries.
pub(super) fn without_sdk_retries() -> aws_sdk_s3::config::Builder {
    aws_sdk_s3::config::Builder::new()
        .retry_config(RetryConfig::disabled())
        .interceptor(OwnRetries)
}

/// A request whose result the SDK should not report to the outage stop.
/// Usually syq's own retry loop does that.
#[derive(Debug)]
struct OwnRetries;
impl aws_smithy_types::config_bag::Storable for OwnRetries {
    type Storer = aws_smithy_types::config_bag::StoreReplace<Self>;
}
impl Intercept for OwnRetries {
    fn name(&self) -> &'static str {
        "SyqOwnRetries"
    }
    fn read_before_execution(
        &self,
        _: &BeforeSerializationInterceptorContextRef<'_>,
        cfg: &mut ConfigBag,
    ) -> std::result::Result<(), BoxError> {
        cfg.interceptor_state().store_put(OwnRetries);
        Ok(())
    }
}

/// The service's answer still counts towards request limits, including a
/// refusal. A discarded page has no more attempts and no result to report.
pub(super) fn last_listing_attempt(cfg: &mut ConfigBag) {
    cfg.interceptor_state().store_put(RetryConfig::disabled());
    cfg.interceptor_state().store_put(OwnRetries);
}

/// Establishing a TCP/TLS connection must complete within this limit.
pub(super) const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Waiting for S3 response headers must not stall indefinitely. Uploads and
/// long server-side operations override this per request.
pub(super) const HEADER_TIMEOUT: Duration = Duration::from_secs(60);
/// The least for the answer to a part of an upload, from when the service has all of it. Most
/// answer within seconds, and if one does not, it may take minutes, or never answer.
pub(super) const PART_TIMEOUT: Duration = Duration::from_secs(30);
/// The most for that. A proxy can have many parts whole, and still be sending them on.
pub(super) const LONGEST_TIMEOUT: Duration = Duration::from_secs(20 * 60);
/// How long nothing at all may move for a part. One that shares a slow line with many others can
/// wait long for its turn.
pub(super) const STUCK_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// Maximum silence while actively awaiting response-body bytes.
pub(super) const BODY_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Server-side copies (up to 5 GiB) and large multipart completions can work on
/// the provider for several minutes before answering on stores that do not
/// stream early whitespace keepalives.
pub(super) const LONG_RESPONSE_TIMEOUT: Duration = Duration::from_secs(600);

/// A response body gave no data for [`BODY_IDLE_TIMEOUT`].
#[derive(Debug)]
pub(super) struct BodyStalled;
impl std::fmt::Display for BodyStalled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "S3 response body stalled for {}s without receiving data",
            BODY_IDLE_TIMEOUT.as_secs()
        )
    }
}
impl std::error::Error for BodyStalled {}

/// The error for that, which is also noted.
pub(super) fn body_stalled() -> BodyStalled {
    super::stall::failed(super::stall::Failure::TIMEOUT);
    super::diagnostics::no_data(super::stall::Failure::TIMEOUT);
    BodyStalled
}

/// Await `read`, one read of a response body, for at most
/// [`BODY_IDLE_TIMEOUT`]. The limit is on each read, so a body that keeps
/// arriving may take any time in all.
pub(super) async fn body_read<F: std::future::Future>(
    read: F,
) -> std::result::Result<F::Output, BodyStalled> {
    tokio::time::timeout(BODY_IDLE_TIMEOUT, read)
        .await
        .map_err(|_| body_stalled())
}

/// Default per-request timeouts: bounded connection setup and header wait, with
/// no total operation duration deadline so slow links making steady progress
/// can still finish.
pub(super) fn request_timeouts() -> TimeoutConfig {
    TimeoutConfig::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(HEADER_TIMEOUT)
        .disable_operation_timeout()
        .disable_operation_attempt_timeout()
        .build()
}

/// Uploads stream a request body whose transmission time grows with object or
/// part size and link bandwidth. Because the HTTP client's `read_timeout`
/// covers sending the full request body plus awaiting response headers, uploads
/// disable it while keeping connection setup and response-body idle limits. The
/// transport ends parts that the service does not answer, or that got stuck.
pub(super) fn upload_config() -> aws_sdk_s3::config::Builder {
    without_sdk_retries().timeout_config(
        TimeoutConfig::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .disable_read_timeout()
            .disable_operation_timeout()
            .disable_operation_attempt_timeout()
            .build(),
    )
}

/// An object that is uploaded whole.
pub(super) struct Put<'a> {
    pub bucket: &'a str,
    pub key: &'a str,
    pub body: aws_sdk_s3::primitives::ByteStream,
    pub length: u64,
    pub sha256: Option<String>,
    pub md5: Option<String>,
    pub metadata: &'a Metadata,
    /// Only if nothing has this key yet.
    pub must_be_new: bool,
}
impl Put<'_> {
    /// Its request, which goes by `config`.
    pub fn request(
        self,
        client: &Client,
        config: aws_sdk_s3::config::Builder,
    ) -> aws_sdk_s3::client::customize::CustomizableOperation<
        aws_sdk_s3::operation::put_object::PutObjectOutput,
        aws_sdk_s3::operation::put_object::PutObjectError,
        aws_sdk_s3::operation::put_object::builders::PutObjectFluentBuilder,
    > {
        client
            .put_object()
            .bucket(self.bucket)
            .key(self.key)
            .body(self.body)
            .content_length(self.length as i64)
            .set_checksum_sha256(self.sha256)
            .set_content_md5(self.md5)
            .set_metadata(Some(self.metadata.encode()))
            .set_if_none_match(self.must_be_new.then(|| "*".into()))
            .customize()
            .config_override(config)
            .disable_payload_signing()
    }
}

/// Longer header and response-body idle limit for server-side copy and
/// multipart completion operations.
pub(super) fn long_response_timeouts() -> aws_sdk_s3::config::Builder {
    aws_sdk_s3::config::Builder::new().timeout_config(
        TimeoutConfig::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .read_timeout(LONG_RESPONSE_TIMEOUT)
            .disable_operation_timeout()
            .disable_operation_attempt_timeout()
            .build(),
    )
}

/// Time HEAD and LIST responses to their headers, less any wait for a
/// signature. One that had to wait for a local port tells nothing, nor does one
/// while a stuck connection was replaced. Each is one small exchange, unlike
/// data requests, whose duration follows their bodies.
/// Only an answer about the object or listing counts: errors and throttling
/// describe the service, and a redirect comes from a region that does not hold
/// the bucket.
#[derive(Debug)]
struct ControlLatency {
    samples: std::sync::Arc<super::tuning::ControlSamples>,
    seen_response: std::sync::atomic::AtomicBool,
}

impl ControlLatency {
    fn new(samples: std::sync::Arc<super::tuning::ControlSamples>) -> Self {
        Self {
            samples,
            seen_response: std::sync::atomic::AtomicBool::new(false),
        }
    }
}
/// When a request was sent, whether it is sure to open a connection, and how many had been
/// replaced by then.
#[derive(Debug)]
struct ControlStart(tokio::time::Instant, bool, u64);
impl aws_smithy_types::config_bag::Storable for ControlStart {
    type Storer = aws_smithy_types::config_bag::StoreReplace<Self>;
}
/// Report each SDK-retried request's final outcome. Requests marked by
/// `OwnRetries` are reported by syq's own retry loop instead.
#[derive(Debug)]
struct ObserveOutage(std::sync::Arc<super::outage::Outage>);
impl Intercept for ObserveOutage {
    fn name(&self) -> &'static str {
        "SyqS3Outage"
    }
    fn read_before_transmit(
        &self,
        context: &BeforeTransmitInterceptorContextRef<'_>,
        _: &RuntimeComponents,
        cfg: &mut ConfigBag,
    ) -> std::result::Result<(), BoxError> {
        super::tuning::sends(context.request().method());
        if super::stall::any_failed() {
            // Another machine may have to sign it now. `cancel::Connector` counts it next.
            cfg.interceptor_state().unset::<super::stall::Again>();
        }
        Ok(())
    }
    // Once an attempt is over, with the body of a refusal, and before the wait
    // for the next one. S3 answers 503 when asked to slow down, and HEAD
    // carries no error code.
    fn read_after_attempt(
        &self,
        context: &FinalizerInterceptorContextRef<'_>,
        _: &RuntimeComponents,
        cfg: &mut ConfigBag,
    ) -> std::result::Result<(), BoxError> {
        let response = context.response();
        let status = response.map(|response| response.status().as_u16());
        let wait = match status {
            Some(429 | 503) => response.and_then(super::retry::server_delay),
            _ => None,
        };
        let wait = wait.unwrap_or_default();
        super::tuning::attempted(status, wait);
        // An answer that begins with 200 can end with an error.
        let accepted = context.output_or_error().is_some_and(|r| r.is_ok());
        let refused = matches!(status, Some(429 | 503)).then_some(wait);
        if refused.is_some() {
            self.0.refused();
        }
        super::tuning::Peers::attempted(accepted, refused);
        match context.output_or_error() {
            // The data of an object has yet to come.
            Some(Ok(output)) if output.downcast_ref::<GetObjectOutput>().is_some() => {}
            Some(Err(error)) if !status.is_some_and(super::stall::is_final) => {
                let failure = super::stall::Failure::new(status, error);
                if failure != super::stall::Failure::GIVEN_UP {
                    super::stall::failed(failure);
                    // While the SDK waits, if it sends the request again.
                    cfg.interceptor_state().store_put(super::stall::again());
                }
            }
            _ => super::stall::progress(),
        }
        Ok(())
    }
    fn read_after_execution(
        &self,
        context: &FinalizerInterceptorContextRef<'_>,
        components: &RuntimeComponents,
        cfg: &mut ConfigBag,
    ) -> std::result::Result<(), BoxError> {
        if cfg.load::<OwnRetries>().is_some() {
            return Ok(());
        }
        if context.output_or_error().is_some_and(|r| r.is_ok()) {
            self.0.responded();
        } else {
            // Classify the final error as the SDK's retry strategy does.
            let action = aws_smithy_runtime::client::retries::classifiers::run_classifiers_on_ctx(
                components.retry_classifiers(),
                context.inner(),
            );
            self.0
                .failed(matches!(action, RetryAction::RetryIndicated(_)));
        }
        Ok(())
    }
}

/// Google Cloud Storage sends the checksum of the whole object with each range
/// of it. The SDK and [`super::transfer`] would compare it with the range, and
/// give up every one. A range that is the whole object keeps its checksum.
#[derive(Debug)]
struct ChecksumsOfRanges;
impl Intercept for ChecksumsOfRanges {
    fn name(&self) -> &'static str {
        "SyqS3ChecksumsOfRanges"
    }
    fn modify_before_deserialization(
        &self,
        context: &mut BeforeDeserializationInterceptorContextMut<'_>,
        _: &RuntimeComponents,
        _: &mut ConfigBag,
    ) -> std::result::Result<(), BoxError> {
        let headers = context.response_mut().headers_mut();
        let google = headers.contains_key("x-goog-hash");
        if google && headers.get("content-range").is_some_and(leaves_some_out) {
            for sum in [
                "x-amz-checksum-crc32",
                "x-amz-checksum-crc32c",
                "x-amz-checksum-crc64nvme",
                "x-amz-checksum-sha1",
                "x-amz-checksum-sha256",
            ] {
                headers.remove(sum);
            }
        }
        Ok(())
    }
}

/// Whether a `Content-Range` such as `bytes 0-3/8` is part of an object only.
fn leaves_some_out(range: &str) -> bool {
    let parsed = || {
        let (range, size) = range.strip_prefix("bytes ")?.split_once('/')?;
        let (first, last) = range.split_once('-')?;
        let number = |text: &str| text.parse::<u64>().ok();
        let (first, last, size) = (number(first)?, number(last)?, number(size)?);
        Some(first <= last && last < size && (first > 0 || last + 1 < size))
    };
    parsed().unwrap_or(false)
}

impl Intercept for ControlLatency {
    fn name(&self) -> &'static str {
        "SyqS3ControlLatency"
    }
    fn modify_before_transmit(
        &self,
        context: &mut BeforeTransmitInterceptorContextMut<'_>,
        _: &RuntimeComponents,
        cfg: &mut ConfigBag,
    ) -> std::result::Result<(), BoxError> {
        let request = context.request();
        if request.method() == "HEAD"
            || (request.method() == "GET" && request.uri().contains("list-type="))
        {
            let answered = self
                .seen_response
                .load(std::sync::atomic::Ordering::Relaxed);
            let connects = !answered && TOGETHER.try_with(|()| ()).is_ok();
            let now = tokio::time::Instant::now();
            cfg.interceptor_state()
                .store_put(ControlStart(now, connects, transport::replaced()));
        }
        Ok(())
    }
    fn read_after_transmit(
        &self,
        context: &BeforeDeserializationInterceptorContextRef<'_>,
        _: &RuntimeComponents,
        cfg: &mut ConfigBag,
    ) -> std::result::Result<(), BoxError> {
        let response = context.response();
        let status = response.status().as_u16();
        // Another machine on the way can answer with an error of its own.
        if (200..300).contains(&status) || status == 404 {
            if let Some(date) = response.headers().get("date") {
                self.samples.observe_date(date);
            }
            if response.headers().contains_key("x-goog-metageneration") {
                self.samples.observe_google();
            }
        }
        if let Some(&ControlStart(start, connects, replaced)) = cfg.load::<ControlStart>() {
            let held = response.extension::<transport::Held>().is_some()
                || transport::replaced() != replaced;
            if !held && ((200..300).contains(&status) || status == 404) {
                let signing = response
                    .extension::<super::authorization::SigningWait>()
                    .map_or(Duration::ZERO, |wait| wait.0);
                let elapsed = start.elapsed().saturating_sub(signing);
                // The first response may include connection setup; see
                // `ControlSamples`.
                let first = !self
                    .seen_response
                    .swap(true, std::sync::atomic::Ordering::Relaxed);
                if !first && !connects {
                    self.samples.observe(elapsed);
                } else {
                    self.samples.observe_first(elapsed);
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug)]
struct Headers {
    every: Vec<Header>,
    write: Vec<Header>,
}
impl Intercept for Headers {
    fn name(&self) -> &'static str {
        "SyqS3Headers"
    }
    fn read_before_attempt(
        &self,
        context: &BeforeTransmitInterceptorContextRef<'_>,
        _: &RuntimeComponents,
        cfg: &mut ConfigBag,
    ) -> std::result::Result<(), BoxError> {
        if let Some(attempt) = super::diagnostics::request(context.request(), cfg) {
            cfg.interceptor_state().store_put(attempt);
        }
        Ok(())
    }
    fn modify_before_transmit(
        &self,
        context: &mut BeforeTransmitInterceptorContextMut<'_>,
        _: &RuntimeComponents,
        cfg: &mut ConfigBag,
    ) -> std::result::Result<(), BoxError> {
        if let Some(attempt) = super::diagnostics::attempt(cfg) {
            attempt.sends(context.request_mut());
        }
        Ok(())
    }
    fn read_after_transmit(
        &self,
        context: &BeforeDeserializationInterceptorContextRef<'_>,
        _: &RuntimeComponents,
        cfg: &mut ConfigBag,
    ) -> std::result::Result<(), BoxError> {
        if let Some(attempt) = super::diagnostics::attempt(cfg) {
            let response = context.response();
            let held = response.extension::<transport::Held>().is_some();
            attempt.answered(response.status().as_u16(), held);
        }
        Ok(())
    }
    fn read_after_attempt(
        &self,
        context: &FinalizerInterceptorContextRef<'_>,
        _: &RuntimeComponents,
        cfg: &mut ConfigBag,
    ) -> std::result::Result<(), BoxError> {
        if let Some(attempt) = super::diagnostics::attempt(cfg) {
            let error = context.output_or_error().and_then(|result| result.err());
            attempt.ends(error.map(|error| error as _));
        }
        Ok(())
    }
    fn modify_before_signing(
        &self,
        context: &mut BeforeTransmitInterceptorContextMut<'_>,
        _: &RuntimeComponents,
        cfg: &mut ConfigBag,
    ) -> std::result::Result<(), BoxError> {
        let request = context.request_mut();
        let put = request.method() == "PUT";
        let could_write = !self.write.is_empty() && (put || request.method() == "POST");
        if self.every.is_empty()
            && !could_write
            && !(put && request.headers().get("x-amz-checksum-sha256").is_some())
        {
            return Ok(());
        }

        // The SDK has already constructed the URI. Decode query names only
        // on requests that use them to select headers or payload signing.
        let writes =
            could_write && super::writes_object(request.method(), query_names(request.uri()));
        for Header(name, value) in self
            .every
            .iter()
            .chain(self.write.iter().filter(|_| writes))
        {
            request
                .headers_mut()
                .try_insert(name.clone(), value.clone())?;
        }
        if put {
            if let Some(checksum) = request.headers().get("x-amz-checksum-sha256") {
                let multipart = query_names(request.uri()).any(|key| key == "uploadId");
                if let Some(hash) =
                    super::checksum::single_put_payload("PUT", multipart, Some(checksum))?
                {
                    cfg.interceptor_state()
                        .store_put(aws_runtime::auth::PayloadSigningOverride::Precomputed(hash));
                }
            }
        }
        Ok(())
    }
}

pub(super) fn query_names(uri: &str) -> impl Iterator<Item = std::borrow::Cow<'_, str>> {
    let query = uri.split_once('?').map_or("", |(_, query)| query);
    url::form_urlencoded::parse(query.as_bytes()).map(|(key, _)| key)
}

/// S3 names a bucket's region on every response, including the redirect or
/// denial that a request sent to the wrong region receives.
fn response_region(
    response: Option<&aws_smithy_runtime_api::client::orchestrator::HttpResponse>,
) -> Option<String> {
    response?
        .headers()
        .get("x-amz-bucket-region")
        .map(str::to_owned)
}

/// Error class, retryability and optional OS error kind for results.
pub(super) type FailureClassification = (&'static str, &'static str, Option<&'static str>);

pub(super) fn failure_classification(
    code: Option<&str>,
    status: Option<u16>,
) -> FailureClassification {
    match code {
        Some("AccessDenied" | "InvalidAccessKeyId" | "SignatureDoesNotMatch") => {
            ("io", "no", Some("permission_denied"))
        }
        Some("NoSuchBucket") => ("io", "no", Some("not_found")),
        Some("PreconditionFailed") => ("conflict", "no", None),
        Some("ConditionalRequestConflict") => ("conflict", "unknown", None),
        Some("InvalidArgument" | "InvalidRequest" | "InvalidBucketName") => {
            ("usage", "no", Some("invalid_input"))
        }
        Some(
            "SlowDown"
            | "Throttling"
            | "ThrottlingException"
            | "RequestTimeout"
            | "InternalError"
            | "ServiceUnavailable"
            | "503",
        ) => ("transport", "yes", None),
        _ => match status {
            Some(403) => ("io", "no", Some("permission_denied")),
            Some(status) if super::outage::transient_status(status) => ("transport", "yes", None),
            _ => ("transport", "unknown", None),
        },
    }
}

#[derive(Debug)]
pub(super) struct RequestFailure {
    operation: String,
    status: Option<u16>,
    region: Option<String>,
    pub(super) classification: FailureClassification,
}
impl RequestFailure {
    pub(super) fn region_mismatch(&self) -> bool {
        self.status == Some(301) && self.region.is_some()
    }
    pub(super) fn denied(&self) -> bool {
        self.status == Some(403)
    }
    /// Whether the same request would be refused again.
    pub(super) fn turned_down(&self) -> bool {
        self.status
            .is_some_and(|status| matches!(status, 400..=499 | 501) && !matches!(status, 408 | 429))
    }
    #[cfg(test)]
    pub(super) fn refused_for_test(operation: &str) -> Self {
        Self {
            operation: operation.into(),
            status: Some(403),
            region: None,
            classification: failure_classification(None, Some(403)),
        }
    }
}
impl std::fmt::Display for RequestFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} failed", self.operation)?;
        if let Some(status) = self.status {
            write!(f, " (HTTP {status})")?;
        }
        if let (Some(301), Some(region)) = (self.status, &self.region) {
            write!(
                f,
                ": the bucket is in region {region}; pass --s3-region {region} or set AWS_REGION"
            )?;
        }
        Ok(())
    }
}

/// Classify at the request boundary. Once the SDK converts the error it
/// can lose the status, and a local upload read can look like a network error.
fn request_classification<E: aws_sdk_s3::error::ProvideErrorMetadata>(
    error: &aws_sdk_s3::error::SdkError<E>,
    status: Option<u16>,
) -> FailureClassification {
    use aws_sdk_s3::error::SdkError;
    if let SdkError::DispatchFailure(failure) = error {
        if let Some(read) = failure
            .as_connector_error()
            .into_iter()
            .flat_map(super::retry::causes)
            .find_map(|cause| cause.downcast_ref::<super::file_body::ReadFailure>())
        {
            return ("io", "unknown", Some(crate::transfer::io_os_kind(&read.0)));
        }
    }
    if matches!(error, SdkError::ConstructionFailure(_)) {
        return ("usage", "no", Some("invalid_input"));
    }
    if super::retry::permanent(error) {
        return ("transport", "no", None);
    }
    let code = error.as_service_error().and_then(|e| e.code());
    // The SDK supplies NotFound for a 404 with no error body.
    if matches!(code, Some("NoSuchKey" | "NotFound")) || (code.is_none() && status == Some(404)) {
        return ("io", "unknown", Some("not_found"));
    }
    if status == Some(412) || code == Some("PreconditionFailed") {
        return ("conflict", "no", None);
    }
    if status == Some(409) || code == Some("ConditionalRequestConflict") {
        return ("conflict", "unknown", None);
    }
    if matches!(
        code,
        Some("InvalidToken" | "ExpiredToken" | "TokenRefreshRequired")
    ) {
        return ("io", "no", Some("permission_denied"));
    }
    failure_classification(code, status)
}

/// Preserve structured region information for the two-endpoint copy diagnostic.
pub(super) fn failure<E: aws_sdk_s3::error::ProvideErrorMetadata>(
    operation: &str,
    error: &aws_sdk_s3::error::SdkError<E>,
) -> RequestFailure {
    let status = error.raw_response().map(|r| r.status().as_u16());
    RequestFailure {
        operation: operation.into(),
        status,
        region: response_region(error.raw_response()),
        classification: request_classification(error, status),
    }
}

/// The source of a copy is no longer the one that the copy is for.
pub(super) fn source_changed(operation: &str) -> anyhow::Error {
    anyhow::anyhow!("the object changed meanwhile").context(RequestFailure {
        operation: operation.into(),
        status: None,
        region: None,
        // A fresh run can read the source again.
        classification: ("conflict", "unknown", None),
    })
}

/// Keep the HTTP response status even when the provider sent no error body.
/// Converting an SDK failure to its service error alone loses that status.
pub(super) fn request_error<E>(
    operation: &str,
    error: aws_sdk_s3::error::SdkError<E>,
) -> anyhow::Error
where
    E: aws_sdk_s3::error::ProvideErrorMetadata
        + aws_smithy_runtime_api::client::result::CreateUnhandledError
        + std::error::Error
        + Send
        + Sync
        + 'static,
{
    let detail = failure(operation, &error);
    anyhow::Error::new(error.into_service_error()).context(detail)
}

/// Every listing reports failures the same way. A named source is looked up
/// with a HEAD and a listing at once, and either one may be the first to fail.
pub(super) fn listing_failure(
    error: aws_sdk_s3::error::SdkError<
        aws_sdk_s3::operation::list_objects_v2::ListObjectsV2Error,
        aws_smithy_runtime_api::client::orchestrator::HttpResponse,
    >,
) -> anyhow::Error {
    request_error("S3 listing", error)
}

/// Whether to ask S3 for the bucket's region before copying. A custom
/// endpoint already identifies its provider's storage and is never probed.
fn looks_up_region(explicit_region: Option<&str>, custom_endpoint: Option<&str>) -> bool {
    explicit_region.is_none() && custom_endpoint.is_none()
}

/// Ask S3 where a bucket is. Any response carries the answer, so this needs
/// no permission on the bucket. The error says why there was no answer.
async fn bucket_region(client: &Client, bucket: &str) -> std::result::Result<String, String> {
    match client.head_bucket().bucket(bucket).send().await {
        Ok(output) => output
            .bucket_region()
            .map(str::to_owned)
            .ok_or_else(|| "the response did not name a region".to_owned()),
        Err(error) => response_region(error.raw_response()).ok_or_else(|| {
            aws_smithy_types::error::display::DisplayErrorContext(&error).to_string()
        }),
    }
}

/// Also returns a note for verbose output when the region lookup got no answer.
pub(super) async fn connect_authorized(
    options: &mut Options,
    control: std::sync::Arc<super::tuning::ControlSamples>,
    uploads: std::sync::Arc<super::cancel::Cancellation>,
    authorization: Option<std::sync::Arc<super::authorization::Authorization>>,
    outage: Option<std::sync::Arc<super::outage::Outage>>,
) -> Result<Connection> {
    let shared = if let Some(authorization) = &authorization {
        options.endpoint = Some(authorization.configuration.endpoint.clone());
        options.region = Some(authorization.configuration.region.clone());
        aws_types::SdkConfig::builder()
            .region(Region::new(authorization.configuration.region.clone()))
            .credentials_provider(
                aws_credential_types::provider::SharedCredentialsProvider::new(
                    aws_credential_types::Credentials::new(
                        "syq-delegated",
                        "unused",
                        None,
                        None,
                        "delegated-storage",
                    ),
                ),
            )
            .behavior_version(aws_config::BehaviorVersion::latest())
            .build()
    } else {
        options.signed_with = Default::default();
        let config = local_config(options).await?;
        match super::transfer::Engine::may_need_lanes() {
            true => options.signed_with.listens(config),
            false => config,
        }
    };
    connect_with(
        options,
        shared,
        control,
        uploads,
        authorization,
        outage,
        false,
    )
    .await
}

/// The credentials that the SDK got last. It decides when it needs others, and asks for them
/// through this.
#[derive(Clone, Default)]
pub(super) struct Remembered(
    std::sync::Arc<std::sync::Mutex<Option<aws_credential_types::Credentials>>>,
);
impl std::fmt::Debug for Remembered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Remembered")
    }
}
impl Remembered {
    pub fn last(&self) -> Option<aws_credential_types::Credentials> {
        self.0.lock().unwrap().clone()
    }
    /// Have the SDK ask its provider for credentials by way of this.
    fn listens(&self, config: aws_types::SdkConfig) -> aws_types::SdkConfig {
        let Some(inner) = config.credentials_provider() else {
            return config;
        };
        let provider = Listening {
            inner,
            remembered: self.clone(),
        };
        let provider = aws_credential_types::provider::SharedCredentialsProvider::new(provider);
        config.into_builder().credentials_provider(provider).build()
    }
}
#[derive(Debug)]
struct Listening {
    inner: aws_credential_types::provider::SharedCredentialsProvider,
    remembered: Remembered,
}
impl aws_credential_types::provider::ProvideCredentials for Listening {
    fn provide_credentials<'a>(
        &'a self,
    ) -> aws_credential_types::provider::future::ProvideCredentials<'a>
    where
        Self: 'a,
    {
        aws_credential_types::provider::future::ProvideCredentials::new(async {
            let credentials = self.inner.provide_credentials().await?;
            *self.remembered.0.lock().unwrap() = Some(credentials.clone());
            Ok(credentials)
        })
    }
    fn fallback_on_interrupt(&self) -> Option<aws_credential_types::Credentials> {
        self.inner.fallback_on_interrupt()
    }
}

/// Connects with this machine's own configuration, and also
/// returns the credentials provider the client signs with.
pub(super) async fn connect_local(
    options: &mut Options,
    control: std::sync::Arc<super::tuning::ControlSamples>,
    uploads: std::sync::Arc<super::cancel::Cancellation>,
) -> Result<(
    Client,
    Option<aws_credential_types::provider::SharedCredentialsProvider>,
)> {
    let shared = local_config(options).await?;
    let credentials = shared.credentials_provider();
    let (client, _, _) = connect_with(options, shared, control, uploads, None, None, true).await?;
    Ok((client, credentials))
}

async fn local_config(options: &Options) -> Result<aws_types::SdkConfig> {
    if !options.ambient() {
        return isolated_config(options).await;
    }
    let mut loader =
        aws_config::defaults(aws_config::BehaviorVersion::latest()).http_client(sdk_http_client());
    if let Some(profile) = &options.profile {
        loader = loader.profile_name(profile);
    }
    if let Some(region) = &options.region {
        loader = loader.region(Region::new(region.clone()));
    }
    if let Some(credentials) = &options.credentials {
        loader = loader.credentials_provider(credentials.provider());
    }
    Ok(loader.load().await)
}

/// The SDK's own client, for services that hand out credentials or name the
/// region. Unlike the one for S3, it follows the proxy settings in the
/// environment. It is made once it is needed, with the same certificates, since
/// some systems take long to load them.
fn sdk_http_client() -> SharedHttpClient {
    static CLIENT: std::sync::LazyLock<SharedHttpClient> = std::sync::LazyLock::new(|| {
        let trusted = TrustStore::empty().with_pem_certificate(crate::tls::pem());
        let context = TlsContext::builder().with_trust_store(trusted).build();
        let context = context.expect("nothing else is set");
        aws_smithy_http_client::Builder::new().build_with_connector_fn(
            move |settings, components| {
                let mut connector = ConnectorBuilder::default()
                    .tls_provider(tls::Provider::Rustls(CryptoMode::AwsLc))
                    .tls_context(context.clone())
                    .proxy_config(ProxyConfig::from_env());
                connector.set_connector_settings(settings.cloned());
                connector.set_sleep_impl(components.and_then(|components| components.sleep_impl()));
                connector.build()
            },
        )
    });
    http_client_fn(|settings, components| CLIENT.http_connector(settings, components))
}

/// A prefix other than `s3` uses only its own settings: its access keys or
/// its profile, and its region, or the profile's. Nothing comes from the AWS
/// environment variables or the default profile, so that one service's
/// endpoint or credentials never reach another.
async fn isolated_config(options: &Options) -> Result<aws_types::SdkConfig> {
    use aws_config::meta::region::ProvideRegion;
    let credentials = match (&options.credentials, &options.profile) {
        (Some(credentials), _) => Some(credentials.provider()),
        (None, Some(profile)) => {
            check_isolated_profile(&options.prefix, profile).await?;
            let provider = aws_config::provider_config::ProviderConfig::default()
                .with_http_client(sdk_http_client());
            Some(
                aws_credential_types::provider::SharedCredentialsProvider::new(
                    aws_config::profile::ProfileFileCredentialsProvider::builder()
                        .configure(&provider)
                        .profile_name(profile)
                        .build(),
                ),
            )
        }
        (None, None) => None,
    };
    let region = match (&options.region, &options.profile) {
        (Some(region), _) => Some(Region::new(region.clone())),
        (None, Some(profile)) => {
            aws_config::profile::ProfileFileRegionProvider::builder()
                .profile_name(profile)
                .build()
                .region()
                .await
        }
        (None, None) => None,
    };
    let mut config =
        aws_types::SdkConfig::builder().behavior_version(aws_config::BehaviorVersion::latest());
    config.set_region(region);
    config.set_credentials_provider(credentials);
    Ok(config.build())
}

/// Refuse a profile whose credentials come from the AWS environment
/// variables, itself or through the profiles it takes credentials from
/// (`credential_source = Environment`): the profile provider would read the
/// process environment, which only `s3://` buckets use.
async fn check_isolated_profile(prefix: &str, profile: &str) -> Result<()> {
    use aws_types::os_shim_internal::{Env, Fs};
    let profiles = aws_config::profile::load(
        &Fs::real(),
        &Env::real(),
        &aws_runtime::env_config::file::EnvConfigFiles::default(),
        Some(profile.to_owned().into()),
    )
    .await
    .with_context(|| format!("read AWS profile {profile:?} for {prefix}://"))?;
    let mut name = profile.to_owned();
    let mut seen = std::collections::HashSet::new();
    while seen.insert(name.clone()) {
        let Some(section) = profiles.get_profile(&name) else {
            break;
        };
        if section
            .get("credential_source")
            .is_some_and(|source| source.eq_ignore_ascii_case("Environment"))
        {
            bail!(
                "AWS profile {name:?} takes credentials from the AWS environment variables (credential_source = Environment), which {prefix}:// buckets never use; set SYQ_S3_ACCESS_KEY_ID and SYQ_S3_SECRET_ACCESS_KEY for {prefix}, or choose a profile with its own credentials"
            );
        }
        match section.get("source_profile") {
            Some(next) => name = next.to_owned(),
            None => break,
        }
    }
    Ok(())
}

pub(super) type DiscoveredRegion = std::sync::Arc<std::sync::OnceLock<String>>;

type Connection = (Client, Option<String>, Option<DiscoveredRegion>);

/// True when the resolved S3 endpoint uses plain HTTP. Unlike
/// `checksum::plain_http`, this inspects the real scheme regardless of test
/// overrides so plain-HTTP endpoints never pay to load system TLS roots.
pub(super) fn is_plain_http_endpoint(endpoint: Option<&str>) -> bool {
    endpoint
        .and_then(|url| url::Url::parse(url).ok())
        .is_some_and(|url| url.scheme() == "http")
}

async fn connect_with(
    options: &mut Options,
    shared: aws_types::SdkConfig,
    control: std::sync::Arc<super::tuning::ControlSamples>,
    uploads: std::sync::Arc<super::cancel::Cancellation>,
    authorization: Option<std::sync::Arc<super::authorization::Authorization>>,
    outage: Option<std::sync::Arc<super::outage::Outage>>,
    fixed_region: bool,
) -> Result<Connection> {
    // Let the SDK resolve configured endpoints so its environment and profile
    // ignore settings apply. Record the endpoint actually used for recovery.
    let endpoint = options
        .endpoint
        .clone()
        .or_else(|| {
            shared.service_config().and_then(|service| {
                service.load_config(
                    aws_types::service_config::ServiceConfigKey::builder()
                        .service_id("S3")
                        .env("AWS_ENDPOINT_URL")
                        .profile("endpoint_url")
                        .build()
                        .expect("all service configuration key fields are set"),
                )
            })
        })
        .or_else(|| shared.endpoint_url().map(str::to_owned));
    options.endpoint = endpoint.clone();
    if let Some(endpoint) = &endpoint {
        super::validate_endpoint(endpoint)?;
    }
    super::surprises::uses(options);

    let sleep = aws_sdk_s3::config::SharedAsyncSleep::new(super::cancel::Sleep(uploads.clone()));
    // Pre-warm system TLS roots before the first request on HTTPS endpoints so
    // root loading neither blocks a Tokio worker nor inflates ControlLatency,
    // while plain-HTTP endpoints avoid loading system roots altogether.
    let tls = match options.gateway.is_some() || is_plain_http_endpoint(endpoint.as_deref()) {
        true => None,
        false => {
            let tls = tokio::task::spawn_blocking(crate::tls::client_config);
            Some(tls.await.context("load system TLS roots")?)
        }
    };
    let transport = match &options.gateway {
        Some(gateway) => gateway.client().await?,
        None => path::limited(
            http_client_for(control.ahead.clone(), tls, options.short_of_memory),
            options.provider_rate,
        ),
    };
    let transport = super::cancel::client(transport, uploads);
    // Otherwise the link that it gets has the form that Google needs.
    let signs = authorization.is_none();
    let transport = match authorization {
        Some(authorization) => super::authorization::http_client(transport, authorization),
        None => transport,
    };
    let mut config = aws_sdk_s3::config::Builder::from(&shared)
        .http_client(transport)
        .region(
            shared
                .region()
                .cloned()
                .unwrap_or_else(|| Region::new("us-east-1")),
        )
        .retry_config(RetryConfig::standard().with_max_attempts(options.retries + 1))
        .sleep_impl(sleep)
        .retry_partition(super::retry::partition())
        .retry_classifier(Throttling)
        .timeout_config(request_timeouts())
        .stalled_stream_protection(aws_sdk_s3::config::StalledStreamProtectionConfig::disabled())
        // Explicit payload checksums avoid aws-chunked trailers, which several
        // S3-compatible services do not implement. Downloads retain SDK checks.
        .request_checksum_calculation(RequestChecksumCalculation::WhenRequired)
        .interceptor(Headers {
            every: options.headers.clone(),
            write: options.write_headers.clone(),
        });
    check_customer_keys(options)?;
    if options.is_google() {
        let method = match options.route {
            super::Route::Download => "GET",
            _ => "PUT",
        };
        super::google::check_headers(options.headers_for(method, []))?;
        // Before the next one, which looks at what this has renamed.
        config = config.interceptor(super::google::Answers);
    }
    config = config
        .interceptor(ChecksumsOfRanges)
        .interceptor(ControlLatency::new(control));
    if let Some(outage) = outage {
        config = config.interceptor(ObserveOutage(outage));
    }
    if let Some(endpoint) = endpoint {
        config = config.endpoint_url(endpoint).force_path_style(true);
    }
    if options.is_google() && signs {
        config = config.push_auth_scheme(super::google::Signing::default());
    }
    Ok(connect_region(config, options, shared.region(), fixed_region).await)
}

async fn connect_region(
    mut config: aws_sdk_s3::config::Builder,
    options: &Options,
    hint: Option<&Region>,
    fixed_region: bool,
) -> Connection {
    if !looks_up_region(options.region.as_deref(), options.endpoint.as_deref()) {
        return (Client::from_conf(config.build()), None, None);
    }
    if hint.is_some() && !fixed_region && !options.route.is_server_copy() {
        // An AWS environment or profile region is a starting point. The
        // first real request can tell us if this bucket lives elsewhere.
        let corrected = DiscoveredRegion::default();
        config = region::allow_redirect(config, &options.bucket, corrected.clone());
        return (Client::from_conf(config.build()), None, Some(corrected));
    }

    // Without a configured region, ask from the default endpoint. The
    // authorizing machine also needs to publish a fixed signing region.
    // A two-bucket copy uses one region for both and checks the source first.
    let probe = Client::from_conf(config.clone().build());
    let note = match bucket_region(&probe, &options.bucket).await {
        Ok(region) => {
            config = config.region(Region::new(region));
            None
        }
        Err(reason) => {
            let hint = hint.map_or("us-east-1", |r| r.as_ref());
            Some(format!(
                "could not look up the bucket's region, signing for {hint}: {reason}"
            ))
        }
    };
    (Client::from_conf(config.build()), note, None)
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum ObjectKind {
    File,
    Dir,
    Symlink,
}
impl ObjectKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Dir => "dir",
            Self::Symlink => "symlink",
        }
    }
}

impl std::str::FromStr for ObjectKind {
    type Err = anyhow::Error;
    fn from_str(value: &str) -> Result<Self> {
        match value {
            "file" => Ok(Self::File),
            "dir" => Ok(Self::Dir),
            "symlink" => Ok(Self::Symlink),
            _ => bail!("unsupported syq object kind"),
        }
    }
}

/// Version 1 is an ordinary object body plus this small metadata record.
/// Other tools can read regular-file contents without understanding syq.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct Metadata {
    pub kind: ObjectKind,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime: i64,
    pub nsec: u32,
    pub hash: Option<String>,
    #[serde(default, skip_serializing_if = "is_blake3")]
    pub hash_algorithm: crate::hashing::HashAlgorithm,
}
fn is_blake3(algorithm: &crate::hashing::HashAlgorithm) -> bool {
    *algorithm == crate::hashing::HashAlgorithm::Blake3
}
impl Metadata {
    pub(super) fn override_with(&mut self, metadata: &crate::mapping::Metadata) {
        let mut meta = crate::proto::Meta {
            inode_metadata: None,
            mode: self.mode,
            uid: self.uid,
            gid: self.gid,
            mtime: self.mtime,
            mtime_nsec: self.nsec,
        };
        metadata.apply(&mut meta);
        self.mode = meta.mode;
        self.uid = meta.uid;
        self.gid = meta.gid;
        self.mtime = meta.mtime;
        self.nsec = meta.mtime_nsec;
    }

    pub fn encode(&self) -> HashMap<String, String> {
        let mut values = HashMap::from([
            (
                "syq-format".into(),
                if self.hash.is_some() && !is_blake3(&self.hash_algorithm) {
                    "2"
                } else {
                    "1"
                }
                .into(),
            ),
            ("syq-kind".into(), self.kind.as_str().into()),
            ("syq-mode".into(), self.mode.to_string()),
            ("syq-uid".into(), self.uid.to_string()),
            ("syq-gid".into(), self.gid.to_string()),
            ("syq-mtime".into(), self.mtime.to_string()),
            ("syq-mtime-nsec".into(), self.nsec.to_string()),
        ]);
        if let Some(hash) = &self.hash {
            if is_blake3(&self.hash_algorithm) {
                values.insert("syq-blake3".into(), hash.clone());
            } else {
                values.insert(
                    "syq-hash-algorithm".into(),
                    self.hash_algorithm.as_str().into(),
                );
                values.insert("syq-hash".into(), hash.clone());
            }
        }
        values
    }
    pub fn decode(values: Option<&HashMap<String, String>>) -> Result<Option<Self>> {
        match values {
            Some(values) => Self::from_values(|name| values.get(name).map(String::as_str)),
            None => Ok(None),
        }
    }
    /// As [`Self::decode`], from wherever `value` finds what has a name.
    fn from_values<'a>(value: impl Fn(&str) -> Option<&'a str>) -> Result<Option<Self>> {
        let Some(version) = value("syq-format") else {
            return Ok(None);
        };
        if version != "1" && version != "2" {
            bail!("unsupported syq object metadata version {version}; use a syq version that supports this format");
        }
        let get = |name| value(name).with_context(|| format!("missing object metadata {name}"));
        let kind = get("syq-kind")?.parse()?;
        let result = Self {
            kind,
            mode: get("syq-mode")?.parse()?,
            uid: get("syq-uid")?.parse()?,
            gid: get("syq-gid")?.parse()?,
            mtime: get("syq-mtime")?.parse()?,
            nsec: get("syq-mtime-nsec")?.parse()?,
            hash: if version == "1" {
                value("syq-blake3").map(str::to_owned)
            } else {
                Some(get("syq-hash")?.to_owned())
            },
            hash_algorithm: if version == "1" {
                crate::hashing::HashAlgorithm::Blake3
            } else {
                serde_json::from_value(serde_json::Value::String(
                    get("syq-hash-algorithm")?.to_owned(),
                ))?
            },
        };
        if result.nsec >= 1_000_000_000 || result.mode > 0o7777 {
            bail!("invalid syq object metadata");
        }
        if let Some(hash) = &result.hash {
            let digest = crate::hashing::Digest {
                algorithm: result.hash_algorithm,
                value: hash.clone(),
            };
            digest.validate().context("invalid syq object digest")?;
        }
        Ok(Some(result))
    }
}

#[derive(Clone, Debug)]
pub(super) struct Object {
    pub key: String,
    pub size: u64,
    pub etag: String,
    pub version: Option<String>,
    pub metadata: Option<Metadata>,
    pub checksums: super::checksum::ProviderChecksums,
    pub mtime: i64,
    pub revision: Option<super::google::Revision>,
}
pub(super) fn is_directory_marker(key: &str, size: u64) -> bool {
    size == 0 && key.ends_with('/')
}

/// syq stores directories only as markers, and files and symlinks never under
/// marker-shaped keys. Listings rely on this to classify markers without HEAD.
pub(super) fn check_marker_kind(key: &str, size: u64, metadata: Option<&Metadata>) -> Result<()> {
    match (metadata.map(|m| m.kind), is_directory_marker(key, size)) {
        (Some(ObjectKind::Dir), false) => bail!("invalid syq directory marker"),
        (Some(kind @ (ObjectKind::File | ObjectKind::Symlink)), true) => {
            bail!(
                "invalid syq {} object under directory-marker key {key}",
                kind.as_str()
            )
        }
        _ => Ok(()),
    }
}

impl Object {
    pub(super) fn entry_kind(&self) -> crate::proto::Kind {
        match self.kind() {
            ObjectKind::File => crate::proto::Kind::File,
            ObjectKind::Dir => crate::proto::Kind::Dir,
            ObjectKind::Symlink => crate::proto::Kind::Symlink,
        }
    }

    pub(super) fn expression_file(&self) -> crate::expression::File<'static> {
        crate::expression::File {
            exists: true,
            kind: Some(self.entry_kind()),
            size: (self.kind() != ObjectKind::Dir).then_some(self.size),
            mtime: self.metadata.as_ref().map(|m| (m.mtime, m.nsec)),
            s3_last_modified: Some((self.mtime, 0)),
            mode: self.metadata.as_ref().map(|m| m.mode & 0o7777),
            uid: self.metadata.as_ref().map(|m| m.uid),
            gid: self.metadata.as_ref().map(|m| m.gid),
            ..Default::default()
        }
    }
    /// The stored metadata, or what a copy gives an object without any.
    pub fn metadata_or_plain(&self) -> Metadata {
        self.metadata.clone().unwrap_or(Metadata {
            kind: self.kind(),
            mode: if self.kind() == ObjectKind::Dir {
                0o777
            } else {
                0o666
            },
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
            mtime: self.mtime,
            nsec: 0,
            hash: None,
            hash_algorithm: crate::hashing::HashAlgorithm::Blake3,
        })
    }
    pub fn kind(&self) -> ObjectKind {
        self.metadata.as_ref().map_or(
            if is_directory_marker(&self.key, self.size) {
                ObjectKind::Dir
            } else {
                ObjectKind::File
            },
            |m| m.kind,
        )
    }
}

pub(super) async fn head(client: &Client, bucket: &str, key: &str) -> Result<Option<Object>> {
    head_with_checksums(client, bucket, key, None).await
}

pub(super) async fn head_with_checksums(
    client: &Client,
    bucket: &str,
    key: &str,
    unsupported: Option<&AtomicBool>,
) -> Result<Option<Object>> {
    head_output(client, bucket, key, unsupported)
        .await?
        .map(|output| from_head(key, &output))
        .transpose()
}

/// Read metadata, optionally asking for full-object checksums for comparisons.
/// A checksum-mode HEAD can require KMS permissions that a plain HEAD does
/// not. After a successful fallback, subsequent comparisons use plain HEADs.
pub(super) async fn head_output(
    client: &Client,
    bucket: &str,
    key: &str,
    unsupported: Option<&AtomicBool>,
) -> Result<Option<aws_sdk_s3::operation::head_object::HeadObjectOutput>> {
    version_head_output(
        client,
        bucket,
        key,
        None,
        unsupported,
        HeadPurpose::Comparison,
    )
    .await
}

pub(super) async fn copy_head_output(
    client: &Client,
    bucket: &str,
    key: &str,
    unsupported: Option<&AtomicBool>,
) -> Result<Option<aws_sdk_s3::operation::head_object::HeadObjectOutput>> {
    version_head_output(
        client,
        bucket,
        key,
        None,
        unsupported,
        HeadPurpose::ServerCopy,
    )
    .await
}

pub(super) enum HeadPurpose {
    Comparison,
    ServerCopy,
}

/// Read metadata like [`head_output`] or [`copy_head_output`], pinned to
/// `version` when one is given.
pub(super) async fn version_head_output(
    client: &Client,
    bucket: &str,
    key: &str,
    version: Option<&str>,
    unsupported: Option<&AtomicBool>,
    purpose: HeadPurpose,
) -> Result<Option<aws_sdk_s3::operation::head_object::HeadObjectOutput>> {
    use aws_sdk_s3::types::ChecksumMode;
    use std::sync::atomic::Ordering::Relaxed;

    let request = client
        .head_object()
        .bucket(bucket)
        .key(key)
        .set_version_id(version.map(str::to_owned));
    let result = if let Some(flag) = unsupported.filter(|flag| !flag.load(Relaxed)) {
        let result = request
            .clone()
            .checksum_mode(ChecksumMode::Enabled)
            .send()
            .await;
        let status = result
            .as_ref()
            .err()
            .and_then(|e| e.raw_response())
            .map(|r| r.status().as_u16());
        if matches!(status, Some(400 | 403 | 501)) {
            let plain = request.send().await;
            // A server copy may still need checksums from other keys or buckets.
            // Only 501 rules out that capability across a server copy.
            if status == Some(501) || (matches!(purpose, HeadPurpose::Comparison) && plain.is_ok())
            {
                flag.store(true, Relaxed);
            }
            plain
        } else {
            result
        }
    } else {
        request.send().await
    };
    match result {
        Ok(output) => {
            check_version(version, output.version_id())?;
            Ok(Some(output))
        }
        Err(e) if e.raw_response().is_some_and(|r| r.status().as_u16() == 404) => Ok(None),
        Err(e) => {
            let operation = if unsupported.is_some() && matches!(purpose, HeadPurpose::ServerCopy) {
                "S3 copy HEAD"
            } else {
                "S3 HEAD"
            };
            Err(request_error(operation, e))
        }
    }
}

/// MinIO omits `x-amz-version-id` when it answers for the literal `null`
/// version. Do not relax the match for any other version.
pub(super) fn check_version(expected: Option<&str>, received: Option<&str>) -> Result<()> {
    anyhow::ensure!(
        expected.is_none()
            || expected == received
            || (expected == Some("null") && received.is_none()),
        "S3 did not confirm the requested object version"
    );
    Ok(())
}

/// Check that an answer about the object `key` is about the version that was
/// `planned`. Unless the user has `chosen` that, another one shows that the
/// object was overwritten.
pub(super) fn check_planned_version(
    key: &str,
    chosen: Option<&str>,
    planned: Option<&str>,
    received: Option<&str>,
) -> Result<()> {
    check_version(chosen, received)?;
    anyhow::ensure!(
        check_version(planned, received).is_ok(),
        "S3 object {key:?} changed during the copy; rerun the command"
    );
    Ok(())
}

#[derive(Debug, PartialEq)]
enum RestoreStatus {
    Unavailable,
    InProgress,
    Restored,
}

fn restore_status(header: Option<&str>, now: i64) -> RestoreStatus {
    use aws_smithy_types::{date_time::Format, DateTime};
    let mut fields = header.unwrap_or_default().trim();
    let mut status = RestoreStatus::Unavailable;
    let mut expiry = None;
    while !fields.is_empty() {
        // Field values are quoted. The expiry date itself contains a comma.
        let Some((name, value)) = fields.split_once("=\"") else {
            return RestoreStatus::Unavailable;
        };
        let Some((value, rest)) = value.split_once('"') else {
            return RestoreStatus::Unavailable;
        };
        match (name.trim(), value) {
            ("ongoing-request", "false") => status = RestoreStatus::Restored,
            ("ongoing-request", "true") => status = RestoreStatus::InProgress,
            ("expiry-date", value) => {
                let Ok(date) = DateTime::from_str(value, Format::HttpDate) else {
                    return RestoreStatus::Unavailable;
                };
                expiry = Some(date.secs());
            }
            _ => {}
        }
        fields = rest.trim_start_matches(',').trim();
    }
    if status == RestoreStatus::Restored && expiry.is_some_and(|date| date <= now) {
        RestoreStatus::Unavailable
    } else {
        status
    }
}

/// S3 refused to read an archived object's content (GET, CopyObject or
/// UploadPartCopy). [`archive_error`] explains it from the object's HEAD.
#[derive(Debug)]
pub(super) struct Archived;

impl std::fmt::Display for Archived {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("S3 object is archived. Request a restore if none is in progress, and retry after it completes")
    }
}

impl std::error::Error for Archived {}

/// Whether S3 refused a read because the object's content is archived.
pub(super) fn archived<E: aws_sdk_s3::error::ProvideErrorMetadata, R>(
    error: &aws_sdk_s3::error::SdkError<E, R>,
) -> bool {
    error
        .as_service_error()
        .and_then(|e| e.code())
        .is_some_and(|code| matches!(code, "InvalidObjectState" | "ObjectNotInActiveTierError"))
}

/// Explain an archived read from the object's `x-amz-restore` status.
fn archive_message(
    key: &str,
    class: Option<&aws_sdk_s3::types::StorageClass>,
    restore: Option<&str>,
) -> anyhow::Error {
    let class = class.map_or("archive", |c| c.as_str());
    match restore_status(restore, time::OffsetDateTime::now_utc().unix_timestamp()) {
        RestoreStatus::InProgress => anyhow::anyhow!(
            "S3 object {key:?} is in {class} storage. A restore is in progress; retry after it completes"
        ),
        RestoreStatus::Restored => anyhow::anyhow!(
            "S3 reports the restore of {key:?} in {class} storage is complete, but refused the read. Retry the copy"
        ),
        RestoreStatus::Unavailable => anyhow::anyhow!(
            "S3 object {key:?} is in {class} storage. Request a restore and retry after it completes"
        ),
    }
}

/// Replace an [`Archived`] refusal with what the object's HEAD says about its
/// restore. Other errors pass through. Without `client` (requests signed
/// elsewhere, which cannot sign an extra HEAD), the generic advice stays.
pub(super) async fn archive_error(
    error: anyhow::Error,
    client: Option<&Client>,
    bucket: &str,
    key: &str,
    version: Option<&str>,
) -> anyhow::Error {
    if !error.chain().any(|cause| cause.is::<Archived>()) {
        return error;
    }
    let Some(client) = client else {
        return error;
    };
    match client
        .head_object()
        .bucket(bucket)
        .key(key)
        .set_version_id(version.map(str::to_owned))
        .send()
        .await
    {
        Ok(head)
            if head.archive_status().is_some()
                || head.restore().is_some()
                || head
                    .storage_class()
                    .is_some_and(|c| matches!(c.as_str(), "GLACIER" | "DEEP_ARCHIVE")) =>
        {
            archive_message(key, head.storage_class(), head.restore())
        }
        _ => error,
    }
}

pub(super) fn get_error(
    error: aws_sdk_s3::error::SdkError<aws_sdk_s3::operation::get_object::GetObjectError>,
) -> anyhow::Error {
    if archived(&error) {
        return Archived.into();
    }
    request_error("S3 GET", error)
}

pub(super) fn put_error(
    error: aws_sdk_s3::error::SdkError<aws_sdk_s3::operation::put_object::PutObjectError>,
) -> anyhow::Error {
    request_error("S3 PUT", error)
}

pub(super) fn from_head(
    key: &str,
    output: &aws_sdk_s3::operation::head_object::HeadObjectOutput,
) -> Result<Object> {
    let size = u64::try_from(
        output
            .content_length()
            .context("S3 HEAD omitted Content-Length")?,
    )?;
    let etag = output.e_tag().context("S3 HEAD omitted ETag")?.to_owned();
    let metadata = Metadata::decode(output.metadata())?;
    check_marker_kind(key, size, metadata.as_ref())?;
    Ok(Object {
        key: key.to_owned(),
        size,
        etag,
        version: output.version_id().map(str::to_owned),
        metadata,
        checksums: super::checksum::ProviderChecksums::from_head(output),
        mtime: output.last_modified().map_or(0, |t| t.secs()),
        revision: super::google::Revision::told(output.expiration()),
    })
}

/// List the first few keys under a prefix ([`FIRST_KEYS`]).
///
/// [`FIRST_KEYS`]: super::listing::FIRST_KEYS
pub(super) async fn list_first(
    client: &Client,
    bucket: &str,
    prefix: &str,
) -> Result<aws_sdk_s3::operation::list_objects_v2::ListObjectsV2Output> {
    client
        .list_objects_v2()
        .bucket(bucket)
        .prefix(prefix)
        .max_keys(super::listing::FIRST_KEYS as i32)
        .send()
        .await
        .map_err(listing_failure)
}

/// Whether one listing request of a prefix, made without a start or
/// continuation, shows it holds no object at all. Every key beneath it is
/// then absent, whatever order the store lists in. An empty page that is
/// truncated, which a directory bucket may return, shows nothing.
pub(super) fn shows_empty(
    page: &aws_sdk_s3::operation::list_objects_v2::ListObjectsV2Output,
) -> bool {
    page.contents().is_empty()
        && page.common_prefixes().is_empty()
        && page.is_truncated() == Some(false)
        && page.next_continuation_token().is_none()
}

/// Existence needs only one object, regardless of the size of the prefix.
pub(super) async fn prefix_exists(client: &Client, bucket: &str, prefix: &str) -> Result<bool> {
    let output = list_first(client, bucket, prefix).await?;
    anyhow::ensure!(
        !output.contents().is_empty() || shows_empty(&output),
        "incomplete S3 existence listing without an object"
    );
    Ok(!output.contents().is_empty())
}

tokio::task_local! {
    /// Present while several requests to one service go at once.
    static TOGETHER: ();
}

/// Whether there is an object `target`, or any below it. Asks for both at once, if
/// `requests` allows two.
pub(super) async fn target_exists(
    client: &Client,
    requests: &std::sync::Arc<super::tuning::Budget>,
    bucket: &str,
    target: &str,
) -> Result<bool> {
    // What is there ends the other question, like an error.
    let absent = |found: Result<bool>| match found {
        Ok(false) => Ok(()),
        Ok(true) => Err(None),
        Err(error) => Err(Some(error)),
    };
    let object = async {
        if target.is_empty() {
            return Ok(());
        }
        let slot = requests.acquire().await;
        let head = slot.run(head_output(client, bucket, target, None)).await;
        absent(head.map(|head| head.is_some()))
    };
    let below = async {
        let prefix = match target {
            "" => String::new(),
            _ => format!("{target}/"),
        };
        let slot = requests.acquire().await;
        absent(slot.run(prefix_exists(client, bucket, &prefix)).await)
    };
    let both = async { tokio::try_join!(object, below) };
    match TOGETHER.scope((), both).await {
        Ok(_) => Ok(false),
        Err(None) => Ok(true),
        Err(Some(error)) => Err(error),
    }
}

/// The first excluded ancestor is the boundary a filesystem walk would prune.
/// Keep that boundary rather than counting every descendant in a flat S3 page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Exclusion<'a> {
    File,
    Subtree(&'a str),
}

impl Exclusion<'_> {
    pub(super) fn count(self, subtrees: &mut std::collections::HashSet<String>) -> u64 {
        match self {
            Self::File => 1,
            Self::Subtree(path) if subtrees.contains(path) => 0,
            Self::Subtree(path) => {
                subtrees.insert(path.to_owned());
                1
            }
        }
    }
}

pub(super) fn exclusion<'a>(
    matcher: Option<&ignore::gitignore::Gitignore>,
    prefix: &str,
    key: &'a str,
    directory: bool,
    known_subtrees: &std::collections::HashSet<String>,
) -> Option<Exclusion<'a>> {
    let matcher = matcher?;
    let relative = key.strip_prefix(prefix)?;
    let relative = if directory {
        relative.trim_end_matches('/')
    } else {
        relative
    };
    // A selected prefix and its ancestors are never filtered.
    if relative.is_empty() {
        return None;
    }
    let key = if directory {
        key.trim_end_matches('/')
    } else {
        key
    };
    // These boundaries were already classified under the same rules. Reuse
    // them for adjacent objects rather than rematching a deep parent chain.
    if directory && known_subtrees.contains(key) {
        return Some(Exclusion::Subtree(key));
    }
    if let Some((parent, _)) = key.rsplit_once('/') {
        if known_subtrees.contains(parent) {
            return Some(Exclusion::Subtree(parent));
        }
    }
    for (separator, _) in relative.match_indices('/') {
        let ancestor = &relative[..separator];
        if !ancestor.is_empty() && matcher.matched(ancestor, true).is_ignore() {
            return Some(Exclusion::Subtree(&key[..prefix.len() + separator]));
        }
    }
    if matcher.matched(relative, directory).is_ignore() {
        Some(if directory {
            Exclusion::Subtree(key)
        } else {
            Exclusion::File
        })
    } else {
        None
    }
}

pub(super) struct Listing {
    objects: ListingObjects,
    /// Whether it is in ranges, and so relies on the order of keys.
    pub in_ranges: bool,
    pub found: bool,
    pub excluded: u64,
}

type TimedListingObject = (String, u64, Option<(i64, u32)>);

/// What tells an object from another one with its key, as far as a listing or a HEAD
/// shows: its size, when it was stored, and its ETag.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Looks {
    pub size: u64,
    pub modified: Option<(i64, u32)>,
    pub etag: Option<Box<str>>,
}

/// What to keep of each listed object beside its key and size.
#[derive(Clone, Copy, Default, PartialEq)]
pub(super) enum Retain {
    /// Nothing, which costs nothing.
    #[default]
    Size,
    Time,
    Looks,
}

enum ListingObjects {
    Plain(Vec<(String, u64)>),
    Timed(Vec<TimedListingObject>),
    Whole(Vec<(String, Box<Looks>)>),
}
impl ListingObjects {
    fn new(retain: Retain) -> Self {
        match retain {
            Retain::Size => Self::Plain(Vec::new()),
            Retain::Time => Self::Timed(Vec::new()),
            Retain::Looks => Self::Whole(Vec::new()),
        }
    }
    fn push(&mut self, entry: super::listing::engine::Entry) {
        let (key, size, modified) = (entry.key, entry.size, entry.last_modified);
        match self {
            Self::Plain(objects) => objects.push((key, size)),
            Self::Timed(objects) => objects.push((key, size, modified)),
            Self::Whole(objects) => {
                let etag = entry.etag.map(String::into_boxed_str);
                let looks = Looks {
                    size,
                    modified,
                    etag,
                };
                objects.push((key, looks.into()));
            }
        }
    }
    fn is_empty(&self) -> bool {
        match self {
            Self::Plain(objects) => objects.is_empty(),
            Self::Timed(objects) => objects.is_empty(),
            Self::Whole(objects) => objects.is_empty(),
        }
    }
    fn sort(&mut self) {
        match self {
            Self::Plain(objects) => objects.sort_unstable_by(|a, b| a.0.cmp(&b.0)),
            Self::Timed(objects) => objects.sort_unstable_by(|a, b| a.0.cmp(&b.0)),
            Self::Whole(objects) => objects.sort_unstable_by(|a, b| a.0.cmp(&b.0)),
        }
    }
    /// Where these objects are, once sorted, and those with the keys `taken`.
    fn places(&self, taken: &[String], store: &impl Store, prefix: &str) -> Option<Expected> {
        let count = match self {
            Self::Plain(objects) => objects.len(),
            Self::Timed(objects) => objects.len(),
            Self::Whole(objects) => objects.len(),
        };
        let key = |at: usize| match self {
            Self::Plain(objects) => objects[at].0.as_str(),
            Self::Timed(objects) => objects[at].0.as_str(),
            Self::Whole(objects) => objects[at].0.as_str(),
        };
        if taken.is_empty() {
            return Expected::new(store, store.order(), prefix, count, key);
        }
        let taken = taken.iter().map(String::as_str);
        let mut keys: Vec<_> = (0..count).map(key).chain(taken).collect();
        keys.sort_unstable();
        Expected::new(store, store.order(), prefix, keys.len(), |at| keys[at])
    }
}
impl Listing {
    pub fn into_objects(self) -> Vec<(String, u64)> {
        match self.objects {
            ListingObjects::Plain(objects) => objects,
            _ => self
                .into_entries()
                .map(|(key, looks)| (key, looks.size))
                .collect(),
        }
    }
    pub fn into_entries(self) -> impl Iterator<Item = (String, Looks)> {
        let (mut plain, mut timed, mut whole) = (Vec::new(), Vec::new(), Vec::new());
        match self.objects {
            ListingObjects::Plain(objects) => plain = objects,
            ListingObjects::Timed(objects) => timed = objects,
            ListingObjects::Whole(objects) => whole = objects,
        }
        let looks = |size, modified| Looks {
            size,
            modified,
            etag: None,
        };
        let plain = plain.into_iter();
        let timed = timed.into_iter();
        let whole = whole.into_iter();
        plain
            .map(move |(key, size)| (key, looks(size, None)))
            .chain(timed.map(move |(key, size, time)| (key, looks(size, time))))
            .chain(whole.map(|(key, looks)| (key, *looks)))
    }
    /// The keys, with the looks of the objects if the listing was to keep those.
    pub fn into_looks(self) -> impl Iterator<Item = (String, Option<Box<Looks>>)> {
        let (whole, others) = match self.objects {
            ListingObjects::Whole(objects) => (objects, None),
            others => (
                Vec::new(),
                Some(Self {
                    objects: others,
                    ..self
                }),
            ),
        };
        let whole = whole.into_iter().map(|(key, looks)| (key, Some(looks)));
        let others = others.into_iter().flat_map(Self::into_entries);
        whole.chain(others.map(|(key, _)| (key, None)))
    }
}

/// The most requests one listing sends at a time.
pub(super) const LISTING_REQUESTS: usize = 32;
/// The same if it is in ranges, and there can be enough open files. Small prefixes do not
/// need so many. With more than this, the processor core that takes the names in is the
/// limit.
pub(super) fn range_requests() -> usize {
    let room = super::tuning::small_object_capacity(0).unwrap_or(0);
    (2 * LISTING_REQUESTS).min(room.max(LISTING_REQUESTS))
}

#[derive(Default)]
pub(super) struct ListOptions<'a> {
    pub matcher: Option<&'a ignore::gitignore::Gitignore>,
    pub retain: Retain,
    pub slots: Option<&'a tokio::sync::Semaphore>,
    /// The request limit its pages count against, if any.
    pub requests: Option<&'a std::sync::Arc<super::tuning::Budget>>,
    /// With an explicit limit the next listing or copy can only reuse a
    /// request slot once the service has answered, even for an unused page.
    pub pending: Option<&'a super::listing::Pending>,
    /// The first recursive page of this prefix, read ahead of its turn.
    pub first: Option<super::listing::engine::Page>,
    /// Told of each listed object, and tells where a listing found them.
    pub seen: Option<&'a super::seen::Seen>,
    /// Whether the prefix probably holds several directories, as when an
    /// earlier copy made one here.
    pub again: bool,
    /// Whether another listing goes on at the same time. Then one that looks in
    /// several places at once starts with half as many requests.
    pub beside: bool,
    /// Whether the copy takes what the listing leaves out to be absent. Then the
    /// last page has to show that it is the last beyond doubt
    /// ([`super::listing::engine::Page::ensure_decided`]).
    pub decided: bool,
    /// Whether there can be up to [`range_requests`] at a time, as nothing limits them.
    pub wide: bool,
    /// Knows how far away the service is.
    pub ahead: Option<&'a Ahead>,
    /// Whether not to list in ranges.
    pub without_ranges: bool,
    /// Whether everything is listed again before something is deleted, if this was in
    /// ranges. So if it is known in which directories the objects are, it is not.
    pub checked_again: bool,
    /// Given objects as they arrive, if the first page does not come all at once or
    /// others follow it. The listing then returns only the others.
    ///
    /// A directory's marker comes before anything in the directory. So this gets
    /// nothing from a directory bucket, which lists in any order. Once a page is out
    /// of order, it is only told of other markers.
    pub each: Option<&'a mut Each<'a>>,
}
/// What takes the objects of a listing as they arrive. It is only told of the marker of a
/// directory that comes too `late` to have it copied, as the listing returns that.
pub(super) type Each<'a> =
    dyn FnMut(&super::listing::engine::Entry, bool) -> Result<()> + Send + 'a;

/// What a listing gives to `each`, and the keys that it has given.
struct Given<'a, 'b> {
    each: Option<&'a mut Each<'b>>,
    /// Whether it has got anything, and whether it has failed.
    any: bool,
    failed: bool,
    /// Whether the listing has kept anything back since it started.
    kept: bool,
    keys: Vec<String>,
    /// The markers of directories that the listing has shown since it started. One
    /// that is out of order can show them twice.
    markers: std::collections::HashSet<String>,
    /// Those from before the listing started over, sorted. It shows them again.
    before: Vec<String>,
    /// How many are directly under the prefix, and whether `keys` leaves any out.
    direct: usize,
    forgotten: bool,
    /// Whether the listing can start over even where many are.
    starts_over: bool,
}
impl Given<'_, '_> {
    /// Give `entry` to `each` if the listing `offers` it, or return it. What was
    /// returned can include the marker of a directory. So from then on this returns
    /// everything. But it tells `each` of other markers at once, since copies that have
    /// begun can need them.
    fn offer(
        &mut self,
        entry: super::listing::engine::Entry,
        prefix: &str,
        offers: bool,
    ) -> Result<Option<super::listing::engine::Entry>> {
        if self.before.binary_search(&entry.key).is_ok() {
            return Ok(None);
        }
        let offers = offers && !self.kept;
        let marker = is_directory_marker(&entry.key, entry.size);
        if marker && self.each.is_some() && !self.markers.insert(entry.key.clone()) {
            return Ok(None);
        }
        let late = self.any && !offers && marker;
        self.kept |= !offers;
        if let Some(each) = self.each.as_mut().filter(|_| offers || late) {
            self.failed = true;
            each(&entry, late)?;
            (self.any, self.failed) = (true, false);
        }
        if !offers || self.each.is_none() {
            return Ok(Some(entry));
        }
        // A prefix with more objects directly in it than a page shows is not
        // listed by directory, now or later. So where these are is of no use.
        self.direct += usize::from(!entry.key[prefix.len()..].contains('/'));
        self.forgotten |= !self.starts_over && self.direct > super::listing::engine::split::PAGE;
        if self.forgotten {
            self.keys = Vec::new();
        } else {
            self.keys.push(entry.key);
        }
        Ok(None)
    }
    fn start_over(&mut self) {
        self.kept = false;
        self.markers.clear();
        self.before.append(&mut self.keys);
        self.before.sort_unstable();
    }
    /// All keys that were given.
    fn all(&mut self) -> &[String] {
        self.keys.append(&mut self.before);
        &self.keys
    }
}

/// The service is not the one whose order of keys an earlier copy has noted.
#[derive(Debug)]
struct OtherService;
impl std::fmt::Display for OtherService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("another S3 service is at this endpoint now")
    }
}
impl std::error::Error for OtherService {}

/// Delimiter requests a filtered listing may spend looking past a first page
/// in which every object is in an ignored directory. Deep chains must not
/// turn a flat listing into an unbounded walk.
const LOOKAHEAD_PROBES: usize = 4;

/// List every object under a literal prefix with the bounded parallel engine.
/// `endpoint` is the custom endpoint the client uses, if any: it decides
/// whether a listing may be divided (`listing::lists_in_byte_order`).
///
/// This can keep more of what the listing shows of each object. With `matcher`,
/// ignored objects are left out and counted, and an ignored directory counts once however many
/// objects it holds, as in a filesystem walk. The listing can then skip ignored
/// directories without enumerating them.
pub(super) async fn list_limited(
    client: &Client,
    endpoint: Option<&str>,
    bucket: &str,
    prefix: &str,
    concurrency: usize,
    options: ListOptions<'_>,
) -> Result<Listing> {
    let ListOptions {
        matcher,
        retain,
        slots,
        requests,
        pending,
        first,
        seen,
        again,
        beside,
        decided,
        wide,
        ahead,
        without_ranges,
        checked_again,
        each,
    } = options;
    use super::listing::{
        self,
        engine::{self, Page, Prune, Store},
    };
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
    use tokio::sync::mpsc::{unbounded_channel, UnboundedSender};
    /// Whether the service could not answer, however it was asked.
    fn unanswered(error: &anyhow::Error) -> bool {
        error
            .downcast_ref::<RequestFailure>()
            .is_some_and(|failure| failure.status.is_none_or(super::outage::transient_status))
    }
    fn denied(error: &anyhow::Error) -> bool {
        error
            .downcast_ref::<RequestFailure>()
            .is_some_and(|failure| failure.status == Some(403))
    }
    /// Notes refusals of requests that an exact-prefix IAM policy may deny.
    struct Checked<'a> {
        inner: listing::S3,
        root: &'a str,
        discovery_denied: AtomicBool,
        /// The order of its keys, or else where it is, as the first page can still tell.
        order: Option<engine::Order>,
        told_at: Option<&'a str>,
        starts: engine::Starts,
        most_ranges: Option<usize>,
        ahead: Option<&'a Ahead>,
        /// Whether its listings have kept to that, and whether there are ranges.
        ordered: AtomicBool,
        ranges: AtomicBool,
        first: std::sync::Mutex<Option<Page>>,
        /// Shared with listings that run at the same time.
        slots: Option<&'a tokio::sync::Semaphore>,
        requests: Option<&'a std::sync::Arc<super::tuning::Budget>>,
        pending: Option<&'a super::listing::Pending>,
        decided: bool,
        /// Whether a page has shown that more follow, or has come in pieces, and whether
        /// one was out of order. For that, the last key before each token, if anything
        /// takes the objects as they arrive.
        goes_on: AtomicBool,
        disordered: AtomicBool,
        last: Option<std::sync::Mutex<std::collections::HashMap<String, String>>>,
        /// Whether copies can have begun, and whether its pages have connections of their own
        /// even before that.
        began: AtomicBool,
        apart: bool,
    }
    impl Checked<'_> {
        /// Note a page of objects, which goes on at `token` or starts after
        /// `start_after`.
        fn note(&self, page: &Page, token: Option<&str>, start_after: Option<&str>) {
            let Some(last) = &self.last else { return };
            let mut last = last.lock().unwrap();
            let before = match token {
                Some(token) => last.remove(token),
                None => start_after.map(str::to_owned),
            };
            let follows =
                |entry: &engine::Entry| before.as_ref().is_none_or(|key| *key < entry.key);
            if !page.entries.is_sorted_by(|a, b| a.key < b.key)
                || !page.entries.first().is_none_or(follows)
            {
                self.disordered.store(true, Relaxed);
            }
            if let Some(next) = &page.next {
                self.goes_on.store(true, Relaxed);
                if let Some(key) = page
                    .entries
                    .last()
                    .map(|entry| entry.key.clone())
                    .or(before)
                {
                    last.insert(next.clone(), key);
                }
            }
        }
        fn offers(&self) -> bool {
            self.goes_on.load(Relaxed) && !self.disordered.load(Relaxed)
        }
    }
    impl Store for Checked<'_> {
        fn ordered(&self) -> bool {
            self.inner.ordered()
        }
        fn slash_only(&self) -> bool {
            self.inner.slash_only()
        }
        fn divides(&self) -> bool {
            self.inner.divides()
        }
        fn order(&self) -> Option<engine::Order> {
            let told = || listing::order(Some(self.told_at?), &self.inner.bucket);
            let order = self.order.or_else(told);
            order.filter(|_| self.ordered.load(Relaxed))
        }
        fn may_tell_order(&self) -> bool {
            self.told_at.is_some() && self.ordered.load(Relaxed)
        }
        fn starts(&self) -> engine::Starts {
            self.starts.clone()
        }
        fn most_ranges(&self) -> Option<usize> {
            self.most_ranges
        }
        fn round_trip(&self) -> Option<std::time::Duration> {
            self.ahead?.round()
        }
        fn unused(&self) -> usize {
            // Otherwise they are for what comes after it, such as uploads.
            self.ahead.filter(|_| self.apart).map_or(0, Ahead::unused)
        }
        async fn page(
            &self,
            prefix: &str,
            delimiter: bool,
            token: Option<&str>,
            start_after: Option<&str>,
        ) -> Result<Page> {
            let page = self.inner.page(prefix, delimiter, token, start_after);
            self.ask(prefix, delimiter, token, start_after, page).await
        }

        async fn keys(
            &self,
            prefix: &str,
            token: Option<&str>,
            start_after: Option<&str>,
            most: usize,
            begun: UnboundedSender<engine::Begun>,
        ) -> Result<engine::Keys> {
            // Copies can begin with these, so the markers have to come first.
            if !self.order().is_some_and(engine::Order::is_settled) {
                let inner = &self.inner;
                let page = inner.request(prefix, false, token, start_after, most as i32);
                let page = self.ask(prefix, false, token, start_after, page).await?;
                return Ok(page.into());
            }
            self.ranges.fetch_or(start_after.is_some(), Relaxed);
            let alone = prefix == self.root && token.is_none() && start_after.is_none();
            if alone {
                if let Some(page) = self.first.lock().unwrap().take() {
                    self.goes_on.fetch_or(page.next.is_some(), Relaxed);
                    return Ok(page.into());
                }
            }
            let alone = alone && !self.began.load(Relaxed);
            let keys = async {
                if !alone {
                    return self
                        .inner
                        .keys(prefix, token, start_after, most, begun)
                        .await;
                }
                let (tell, mut told) = unbounded_channel();
                let keys = self.inner.keys(prefix, token, start_after, most, tell);
                tokio::pin!(keys);
                loop {
                    tokio::select! {
                        biased;
                        Some(more) = told.recv() => {
                            // Copies can begin with these before the request
                            // finishes. A limited listing already has its slot.
                            self.goes_on.store(true, Relaxed);
                            if let Some(ahead) = self.ahead.filter(|_| !more.more) {
                                ahead.no_more_pages();
                            }
                            let _ = begun.send(more);
                        }
                        keys = &mut keys => {
                            while let Ok(more) = told.try_recv() {
                                let _ = begun.send(more);
                            }
                            return keys;
                        }
                    }
                }
            };
            let keys = self.send(prefix != self.root, keys).await?;
            self.ensure_noted_order()?;
            if self.decided {
                keys.ensure_decided()?;
            }
            self.goes_on.fetch_or(keys.next.is_some(), Relaxed);
            Ok(keys)
        }
    }
    impl Checked<'_> {
        /// Ask for a page with `page`, which is not sent if the page is there already.
        async fn ask(
            &self,
            prefix: &str,
            delimiter: bool,
            token: Option<&str>,
            start_after: Option<&str>,
            page: impl std::future::Future<Output = Result<Page>>,
        ) -> Result<Page> {
            // The engine still validates, filters and orders the page.
            // A retry or fallback starts a new listing.
            let first = !delimiter && token.is_none() && start_after.is_none();
            self.ranges.fetch_or(start_after.is_some(), Relaxed);
            if prefix == self.root && first {
                if let Some(page) = self.first.lock().unwrap().take() {
                    self.note(&page, None, None);
                    return Ok(page);
                }
            }
            let page = self.send(delimiter || prefix != self.root, page);
            let page = page.await?;
            if self.decided && !delimiter {
                page.ensure_decided()?;
            }
            if !delimiter {
                self.note(&page, token, start_after);
                self.ensure_noted_order()?;
            }
            Ok(page)
        }

        /// An earlier copy can have noted the order of another service that was there.
        fn ensure_noted_order(&self) -> Result<()> {
            let told = self.told_at.filter(|_| self.order().is_some());
            let told = told.map(|at| listing::order(Some(at), &self.inner.bucket));
            match told {
                Some(None) => Err(OtherService.into()),
                _ => Ok(()),
            }
        }

        /// Send a request within the limits. A policy can refuse one
        /// that only helps `discovery`.
        async fn send<T>(
            &self,
            discovery: bool,
            page: impl std::future::Future<Output = Result<T>>,
        ) -> Result<T> {
            let _slot = match self.slots {
                Some(slots) => Some(slots.acquire().await?),
                None => None,
            };
            let apart = self.apart || self.began.load(Relaxed);
            let page = async {
                match apart {
                    true => transport::apart(page).await,
                    false => page.await,
                }
            };
            let page = match (self.pending, self.requests) {
                (Some(pending), Some(requests)) => {
                    pending.run(requests.acquire().await, Box::pin(page)).await
                }
                (_, Some(requests)) => requests.acquire().await.run(page).await,
                (_, None) => page.await,
            };
            page.inspect_err(|error| {
                if discovery && denied(error) {
                    self.discovery_denied.store(true, Relaxed);
                }
            })
        }
    }
    // One that filters does not list everything, and one whose first page is
    // all there is has no use for this.
    let goes_on = first.as_ref().is_none_or(|page| page.next.is_some());
    let mut places = seen.filter(|_| matcher.is_none() && goes_on);
    let inner = listing::S3 {
        client: client.clone(),
        bucket: bucket.into(),
        divides: listing::lists_in_byte_order(endpoint, bucket),
    };
    // A listing of a directory bucket can reach what is in a directory before its
    // marker.
    let each = each.filter(|_| !inner.slash_only());
    let mut store = Checked {
        inner,
        root: prefix,
        discovery_denied: AtomicBool::new(false),
        order: listing::order(endpoint, bucket).filter(|_| !without_ranges),
        told_at: endpoint.filter(|_| !without_ranges && listing::may_tell_order(endpoint, bucket)),
        starts: engine::Starts::default(),
        most_ranges: wide.then(|| concurrency.min(range_requests())),
        ahead,
        ordered: AtomicBool::new(true),
        ranges: AtomicBool::new(false),
        first: std::sync::Mutex::new(first),
        slots,
        requests,
        pending,
        decided,
        goes_on: AtomicBool::new(false),
        disordered: AtomicBool::new(false),
        last: each.is_some().then(Default::default),
        began: AtomicBool::new(false),
        apart: false,
    };
    let mut given = Given {
        each,
        any: false,
        failed: false,
        kept: false,
        keys: Vec::new(),
        markers: Default::default(),
        before: Vec::new(),
        direct: 0,
        forgotten: false,
        starts_over: store.inner.divides
            || (matcher.is_none() && concurrency > 1 && store.order.is_some()),
    };
    let subtree = |key: &str, directory: bool| match exclusion(
        matcher,
        prefix,
        key,
        directory,
        &HashSet::new(),
    ) {
        Some(Exclusion::Subtree(boundary)) => Some(boundary.len()),
        _ => None,
    };
    let concurrency = concurrency.min(LISTING_REQUESTS);
    let width = if beside {
        concurrency.div_ceil(2)
    } else {
        concurrency
    };
    let expected = places.and_then(|seen| seen.expected(prefix));
    let plan = expected.clone();
    let mut plan = plan.and_then(|expected| expected.plan(&store, width));
    // If objects are given to somebody early, a file could be copied before the marker of
    // its directory is known.
    if store.told_at.is_some() && given.each.is_none() {
        // An earlier copy can have noted the order. The first answer shows whether that
        // still holds.
        let noted = expected.as_ref().and_then(|expected| expected.order);
        store.order = noted.filter(|order| *order == engine::Order::Bytes);
    }
    let in_ranges = store.order.is_some() && concurrency > 1 && given.each.is_none();
    if in_ranges && !(checked_again && plan.is_some()) {
        let most = store.most_ranges.filter(|_| !beside).unwrap_or(width);
        let starts = expected.map(|expected| expected.starts(most));
        store.starts = starts.unwrap_or_default();
    }
    if !store.starts.after.is_empty() {
        plan = None;
    }
    store.apart = given.each.is_some() && store.order.is_some() && concurrency > 1;
    let kept = ahead.filter(|_| store.apart);
    let _kept = kept.map(|ahead| ahead.keep_for_pages(concurrency - 1));
    let mut ahead = again
        && places.is_some()
        && plan.is_none()
        && store.starts.after.is_empty()
        && engine::split::goes_ahead(&store, width);
    let mut fallback = false;
    let forget = || {
        if let Some(seen) = seen {
            seen.forget();
        }
    };
    loop {
        let prune = matcher.map(|_| Prune {
            subtree: &subtree,
            probes: AtomicUsize::new(if fallback { 0 } else { LOOKAHEAD_PROBES }),
        });
        let mut objects = ListingObjects::new(retain);
        store.ranges.store(false, Relaxed);
        if plan.is_some() || ahead {
            let mut emit = |entry: engine::Entry| {
                // This takes several pages.
                store.goes_on.store(true, Relaxed);
                if let Some(seen) = seen {
                    seen.listed(&entry);
                }
                if let Some(entry) = given.offer(entry, prefix, store.offers())? {
                    objects.push(entry);
                }
                store.began.store(given.any, Relaxed);
                Ok(())
            };
            let noted = plan.is_some();
            let listed = match plan.take() {
                Some(plan) => engine::split::list_expected(&store, plan, concurrency, &mut emit)
                    .await
                    .map(|()| None),
                None => {
                    ahead = false;
                    let told = |place| {
                        if let Some(seen) = seen {
                            seen.expect(place);
                        }
                    };
                    engine::split::list_ahead(&store, prefix, (width, concurrency), told, &mut emit)
                        .await
                }
            };
            match listed {
                Ok(Some(page)) => *store.first.lock().unwrap() = Some(page),
                Ok(None) => {
                    objects.sort();
                    if let Some(seen) = places {
                        seen.found(prefix, objects.places(given.all(), &store, prefix));
                    }
                    return Ok(Listing {
                        in_ranges: false,
                        found: !objects.is_empty() || given.any,
                        objects,
                        excluded: 0,
                    });
                }
                // An object that cannot be copied cannot be in any other listing.
                Err(error) if given.failed => return Err(error),
                // Without a note, this was only one of two ways to list.
                Err(error) if noted && unanswered(&error) => return Err(error),
                // The ordinary listing can still find out what is there. A
                // service may refuse only what it does not need.
                Err(_) => {
                    fallback = store.discovery_denied.load(Relaxed);
                    places = None;
                    forget();
                    if let Some(seen) = seen {
                        seen.found(prefix, None);
                    }
                }
            }
            objects = ListingObjects::new(retain);
        }
        let mut excluded = 0;
        let mut subtrees = HashSet::new();
        given.start_over();
        let mut begun = false;
        let outcome = engine::enumerate_prefix(
            &store,
            prefix,
            if fallback { 1 } else { concurrency },
            prune.as_ref(),
            |entry| {
                if !std::mem::replace(&mut begun, true) {
                    // Now it is known how it goes on.
                    given.starts_over |=
                        matcher.is_none() && concurrency > 1 && store.order().is_some();
                }
                let directory = is_directory_marker(&entry.key, entry.size);
                match exclusion(matcher, prefix, &entry.key, directory, &subtrees) {
                    Some(exclusion) => {
                        // A filename-only exclusion still encounters the key
                        // and preserves its path validation.
                        if exclusion == Exclusion::File {
                            super::local::key_path(entry.key.as_bytes())?;
                        }
                        excluded += exclusion.count(&mut subtrees);
                    }
                    None => {
                        if let Some(seen) = seen {
                            seen.listed(&entry);
                        }
                        if let Some(entry) = given.offer(entry, prefix, store.offers())? {
                            objects.push(entry);
                        }
                        store.began.store(given.any, Relaxed);
                    }
                }
                Ok(())
            },
        )
        .await;
        match outcome {
            Ok(pruned) => {
                for child in pruned {
                    if let Some(exclusion) = exclusion(matcher, prefix, &child, true, &subtrees) {
                        excluded += exclusion.count(&mut subtrees);
                    }
                }
                // Keep planning and claim order independent of the order in
                // which concurrent subtrees complete.
                objects.sort();
                if let Some(seen) = places {
                    // These name no directory where many objects are beside them.
                    let many = given.direct > engine::split::PAGE && store.order().is_none();
                    let places = (!given.forgotten && !many)
                        .then(|| objects.places(given.all(), &store, prefix))
                        .flatten();
                    // Where a policy refuses such requests, they are no use.
                    let refused = store.discovery_denied.load(Relaxed);
                    seen.found(prefix, places.filter(|_| !refused));
                }
                return Ok(Listing {
                    in_ranges: store.order().is_some() && store.ranges.load(Relaxed),
                    found: !objects.is_empty() || given.any || excluded > 0,
                    objects,
                    excluded,
                });
            }
            Err(error) if error.is::<OtherService>() => {
                (store.order, store.starts) = (None, engine::Starts::default());
                forget();
            }
            // A policy could refuse smaller pages than usual.
            Err(error) if !store.starts.after.is_empty() && denied(&error) => {
                store.starts = engine::Starts::default();
                forget();
            }
            // Exact-prefix IAM policies can permit the original LIST while
            // denying discovery or child prefixes. No caller has consumed the
            // plan yet.
            Err(error)
                if !fallback
                    && !given.forgotten
                    && store.discovery_denied.load(Relaxed)
                    && denied(&error) =>
            {
                fallback = true;
                forget();
            }
            // List by directory instead. That relies on key order only when it lists
            // a prefix in parts. Then list it whole.
            Err(error) if !fallback && engine::is_out_of_order(&error) => {
                // Copies that have begun need the markers now. No others begin early.
                store.disordered.store(true, Relaxed);
                if let Some(misfit) = error.downcast_ref::<engine::Misfit>() {
                    for marker in &misfit.markers {
                        if given.any {
                            given.offer(marker.clone(), prefix, false)?;
                        }
                    }
                }
                super::surprises::listed_out_of_order(&error, true);
                fallback = matcher.is_some() || !store.ordered.swap(false, Relaxed);
                forget();
            }
            Err(error) => return Err(error),
        }
    }
}

const OTHER_SIZE: &str = "S3 object size changed after listing or GET returned an unexpected range";

// GET metadata is authoritative for the body returned by that same request.
pub(super) fn from_get(
    key: &str,
    size: u64,
    part_size: u64,
    requested_version: Option<&str>,
    output: &aws_sdk_s3::operation::get_object::GetObjectOutput,
) -> Result<Object> {
    check_version(requested_version, output.version_id())?;
    let range = (size > part_size).then(|| format!("bytes 0-{}/{}", part_size - 1, size));
    if output.content_length() != Some(size.min(part_size) as i64)
        || output.content_range() != range.as_deref()
    {
        bail!(OTHER_SIZE);
    }
    let object = Object {
        key: key.into(),
        size,
        etag: output.e_tag().context("S3 GET omitted ETag")?.into(),
        version: requested_version.or(output.version_id()).map(str::to_owned),
        metadata: Metadata::decode(output.metadata())?,
        checksums: Default::default(),
        mtime: output.last_modified().map_or(0, |t| t.secs()),
        revision: super::google::Revision::told(output.expiration()),
    };
    check_marker_kind(key, size, object.metadata.as_ref())?;
    Ok(object)
}

/// As [`from_get`], from the headers of a whole object that syq asked for without the SDK. At `google`,
/// metadata may have names of its own ([`super::google::Answers`]). Nobody else gives these a meaning.
pub(super) fn from_headers<'a>(
    key: &str,
    size: u64,
    google: bool,
    headers: impl Iterator<Item = (&'a [u8], &'a [u8])>,
) -> Result<Object> {
    const META: [&[u8]; 2] = [b"x-amz-meta-", b"x-goog-meta-"];
    const OWN: &[u8] = b"syq-";
    let in_metadata = |name: &[u8]| {
        let starts = |start: &&&[u8]| {
            name.len() > start.len() && name[..start.len()].eq_ignore_ascii_case(start)
        };
        let known = META.iter().take(1 + usize::from(google));
        known.copied().find(|start| starts(&start)).map(<[u8]>::len)
    };
    let (mut etag, mut version, mut modified, mut length) = (None, None, None, None);
    let (mut generation, mut metageneration) = (None, None);
    let mut metadata = Vec::with_capacity(10);
    for (name, value) in headers {
        let is = |other: &str| name.eq_ignore_ascii_case(other.as_bytes());
        let text = || std::str::from_utf8(value);
        match name.len() {
            4 if is("etag") => etag = Some(text()?),
            13 if is("last-modified") => modified = Some(text()?),
            13 if is("content-range") => {
                length = None;
                break;
            }
            14 if is("content-length") => length = text()?.parse().ok(),
            16 if is("x-amz-version-id") => version = Some(text()?),
            17 if google && is("x-goog-generation") => generation = Some(text()?),
            21 if google && is("x-goog-metageneration") => metageneration = Some(text()?),
            _ => {
                // Others can put anything into theirs.
                let own = in_metadata(name).map(|start| &name[start..]);
                let own = own.filter(|name| {
                    let start = name.get(..OWN.len());
                    start.is_some_and(|start| start.eq_ignore_ascii_case(OWN))
                });
                if let Some(name) = own {
                    metadata.push((name, text()?));
                }
            }
        }
    }
    anyhow::ensure!(length == Some(size), OTHER_SIZE);
    let modified = modified.and_then(|time| {
        let format = aws_smithy_types::date_time::Format::HttpDate;
        aws_smithy_types::DateTime::from_str(time, format).ok()
    });
    let stored = |wanted: &str| {
        let is = |(name, _): &&(&[u8], _)| name.eq_ignore_ascii_case(wanted.as_bytes());
        metadata.iter().find(is).map(|(_, value)| *value)
    };
    let object = Object {
        key: key.into(),
        size,
        etag: etag.context("S3 GET omitted ETag")?.into(),
        version: version.map(str::to_owned),
        metadata: Metadata::from_values(stored)?,
        checksums: Default::default(),
        mtime: modified.map_or(0, |time| time.secs()),
        revision: generation
            .zip(metageneration)
            .map(|(generation, count)| super::google::Revision::new(generation, count)),
    };
    check_marker_kind(key, size, object.metadata.as_ref())?;
    Ok(object)
}

/// Update supported file attributes without dropping unrelated object headers.
/// The same request description is used while authorizing and while executing.
pub(super) fn metadata_update_request(
    bucket: &str,
    key: &str,
    head: &aws_sdk_s3::operation::head_object::HeadObjectOutput,
    desired: &aws_sdk_s3::operation::head_object::HeadObjectOutput,
    overrides: &[Header],
) -> Result<super::authorization::Unsigned> {
    anyhow::ensure!(
        head.missing_meta().unwrap_or(0) == 0,
        "cannot update S3 metadata: the service omitted existing metadata (x-amz-missing-meta); replacing it would lose those entries"
    );
    let mut request = super::authorization::Unsigned::new("PUT", key)
        .header(
            "x-amz-copy-source",
            &super::metadata_copy::copy_source(bucket, key, None),
        )
        .header(
            "x-amz-copy-source-if-match",
            head.e_tag().context("S3 omitted destination ETag")?,
        )
        .header("x-amz-metadata-directive", "REPLACE")
        .header("x-amz-tagging-directive", "COPY");
    request
        .headers
        .extend(super::metadata_copy::object_headers(desired));
    for (name, value) in [
        (
            "x-amz-storage-class",
            desired.storage_class().map(|v| v.as_str()),
        ),
        (
            "x-amz-server-side-encryption",
            head.server_side_encryption().map(|v| v.as_str()),
        ),
        (
            "x-amz-server-side-encryption-aws-kms-key-id",
            head.ssekms_key_id(),
        ),
        (
            "x-amz-server-side-encryption-bucket-key-enabled",
            head.bucket_key_enabled()
                .map(|v| if v { "true" } else { "false" }),
        ),
    ] {
        if let Some(value) = value {
            request = request.header(name, value);
        }
    }
    merge_metadata_encryption(&mut request, overrides)?;
    // Headers the command adds replace the object's own, as the client adds
    // them to the request, so the description is what is sent.
    for Header(name, value) in overrides {
        request.headers.insert(name.clone(), value.clone());
    }
    Ok(request)
}

/// Keep compatible destination settings, but do not attach inherited KMS fields
/// to a newly selected encryption method. Resolve this before both authorization
/// and execution; the client interceptor adds the same explicit headers later.
fn merge_metadata_encryption(
    request: &mut super::authorization::Unsigned,
    overrides: &[Header],
) -> Result<()> {
    const MODE: &str = "x-amz-server-side-encryption";
    const KEY: &str = "x-amz-server-side-encryption-aws-kms-key-id";
    const CONTEXT: &str = "x-amz-server-side-encryption-context";
    const BUCKET_KEY: &str = "x-amz-server-side-encryption-bucket-key-enabled";
    let explicit = |name: &str| {
        overrides
            .iter()
            .rev()
            .find(|Header(key, _)| key == name)
            .map(|Header(_, value)| value.as_str())
    };
    let customer_key = overrides
        .iter()
        .any(|Header(name, _)| name.starts_with("x-amz-server-side-encryption-customer-"));
    if customer_key {
        anyhow::ensure!(
            [MODE, KEY, CONTEXT, BUCKET_KEY]
                .iter()
                .all(|name| explicit(name).is_none()),
            "conflicting S3 header encryption settings: customer-key encryption cannot be combined with a server-managed encryption method or KMS settings"
        );
        for name in [MODE, KEY, CONTEXT, BUCKET_KEY] {
            request.headers.remove(name);
        }
    } else {
        let mode = explicit(MODE).or_else(|| request.headers.get(MODE).map(String::as_str));
        let kms = matches!(mode, Some("aws:kms" | "aws:kms:dsse"));
        let bucket_key = mode == Some("aws:kms");
        for name in [KEY, CONTEXT, BUCKET_KEY] {
            if !kms || (name == BUCKET_KEY && !bucket_key) {
                anyhow::ensure!(
                    explicit(name).is_none(),
                    "conflicting S3 header encryption settings: {name} requires {}",
                    if name == BUCKET_KEY {
                        "aws:kms encryption"
                    } else {
                        "aws:kms or aws:kms:dsse encryption"
                    }
                );
                if explicit(MODE).is_some() {
                    request.headers.remove(name);
                }
            }
        }
    }
    Ok(())
}

/// Tigris reports success for an upload with a customer's encryption key, and stores what
/// can be read without that. For a download, such a header does no harm there.
fn check_customer_keys(options: &super::Options) -> Result<()> {
    if !options.is_tigris() || options.route == super::Route::Download {
        return Ok(());
    }
    let mut headers = options.headers_for("PUT", []);
    anyhow::ensure!(
        !headers.any(|header| header.0.starts_with("x-amz-server-side-encryption-customer-")),
        "Tigris ignores customer-provided encryption keys, so syq doesn't store objects with them there; remove these headers, or encrypt the files before you upload them"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    /// Google may give other names to what syq stores with an object. And others can store there
    /// what they want.
    #[test]
    fn metadata_from_headers_is_what_syq_has_put_there() {
        let ours: [(&str, &[u8]); 7] = [
            ("syq-format", b"1"),
            ("syq-kind", b"file"),
            ("syq-mode", b"416"),
            ("syq-uid", b"7"),
            ("syq-gid", b"8"),
            ("Syq-Mtime", b"1700000001"),
            ("syq-mtime-nsec", b"5"),
        ];
        for start in ["x-amz-meta-", "X-Goog-Meta-"] {
            let ours = ours.map(|(name, value)| (format!("{start}{name}"), value));
            let others: [(String, &[u8]); 7] = [
                ("X-Goog-Generation".into(), b"1700000001000005"),
                ("x-goog-metageneration".into(), b"2"),
                ("ETag".into(), b"\"a\""),
                ("Content-Length".into(), b"3"),
                ("Last-Modified".into(), b"Sun, 13 Sep 2020 12:26:40 GMT"),
                (format!("{start}author"), b"J\xf6rg"),
                (format!("{start}syq"), b"\xff"),
            ];
            let headers = || ours.iter().chain(&others);
            let headers = || headers().map(|(name, value)| (name.as_bytes(), *value));
            let object = |google| super::from_headers("key", 3, google, headers());
            // Other services only pass on what somebody has said with names like Google's.
            let elsewhere = object(false).unwrap();
            assert_eq!(elsewhere.revision, None);
            assert_eq!(elsewhere.metadata.is_some(), start == "x-amz-meta-");
            let object = object(true).unwrap();
            let metadata = object.metadata.unwrap();
            assert_eq!(
                (metadata.mode, metadata.uid, metadata.gid),
                (0o640, 7, 8),
                "{start}"
            );
            assert_eq!((metadata.mtime, metadata.nsec), (1_700_000_001, 5));
            assert_eq!(
                (object.etag.as_str(), object.mtime),
                ("\"a\"", 1_600_000_000)
            );
            let revision = super::super::google::Revision::new("1700000001000005", "2");
            assert_eq!(object.revision, Some(revision));
            // The listing had another size.
            assert!(super::from_headers("key", 4, true, headers()).is_err());
        }
    }

    #[test]
    fn customer_keys_are_refused_only_where_the_service_would_store_without_them() {
        use super::super::{prefix::Service, Header, Options, Route};
        let key = "x-amz-server-side-encryption-customer-key: c2VjcmV0";
        let source_bucket = "other".to_owned();
        let between = Route::ServerCopy {
            source_bucket: source_bucket.clone(),
        };
        let relayed = Route::Relay { source_bucket };
        for (endpoint, route, header, refused) in [
            ("https://t3.storage.dev", Route::Upload, key, true),
            ("https://t3.storage.dev", between, key, true),
            ("https://t3.storageapi.dev", relayed, key, true),
            ("https://t3.storage.dev", Route::Download, key, false),
            (
                "https://t3.storage.dev",
                Route::Upload,
                "x-amz-server-side-encryption: AES256",
                false,
            ),
            ("https://storage.example", Route::Upload, key, false),
        ] {
            let service = Service {
                endpoint: Some(endpoint.into()),
                ..Default::default()
            };
            let mut options = Options::for_bucket("bucket".into(), service);
            (options.route, options.headers) = (route, vec![header.parse::<Header>().unwrap()]);
            let checked = super::check_customer_keys(&options);
            assert_eq!(
                checked.is_err(),
                refused,
                "{endpoint} {:?} {header}",
                options.route
            );
        }
    }

    #[test]
    fn resumed_upload_refusals_keep_the_provider_code() {
        use aws_sdk_s3::{
            error::SdkError,
            operation::{
                abort_multipart_upload::AbortMultipartUploadError, list_parts::ListPartsError,
            },
        };
        use aws_smithy_runtime_api::client::orchestrator::HttpResponse;
        use aws_smithy_types::{body::SdkBody, error::ErrorMetadata};

        let response = || HttpResponse::new(400.try_into().unwrap(), SdkBody::empty());
        let list = ListPartsError::generic(ErrorMetadata::builder().code("ExpiredToken").build());
        let abort = AbortMultipartUploadError::generic(
            ErrorMetadata::builder().code("InvalidToken").build(),
        );
        for error in [
            super::request_error("S3 ListParts", SdkError::service_error(list, response())),
            super::request_error(
                "S3 AbortMultipartUpload",
                SdkError::service_error(abort, response()),
            ),
        ] {
            assert_eq!(
                crate::s3::transfer::failure_details(&error),
                Some(("io", "no", Some("permission_denied")))
            );
        }
    }

    #[test]
    fn archived_source_restore_status() {
        use super::{archive_message, restore_status, RestoreStatus};
        use aws_sdk_s3::types::StorageClass;
        for (header, expected) in [
            (None, RestoreStatus::Unavailable),
            (
                Some(r#"ongoing-request="false", expiry-date="Sun, 13 Sep 2020 00:00:00 GMT""#),
                RestoreStatus::Unavailable,
            ),
            (Some(r#"ongoing-request="true""#), RestoreStatus::InProgress),
            (
                Some(r#"ongoing-request="false", expiry-date="Fri, 31 Dec 9999 00:00:00 GMT""#),
                RestoreStatus::Restored,
            ),
        ] {
            assert_eq!(restore_status(header, 1_700_000_000), expected);
            let message = archive_message("key", Some(&StorageClass::Glacier), header).to_string();
            assert!(message.contains("GLACIER"), "{message}");
            assert!(
                message.contains(match expected {
                    RestoreStatus::Unavailable => "Request a restore",
                    RestoreStatus::InProgress => "A restore is in progress",
                    RestoreStatus::Restored => "is complete, but refused the read",
                }),
                "{message}"
            );
        }
    }

    #[test]
    fn null_version_may_be_omitted_but_others_must_match() {
        use super::check_version;
        assert!(check_version(None, None).is_ok());
        assert!(check_version(Some("null"), None).is_ok());
        assert!(check_version(Some("null"), Some("null")).is_ok());
        assert!(check_version(Some("v1"), Some("v1")).is_ok());
        assert!(check_version(Some("v1"), None).is_err());
        assert!(check_version(Some("null"), Some("v1")).is_err());
    }

    #[test]
    fn metadata_update_keeps_reported_storage_and_encryption_settings() {
        use aws_sdk_s3::{
            operation::head_object::HeadObjectOutput,
            types::{ServerSideEncryption, StorageClass},
        };
        for (encryption, bucket_key) in [
            (None, None),
            (Some(ServerSideEncryption::Aes256), None),
            (Some(ServerSideEncryption::AwsKms), Some(false)),
            (Some(ServerSideEncryption::AwsKms), Some(true)),
            (
                Some(ServerSideEncryption::from("provider-specific")),
                Some(false),
            ),
        ] {
            let head = HeadObjectOutput::builder()
                .e_tag("destination")
                .storage_class(StorageClass::IntelligentTiering)
                .set_server_side_encryption(encryption.clone())
                .set_bucket_key_enabled(bucket_key)
                .build();
            let request =
                super::metadata_update_request("bucket", "key", &head, &head, &[]).unwrap();
            assert_eq!(
                request.headers["x-amz-storage-class"],
                "INTELLIGENT_TIERING"
            );
            assert_eq!(
                request
                    .headers
                    .get("x-amz-server-side-encryption")
                    .map(String::as_str),
                encryption.as_ref().map(|v| v.as_str())
            );
            assert_eq!(
                request
                    .headers
                    .get("x-amz-server-side-encryption-bucket-key-enabled")
                    .map(String::as_str),
                bucket_key.map(|v| if v { "true" } else { "false" })
            );
            assert!(!request
                .headers
                .contains_key("x-amz-server-side-encryption-aws-kms-key-id"));
        }
    }

    #[test]
    fn metadata_encryption_overrides_keep_only_compatible_settings() {
        use aws_sdk_s3::{operation::head_object::HeadObjectOutput, types::ServerSideEncryption};
        let head = HeadObjectOutput::builder()
            .e_tag("destination")
            .server_side_encryption(ServerSideEncryption::AwsKms)
            .ssekms_key_id("destination-key")
            .bucket_key_enabled(false)
            .build();
        for (values, mode, key, bucket_key) in [
            (
                vec!["x-amz-server-side-encryption: AES256"],
                Some("AES256"),
                None,
                None,
            ),
            (
                vec!["x-amz-server-side-encryption-aws-kms-key-id: selected-key"],
                Some("aws:kms"),
                Some("selected-key"),
                Some("false"),
            ),
            (
                vec!["x-amz-server-side-encryption-bucket-key-enabled: true"],
                Some("aws:kms"),
                Some("destination-key"),
                Some("true"),
            ),
            (
                vec!["x-amz-server-side-encryption: aws:kms:dsse"],
                Some("aws:kms:dsse"),
                Some("destination-key"),
                None,
            ),
            (
                vec!["x-amz-server-side-encryption-customer-algorithm: AES256"],
                None,
                None,
                None,
            ),
            (
                vec![
                    "x-amz-server-side-encryption: AES256",
                    "x-amz-server-side-encryption: aws:kms",
                ],
                Some("aws:kms"),
                Some("destination-key"),
                Some("false"),
            ),
        ] {
            let overrides: Vec<super::Header> = values.iter().map(|v| v.parse().unwrap()).collect();
            let request =
                super::metadata_update_request("bucket", "key", &head, &head, &overrides).unwrap();
            for (name, expected) in [
                ("x-amz-server-side-encryption", mode),
                ("x-amz-server-side-encryption-aws-kms-key-id", key),
                (
                    "x-amz-server-side-encryption-bucket-key-enabled",
                    bucket_key,
                ),
            ] {
                assert_eq!(
                    request.headers.get(name).map(String::as_str),
                    expected,
                    "{values:?}: {name}"
                );
            }
            for super::Header(name, value) in &overrides {
                if overrides.iter().rev().find(|h| h.0 == *name).unwrap().1 == *value {
                    assert_eq!(request.headers.get(name), Some(value));
                }
            }
        }
    }

    #[test]
    fn metadata_encryption_rejects_conflicting_overrides() {
        use aws_sdk_s3::{operation::head_object::HeadObjectOutput, types::ServerSideEncryption};
        let head = HeadObjectOutput::builder()
            .e_tag("destination")
            .server_side_encryption(ServerSideEncryption::AwsKms)
            .ssekms_key_id("destination-key")
            .bucket_key_enabled(false)
            .build();
        for values in [
            vec![
                "x-amz-server-side-encryption: AES256",
                "x-amz-server-side-encryption-aws-kms-key-id: secret-key",
            ],
            vec![
                "x-amz-server-side-encryption: AES256",
                "x-amz-server-side-encryption-context: secret-context",
            ],
            vec![
                "x-amz-server-side-encryption: AES256",
                "x-amz-server-side-encryption-bucket-key-enabled: false",
            ],
            vec![
                "x-amz-server-side-encryption: aws:kms:dsse",
                "x-amz-server-side-encryption-bucket-key-enabled: true",
            ],
            vec![
                "x-amz-server-side-encryption: AES256",
                "x-amz-server-side-encryption-customer-key: secret-key",
            ],
        ] {
            let overrides: Vec<super::Header> = values.iter().map(|v| v.parse().unwrap()).collect();
            let error = super::metadata_update_request("bucket", "key", &head, &head, &overrides)
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("conflicting S3 header encryption settings"),
                "{error}"
            );
            assert!(
                !error.contains("secret-"),
                "header values must not appear in errors"
            );
        }
    }

    #[test]
    fn exclusion_identifies_first_pruned_ancestor_and_preserves_negations() {
        use super::{exclusion, Exclusion};
        for (rules, key, directory, expected) in [
            (
                vec!["archive/"],
                "root/archive/nested/file",
                false,
                Some(Exclusion::Subtree("root/archive")),
            ),
            (
                vec!["archive/"],
                "root/archive/",
                true,
                Some(Exclusion::Subtree("root/archive")),
            ),
            (vec!["archive/"], "root/archive", false, None),
            (
                vec!["archive/", "!**/archive/keep"],
                "root/archive/keep",
                false,
                Some(Exclusion::Subtree("root/archive")),
            ),
            (vec!["*.tmp"], "root/file.tmp", false, Some(Exclusion::File)),
            (
                vec!["**/archive/*", "!**/archive/keep/"],
                "root/archive/keep/file",
                false,
                None,
            ),
            (
                vec!["root/", "archive/"],
                "root/archive/file",
                false,
                Some(Exclusion::Subtree("root")),
            ),
        ] {
            let matcher =
                crate::scan::build_ignore(&rules.iter().map(|s| s.to_string()).collect::<Vec<_>>())
                    .unwrap()
                    .unwrap();
            let mut known_subtrees = std::collections::HashSet::new();
            let actual = exclusion(Some(&matcher), "", key, directory, &known_subtrees);
            assert_eq!(actual, expected, "{rules:?} {key}");
            if let Some(excluded) = actual {
                excluded.count(&mut known_subtrees);
                assert_eq!(
                    exclusion(Some(&matcher), "", key, directory, &known_subtrees),
                    expected
                );
            }
            assert_eq!(
                actual.is_some(),
                crate::scan::path_is_ignored(
                    &matcher,
                    if directory {
                        key.trim_end_matches('/').as_bytes()
                    } else {
                        key.as_bytes()
                    },
                    directory
                ),
                "{rules:?} {key} directory={directory}"
            );
        }
    }

    #[test]
    fn exclusion_anchors_patterns_inside_the_selected_prefix() {
        use super::{exclusion, Exclusion};
        let matcher = crate::scan::build_ignore(&[
            "/build/".into(),
            "logs/*".into(),
            "!logs/keep/".into(),
            "project/".into(),
        ])
        .unwrap()
        .unwrap();
        let mut known = std::collections::HashSet::new();
        for (key, directory, expected) in [
            ("parent/project/", true, None),
            (
                "parent/project/build/",
                true,
                Some(Exclusion::Subtree("parent/project/build")),
            ),
            (
                "parent/project/build/file",
                false,
                Some(Exclusion::Subtree("parent/project/build")),
            ),
            ("parent/project/nested/build/file", false, None),
            ("parent/project/logs/drop", false, Some(Exclusion::File)),
            ("parent/project/logs/keep/file", false, None),
            ("parent/project/src/file", false, None),
        ] {
            let actual = exclusion(Some(&matcher), "parent/project/", key, directory, &known);
            assert_eq!(actual, expected, "{key}");
            if let Some(excluded) = actual {
                excluded.count(&mut known);
            }
        }
        let all = crate::scan::build_ignore(&["*".into()]).unwrap().unwrap();
        assert_eq!(
            exclusion(
                Some(&all),
                "parent/project/",
                "parent/project/",
                true,
                &known
            ),
            None
        );
        assert_eq!(
            exclusion(
                Some(&all),
                "parent/project/",
                "parent/project/file",
                false,
                &known
            ),
            Some(Exclusion::File)
        );
    }

    /// A listing in parts can start over after more objects than a page shows. It shows
    /// them all again, and none is given twice.
    #[test]
    fn a_listing_in_parts_that_starts_over_gives_nothing_twice() {
        use super::{super::listing::engine::Entry, Given};
        let mut got = Vec::new();
        let mut each = |entry: &Entry, _| {
            got.push(entry.key.clone());
            Ok(())
        };
        let mut given = Given {
            each: Some(&mut each),
            any: false,
            failed: false,
            kept: false,
            keys: Vec::new(),
            markers: Default::default(),
            before: Vec::new(),
            direct: 0,
            forgotten: false,
            starts_over: true,
        };
        let keys: Vec<_> = (0..1500).map(|key| format!("p/{key:04}")).collect();
        for listed in [&keys[..1200], &keys[..1300], &keys[..]] {
            for key in listed {
                let entry = Entry {
                    key: key.clone(),
                    size: 1,
                    last_modified: None,
                    etag: None,
                    storage_class: None,
                    revision: None,
                };
                assert!(given.offer(entry, "p/", true).unwrap().is_none());
            }
            assert!(!given.forgotten);
            given.start_over();
        }
        assert!(got == keys);
    }

    /// Whoever gets a file early has got every marker that was listed by then. So
    /// nothing overtakes what a listing has kept back. Once there is something, it is told
    /// of the other markers.
    #[test]
    fn a_listing_gives_no_object_before_a_marker_that_it_has_shown() {
        use super::{super::listing::engine::Entry, Given};
        let mut got = Vec::new();
        let mut each = |entry: &Entry, late| {
            got.push((entry.key.clone(), late));
            anyhow::ensure!(entry.key != "bad", "refused");
            Ok(())
        };
        let mut given = Given {
            each: Some(&mut each),
            any: false,
            failed: false,
            kept: false,
            keys: Vec::new(),
            markers: Default::default(),
            before: Vec::new(),
            direct: 0,
            forgotten: false,
            starts_over: false,
        };
        let offer = |given: &mut Given, key: &str, offers| {
            let entry = Entry {
                key: key.into(),
                size: 0,
                last_modified: None,
                etag: None,
                storage_class: None,
                revision: None,
            };
            given.offer(entry, "", offers).map(|left| left.is_none())
        };
        for (key, offers, taken) in [
            ("p/", false, false),
            ("p/a", true, false),
            ("q/", true, false),
        ] {
            assert_eq!(offer(&mut given, key, offers).unwrap(), taken, "{key}");
        }
        given.start_over();
        for (key, offers, taken) in [
            ("p/", true, true),
            ("p/a", true, true),
            ("p/b", false, false),
            ("p/c", true, false),
            ("p/", false, true),
            ("q/", false, false),
            ("q/a", true, false),
            ("r/", true, false),
            ("q/", false, true),
        ] {
            assert_eq!(offer(&mut given, key, offers).unwrap(), taken, "{key}");
        }
        // It shows the same again, and the rest.
        given.start_over();
        for key in ["p/", "p/a", "p/b", "q/"] {
            assert!(offer(&mut given, key, true).unwrap(), "{key}");
        }
        assert!(!given.failed);
        assert!(offer(&mut given, "bad", true).is_err());
        assert!(given.failed);
        let got: Vec<_> = got.iter().map(|(key, late)| (&**key, *late)).collect();
        let late = [("q/", true), ("r/", true)];
        let first = [&[("p/", false), ("p/a", false)][..], &late].concat();
        let again = [("p/b", false), ("q/", false), ("bad", false)];
        assert_eq!(got, [first, again.to_vec()].concat());
    }

    #[test]
    fn marker_keys_hold_only_directories() {
        let values = HashMap::from([
            ("syq-format", "1"),
            ("syq-kind", "file"),
            ("syq-mode", "420"),
            ("syq-uid", "0"),
            ("syq-gid", "0"),
            ("syq-mtime", "1700000000"),
            ("syq-mtime-nsec", "0"),
        ])
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        let mut metadata = Metadata::decode(Some(&values)).unwrap().unwrap();
        assert!(check_marker_kind("d/", 0, None).is_ok());
        assert!(check_marker_kind("f", 0, None).is_ok());
        for (key, size, kind, valid) in [
            ("d/", 0, ObjectKind::Dir, true),
            ("d", 0, ObjectKind::Dir, false),
            ("d/", 0, ObjectKind::File, false),
            ("d/", 0, ObjectKind::Symlink, false),
            ("f", 0, ObjectKind::File, true),
            ("l", 4, ObjectKind::Symlink, true),
        ] {
            metadata.kind = kind;
            assert_eq!(
                check_marker_kind(key, size, Some(&metadata)).is_ok(),
                valid,
                "{key} {size} {kind:?}"
            );
        }
    }

    use super::*;
    use crate::hashing::{Digest, HashAlgorithm};

    #[test]
    fn legacy_blake3_metadata_remains_readable() {
        // Literal metadata emitted by the original S3 format, not a round trip
        // through the current writer.
        let values = HashMap::from([
            ("syq-format", "1"),
            ("syq-kind", "file"),
            ("syq-mode", "420"),
            ("syq-uid", "0"),
            ("syq-gid", "0"),
            ("syq-mtime", "1700000000"),
            ("syq-mtime-nsec", "0"),
            (
                "syq-blake3",
                "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
            ),
        ])
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        let metadata = Metadata::decode(Some(&values)).unwrap().unwrap();
        assert_eq!(metadata.hash_algorithm, HashAlgorithm::Blake3);
        assert_eq!(
            metadata.hash.unwrap(),
            Digest::hash_bytes(HashAlgorithm::Blake3, b"").value
        );
    }

    #[test]
    fn kind_enum_preserves_recovery_json_and_metadata_headers() {
        // JSON emitted by the String-based Metadata representation.
        for json in [
            r#"{"kind":"file","mode":420,"uid":0,"gid":0,"mtime":0,"nsec":0,"hash":null}"#,
            r#"{"kind":"dir","mode":420,"uid":0,"gid":0,"mtime":0,"nsec":0,"hash":null}"#,
            r#"{"kind":"symlink","mode":420,"uid":0,"gid":0,"mtime":0,"nsec":0,"hash":null}"#,
        ] {
            let metadata: Metadata = serde_json::from_str(json).unwrap();
            assert_eq!(serde_json::to_string(&metadata).unwrap(), json);
            let headers = metadata.encode();
            assert_eq!(headers["syq-kind"], metadata.kind.as_str());
            assert_eq!(Metadata::decode(Some(&headers)).unwrap(), Some(metadata));
        }
    }

    #[test]
    fn alternate_digest_metadata_has_explicit_version_and_algorithm() {
        let metadata = Metadata {
            kind: ObjectKind::File,
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: 0,
            nsec: 0,
            hash: Some(Digest::hash_bytes(HashAlgorithm::Md5, b"abc").value),
            hash_algorithm: HashAlgorithm::Md5,
        };
        let values = metadata.encode();
        assert_eq!(values["syq-format"], "2");
        assert_eq!(values["syq-hash-algorithm"], "md5");
        assert!(!values.contains_key("syq-blake3"));
        assert_eq!(Metadata::decode(Some(&values)).unwrap(), Some(metadata));
    }

    #[tokio::test]
    async fn bucket_region_comes_from_redirects_and_denials() {
        use std::io::{Read, Write};
        for status in ["301 Moved Permanently", "403 Forbidden"] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let endpoint = format!("http://{}", listener.local_addr().unwrap());
            let server = std::thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                let mut request = Vec::new();
                let mut byte = [0];
                while !request.ends_with(b"\r\n\r\n") && socket.read(&mut byte).unwrap() == 1 {
                    request.push(byte[0]);
                }
                assert!(request.starts_with(b"HEAD /bucket"));
                let response = format!(
                    "HTTP/1.1 {status}\r\nx-amz-bucket-region: eu-central-1\r\n\
                     Content-Length: 0\r\nConnection: close\r\n\r\n"
                );
                socket.write_all(response.as_bytes()).unwrap();
            });
            let config = aws_sdk_s3::config::Builder::new()
                .behavior_version(aws_sdk_s3::config::BehaviorVersion::latest())
                .region(Region::new("us-east-1"))
                .credentials_provider(aws_sdk_s3::config::Credentials::new(
                    "key", "secret", None, None, "test",
                ))
                .endpoint_url(endpoint)
                .force_path_style(true)
                .build();
            let region = bucket_region(&Client::from_conf(config), "bucket").await;
            server.join().unwrap();
            assert_eq!(region.as_deref(), Ok("eu-central-1"), "{status}");
        }
    }

    #[test]
    fn only_an_explicit_region_or_a_custom_endpoint_skips_the_lookup() {
        // Regions from the environment or a profile never reach this decision:
        // they are hints for where to ask, not reasons to skip asking.
        assert!(looks_up_region(None, None));
        assert!(!looks_up_region(Some("eu-central-1"), None));
        assert!(!looks_up_region(None, Some("https://storage.example")));
    }

    #[test]
    fn plain_http_endpoint_detection_matches_actual_scheme() {
        assert!(is_plain_http_endpoint(Some("http://127.0.0.1:9000")));
        assert!(is_plain_http_endpoint(Some("HTTP://storage.example:8080")));
        assert!(!is_plain_http_endpoint(Some("https://storage.example")));
        assert!(!is_plain_http_endpoint(None));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn connect_with_prewarms_tls_for_https_and_skips_it_for_plain_http() {
        use crate::process::CommandExt as _;
        const CHILD: &str = "SYQ_TEST_S3_CONNECT_TLS_CHILD";
        if std::env::var_os(CHILD).is_some() {
            assert!(!crate::tls::roots_loaded());
            let shared = aws_types::SdkConfig::builder()
                .behavior_version(aws_config::BehaviorVersion::latest())
                .region(Region::new("us-east-1"))
                .build();
            let mut plain = Options::for_bucket(
                "bucket".into(),
                crate::s3::prefix::Service {
                    prefix: "s3".into(),
                    endpoint: Some("http://127.0.0.1:1".into()),
                    region: Some("us-east-1".into()),
                    ..Default::default()
                },
            );
            connect_with(
                &mut plain,
                shared.clone(),
                std::sync::Arc::default(),
                std::sync::Arc::default(),
                None,
                None,
                true,
            )
            .await
            .unwrap();
            assert!(
                !crate::tls::roots_loaded(),
                "plain HTTP endpoint must not load TLS roots even with SYQ_TEST_S3_TREAT_HTTP_AS_HTTPS"
            );

            let mut https = Options::for_bucket(
                "bucket".into(),
                crate::s3::prefix::Service {
                    prefix: "s3".into(),
                    endpoint: Some("https://127.0.0.1:1".into()),
                    region: Some("us-east-1".into()),
                    ..Default::default()
                },
            );
            connect_with(
                &mut https,
                shared,
                std::sync::Arc::default(),
                std::sync::Arc::default(),
                None,
                None,
                true,
            )
            .await
            .unwrap();
            assert!(
                crate::tls::roots_loaded(),
                "HTTPS endpoint must pre-warm TLS roots before the first request"
            );
            return;
        }
        let temp = crate::test_support::tempdir().unwrap();
        let empty = temp.path().join("empty.pem");
        std::fs::write(&empty, b"").unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "s3::client::tests::connect_with_prewarms_tls_for_https_and_skips_it_for_plain_http",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("SYQ_TEST_S3_TREAT_HTTP_AS_HTTPS", "1")
            .env("SSL_CERT_FILE", &empty)
            .env_remove("SSL_CERT_DIR")
            .capture_output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[tokio::test]
    async fn bucket_region_reports_why_there_was_no_answer() {
        let (_held, address) = transport::closed_port().await;
        let endpoint = format!("http://{address}");
        let config = aws_sdk_s3::config::Builder::new()
            .behavior_version(aws_sdk_s3::config::BehaviorVersion::latest())
            .region(Region::new("us-east-1"))
            .credentials_provider(aws_sdk_s3::config::Credentials::new(
                "key", "secret", None, None, "test",
            ))
            .retry_config(RetryConfig::disabled())
            .endpoint_url(endpoint)
            .force_path_style(true)
            .build();
        let reason = bucket_region(&Client::from_conf(config), "bucket")
            .await
            .unwrap_err();
        assert!(!reason.is_empty());
    }
}

#[cfg(test)]
mod control_latency_tests;

#[cfg(test)]
mod upload_timeout_tests;

#[cfg(test)]
mod payload_signing_tests;

#[cfg(test)]
mod response_header_tests;

#[cfg(test)]
pub(super) mod throttling_tests;
