//! An opt-in data plane for S3 object bodies, selected with
//! `--performance-tuning s3-data-plane=direct`: PutObject, UploadPart and
//! GetObject are sent with hyper and signed with aws-sigv4, outside the SDK's
//! request orchestration. Every other request, and every copy without the
//! option, goes through the SDK.
//!
//! Results keep the SDK's types, so the copy engine's retry loops, error
//! classification and response checks apply unchanged. The SDK still decides
//! where requests go: the endpoint and signing scope come from a request that
//! the configured SDK client builds and signs but does not send
//! ([`Endpoint::capture`]).
//!
//! Upload bodies stream from the file one pooled chunk at a time, as the SDK
//! sends them. With `s3-trailer-checksum=crc32`, a single-request upload also
//! computes its CRC32 while sending and sends it after the body in an
//! aws-chunked trailer, which the service checks; the file is still read only
//! once to send it. Multipart uploads send no trailer: S3 accepts a part
//! checksum only on an upload created with that algorithm.
//!
//! A response body must match its Content-Length: one that ends early or runs
//! long fails rather than look complete. Full-object checksums that the
//! service returns are validated as the SDK validates them.
use super::{cancel::Cancellation, outage::Outage, Header};
use aws_credential_types::{
    provider::{error::CredentialsError, ProvideCredentials, SharedCredentialsProvider},
    Credentials,
};
use aws_sdk_s3::{
    error::ErrorMetadata,
    operation::{
        get_object::{GetObjectError, GetObjectOutput},
        put_object::{PutObjectError, PutObjectOutput},
        upload_part::{UploadPartError, UploadPartOutput},
    },
    primitives::ByteStream,
};
use aws_smithy_runtime_api::{
    box_error::BoxError,
    client::{
        interceptors::{context::BeforeTransmitInterceptorContextRef, Intercept},
        orchestrator::HttpResponse,
        result::{ConnectorError, SdkError},
        runtime_components::RuntimeComponents,
    },
    http::StatusCode,
};
use aws_smithy_types::{body::SdkBody, config_bag::ConfigBag};
use bytes::Bytes;
use http::{header::HeaderName, HeaderMap, HeaderValue, Method};
use http_body::{Frame, SizeHint};
use std::{
    collections::HashMap,
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{ready, Context, Poll},
    time::{Duration, SystemTime},
};

/// The SDK client's connection deadline (`client::request_timeouts`), here
/// covering the TLS handshake as well. Nothing else has a deadline.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
/// The most of an error response kept to read its code and message.
const ERROR_BODY_LIMIT: usize = 64 << 10;
/// Credentials are refreshed when they expire within this.
const CREDENTIALS_MARGIN: Duration = Duration::from_secs(60);
/// The key of the request the SDK signs but does not send.
const PROBE_KEY: &str = "syq-direct-endpoint-probe";
/// Data bytes per aws-chunked chunk, as the SDK sends them.
const AWS_CHUNK: u64 = 64 << 10;

/// Object keys in request paths: everything but RFC 3986 unreserved
/// characters and `/` is escaped, as the SDK does for S3 keys and as SigV4's
/// single-encoded canonical path expects.
const KEY: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~')
    .remove(b'/');
/// Query values, such as an upload ID: as [`KEY`], escaping `/` too.
const QUERY: &percent_encoding::AsciiSet = &KEY.add(b'/');

type Connector = ConnectTimeout<
    hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector<Dns>>,
>;

/// How the direct data plane connects.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Settings {
    /// Offer HTTP/2: by ALPN over HTTPS, and with prior knowledge (h2c) over
    /// plain HTTP.
    pub http2: bool,
    /// Send a CRC32 trailer with each single-request upload.
    pub trailer: bool,
    /// Fixed socket buffer sizes, so that a test can tell what syq buffers
    /// from what the kernel does. `None` leaves them to the kernel.
    pub socket_buffer: Option<usize>,
}

pub(super) struct Client {
    http: hyper_util::client::legacy::Client<Connector, SdkBody>,
    /// Resolves the endpoint and signing scope; see [`Endpoint::capture`].
    sdk: aws_sdk_s3::Client,
    bucket: String,
    provider: SharedCredentialsProvider,
    credentials: Mutex<Option<Credentials>>,
    refreshing: tokio::sync::Mutex<()>,
    /// The endpoint, and the corrected region it was resolved with.
    endpoint: Mutex<Option<(Option<String>, Arc<Endpoint>)>>,
    resolving: tokio::sync::Mutex<()>,
    discovered: Option<super::client::DiscoveredRegion>,
    every: Vec<Header>,
    write: Vec<Header>,
    cancellation: Arc<Cancellation>,
    outage: Option<Arc<Outage>>,
    trailer: bool,
}

/// The parts of a PutObject or UploadPart request that syq sets.
pub(super) struct Put<'a> {
    pub key: &'a str,
    pub body: SdkBody,
    pub length: u64,
    pub content_md5: Option<String>,
    pub checksum_sha256: Option<String>,
    pub metadata: Option<HashMap<String, String>>,
    pub if_none_match: bool,
    /// The upload ID and part number of an UploadPart.
    pub part: Option<(&'a str, i32)>,
}

/// The parts of a GetObject request that syq sets.
pub(super) struct Get<'a> {
    pub key: &'a str,
    pub range: Option<String>,
    pub if_match: Option<String>,
    pub version_id: Option<String>,
}

impl Client {
    /// The direct data plane for a copy whose other requests `sdk` sends, or
    /// `None` unless the copy selected it.
    pub(super) async fn for_copy(
        args: &crate::cli::Args,
        options: &super::Options,
        sdk: &aws_sdk_s3::Client,
        delegated: bool,
        discovered: Option<super::client::DiscoveredRegion>,
        cancellation: Arc<Cancellation>,
        outage: Arc<Outage>,
    ) -> anyhow::Result<Option<Arc<Self>>> {
        let tuning = args.tuning_options.unwrap_or_default();
        if !tuning.direct_s3() {
            anyhow::ensure!(
                !tuning.has_direct_s3_controls(),
                "--performance-tuning s3-http2 and s3-trailer-checksum require s3-data-plane=direct"
            );
            return Ok(None);
        }
        anyhow::ensure!(
            !delegated,
            "--performance-tuning s3-data-plane=direct does not support copies that another machine authorizes"
        );
        anyhow::ensure!(
            !options.route.is_server_copy(),
            "--performance-tuning s3-data-plane=direct applies to uploads and downloads, not copies between buckets"
        );
        let provider = super::client::local_credentials(options)
            .await
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "--performance-tuning s3-data-plane=direct requires AWS credentials"
                )
            })?;
        use crate::transfer_tuning::{Switch, TrailerChecksum};
        let settings = Settings {
            http2: tuning.s3_http2 == Some(Switch::On),
            trailer: tuning.s3_trailer_checksum == Some(TrailerChecksum::Crc32),
            socket_buffer: None,
        };
        let plain = options
            .endpoint
            .as_deref()
            .and_then(|endpoint| url::Url::parse(endpoint).ok())
            .is_some_and(|url| url.scheme() == "http");
        Ok(Some(Arc::new(Self::new(
            sdk.clone(),
            &options.bucket,
            (options.headers.clone(), options.write_headers.clone()),
            provider,
            settings,
            plain,
            discovered,
            cancellation,
            Some(outage),
        )?)))
    }

    #[allow(clippy::too_many_arguments)]
    fn new(
        sdk: aws_sdk_s3::Client,
        bucket: &str,
        (every, write): (Vec<Header>, Vec<Header>),
        provider: SharedCredentialsProvider,
        settings: Settings,
        plain_http: bool,
        discovered: Option<super::client::DiscoveredRegion>,
        cancellation: Arc<Cancellation>,
        outage: Option<Arc<Outage>>,
    ) -> anyhow::Result<Self> {
        let mut tcp = hyper_util::client::legacy::connect::HttpConnector::new_with_resolver(Dns(
            super::dns::CoalescingDns::default(),
        ));
        tcp.set_nodelay(true);
        tcp.enforce_http(false);
        tcp.set_send_buffer_size(settings.socket_buffer);
        tcp.set_recv_buffer_size(settings.socket_buffer);
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots())
        .with_no_client_auth();
        tls.alpn_protocols = if settings.http2 {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        } else {
            vec![b"http/1.1".to_vec()]
        };
        let connector = ConnectTimeout(hyper_rustls::HttpsConnector::from((tcp, tls)));
        let mut builder =
            hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new());
        builder
            .pool_timer(hyper_util::rt::TokioTimer::new())
            .pool_idle_timeout(POOL_IDLE_TIMEOUT);
        if settings.http2 {
            // Large bodies need more than HTTP/2's 64 KiB default windows.
            builder.http2_adaptive_window(true);
            if plain_http {
                builder.http2_only(true);
            }
        }
        Ok(Self {
            http: builder.build(connector),
            sdk,
            bucket: bucket.to_owned(),
            provider,
            credentials: Mutex::new(None),
            refreshing: tokio::sync::Mutex::new(()),
            endpoint: Mutex::new(None),
            resolving: tokio::sync::Mutex::new(()),
            discovered,
            every,
            write,
            cancellation,
            outage,
            trailer: settings.trailer,
        })
    }

    pub(super) async fn put_object(
        &self,
        put: Put<'_>,
    ) -> Result<PutObjectOutput, SdkError<PutObjectError, HttpResponse>> {
        debug_assert!(put.part.is_none());
        let headers = self.put(put).await?;
        Ok(PutObjectOutput::builder()
            .set_e_tag(text(&headers, "etag"))
            .set_version_id(text(&headers, "x-amz-version-id"))
            .set_checksum_crc32(text(&headers, "x-amz-checksum-crc32"))
            .set_checksum_sha256(text(&headers, "x-amz-checksum-sha256"))
            .build())
    }

    pub(super) async fn upload_part(
        &self,
        put: Put<'_>,
    ) -> Result<UploadPartOutput, SdkError<UploadPartError, HttpResponse>> {
        debug_assert!(put.part.is_some());
        let headers = self.put(put).await?;
        Ok(UploadPartOutput::builder()
            .set_e_tag(text(&headers, "etag"))
            .set_checksum_sha256(text(&headers, "x-amz-checksum-sha256"))
            .build())
    }

    async fn put<E: OperationError>(
        &self,
        put: Put<'_>,
    ) -> Result<HeaderMap, SdkError<E, HttpResponse>> {
        let query = match put.part {
            Some((upload_id, number)) => format!(
                "partNumber={number}&uploadId={}",
                percent_encoding::utf8_percent_encode(upload_id, QUERY)
            ),
            None => String::new(),
        };
        let mut headers = HeaderMap::new();
        let mut set = |name: &str, value: &str| -> Result<(), BoxError> {
            headers.insert(
                HeaderName::from_bytes(name.as_bytes())?,
                HeaderValue::from_str(value)?,
            );
            Ok(())
        };
        // A trailer is only for a whole object; see the module documentation.
        let trailer = self.trailer && put.part.is_none();
        let built = (|| {
            let (body, payload) = if trailer {
                let body = Chunked::new(put.body, put.length);
                set("content-length", &body.encoded.to_string())?;
                set("content-encoding", "aws-chunked")?;
                set("x-amz-decoded-content-length", &put.length.to_string())?;
                set("x-amz-trailer", body.header_name())?;
                set("x-amz-sdk-checksum-algorithm", "CRC32")?;
                (
                    SdkBody::from_body_1_x(body),
                    Payload::StreamingUnsignedTrailer,
                )
            } else {
                set("content-length", &put.length.to_string())?;
                // A single PUT's SHA-256 checksum also serves as its signed
                // payload hash, as `client::Headers` arranges for the SDK.
                let payload = super::checksum::single_put_payload(
                    "PUT",
                    put.part.is_some(),
                    put.checksum_sha256.as_deref(),
                )?
                .map_or(Payload::Unsigned, Payload::Sha256);
                (put.body, payload)
            };
            if let Some(md5) = &put.content_md5 {
                set("content-md5", md5)?;
            }
            if let Some(checksum) = &put.checksum_sha256 {
                set("x-amz-checksum-sha256", checksum)?;
            }
            if put.if_none_match {
                set("if-none-match", "*")?;
            }
            for (name, value) in put.metadata.iter().flatten() {
                set(&format!("x-amz-meta-{name}"), value)?;
            }
            Ok::<_, BoxError>((body, payload))
        })();
        let (body, payload) = built.map_err(SdkError::construction_failure)?;
        let (response, stop) = self
            .send(Method::PUT, put.key, &query, headers, body, payload)
            .await
            .map_err(Failed::into_sdk)?;
        let (parts, body) = response.into_parts();
        if !parts.status.is_success() {
            return Err(service_error(parts, body, stop).await);
        }
        // Read the empty body to its end so that the connection is reused.
        let body = super::cancel::guard_body(SdkBody::from_body_1_x(body), stop);
        if let Err(error) = http_body_util::BodyExt::collect(body).await {
            return Err(SdkError::response_error(
                error,
                raw_response(&parts, Bytes::new()),
            ));
        }
        Ok(parts.headers)
    }

    pub(super) async fn get_object(
        &self,
        get: Get<'_>,
    ) -> Result<GetObjectOutput, SdkError<GetObjectError, HttpResponse>> {
        let mut headers = HeaderMap::new();
        let built = (|| {
            // Ask for full-object checksums to validate, as the SDK does.
            headers.insert("x-amz-checksum-mode", HeaderValue::from_static("ENABLED"));
            for (name, value) in [("range", &get.range), ("if-match", &get.if_match)] {
                if let Some(value) = value {
                    headers.insert(name, HeaderValue::from_str(value)?);
                }
            }
            Ok::<_, BoxError>(match &get.version_id {
                Some(version) => format!(
                    "versionId={}",
                    percent_encoding::utf8_percent_encode(version, QUERY)
                ),
                None => String::new(),
            })
        })();
        let query = built.map_err(SdkError::construction_failure)?;
        let (response, stop) = self
            .send(
                Method::GET,
                get.key,
                &query,
                headers,
                SdkBody::empty(),
                Payload::Empty,
            )
            .await
            .map_err(Failed::into_sdk)?;
        let (parts, body) = response.into_parts();
        if !parts.status.is_success() {
            return Err(service_error(parts, body, stop).await);
        }
        get_output(&parts, body, stop)
            .map_err(|error| SdkError::response_error(error, raw_response(&parts, Bytes::new())))
    }

    /// Credentials, from the cache while they stay valid.
    async fn credentials(&self) -> Result<Credentials, CredentialsError> {
        let fresh = || {
            let credentials = self.credentials.lock().unwrap().clone()?;
            credentials
                .expiry()
                .is_none_or(|expiry| expiry > SystemTime::now() + CREDENTIALS_MARGIN)
                .then_some(credentials)
        };
        if let Some(credentials) = fresh() {
            return Ok(credentials);
        }
        let _refreshing = self.refreshing.lock().await;
        if let Some(credentials) = fresh() {
            return Ok(credentials);
        }
        let credentials = self.provider.provide_credentials().await?;
        *self.credentials.lock().unwrap() = Some(credentials.clone());
        Ok(credentials)
    }

    /// The endpoint for the bucket's current region.
    async fn endpoint(&self) -> Result<Arc<Endpoint>, BoxError> {
        let region = || self.discovered.as_ref().and_then(|d| d.get().cloned());
        let cached = |region: &Option<String>| {
            self.endpoint
                .lock()
                .unwrap()
                .as_ref()
                .filter(|(resolved, _)| resolved == region)
                .map(|(_, endpoint)| endpoint.clone())
        };
        if let Some(endpoint) = cached(&region()) {
            return Ok(endpoint);
        }
        let _resolving = self.resolving.lock().await;
        let current = region();
        if let Some(endpoint) = cached(&current) {
            return Ok(endpoint);
        }
        let endpoint = Arc::new(Endpoint::capture(&self.sdk, &self.bucket).await?);
        *self.endpoint.lock().unwrap() = Some((current, endpoint.clone()));
        Ok(endpoint)
    }

    async fn send(
        &self,
        method: Method,
        key: &str,
        query: &str,
        mut headers: HeaderMap,
        body: SdkBody,
        payload: Payload,
    ) -> Result<(http::Response<hyper::body::Incoming>, super::cancel::Stop), Failed> {
        let credentials = self
            .credentials()
            .await
            .map_err(|e| Failed::Dispatch(ConnectorError::other(Box::new(e), None)))?;
        let endpoint = self.endpoint().await.map_err(Failed::Construction)?;
        let query_names = url::form_urlencoded::parse(query.as_bytes())
            .map(|(name, _)| name.into_owned())
            .collect::<Vec<_>>();
        for Header(name, value) in super::applicable_headers(
            &self.every,
            &self.write,
            method.as_str(),
            query_names.iter().map(String::as_str),
        ) {
            headers.insert(
                HeaderName::from_bytes(name.as_bytes())
                    .map_err(|e| Failed::Construction(e.into()))?,
                HeaderValue::from_str(value).map_err(|e| Failed::Construction(e.into()))?,
            );
        }
        let mut request =
            request(&endpoint, method, key, query, headers, body).map_err(Failed::Construction)?;
        sign(&credentials, &endpoint, &mut request, payload).map_err(Failed::Construction)?;
        let mut stop = self.cancellation.stop();
        let response = tokio::select! {
            biased;
            _ = &mut stop => {
                return Err(Failed::Dispatch(ConnectorError::other(
                    super::cancel::interrupted().into(),
                    None,
                )))
            }
            response = self.http.request(request) => response.map_err(|e| Failed::Dispatch(transport_error(e)))?,
        };
        if let Some(outage) = &self.outage {
            // As `client::ObserveOutage` counts every SDK response.
            if matches!(response.status().as_u16(), 429 | 503) {
                outage.throttled();
            }
        }
        Ok((response, stop))
    }
}

/// The request for `key` under `endpoint`, unsigned.
fn request(
    endpoint: &Endpoint,
    method: Method,
    key: &str,
    query: &str,
    headers: HeaderMap,
    body: SdkBody,
) -> Result<http::Request<SdkBody>, BoxError> {
    let mut uri = format!(
        "{}/{}",
        endpoint.base,
        percent_encoding::utf8_percent_encode(key, KEY)
    );
    if !query.is_empty() {
        uri.push('?');
        uri.push_str(query);
    }
    let mut request = http::Request::builder()
        .method(method)
        .uri(uri)
        .body(body)?;
    *request.headers_mut() = headers;
    Ok(request)
}

/// What a request's signature says about its body.
enum Payload {
    /// The body is not hashed; HTTPS, or a Content-MD5 the signature covers,
    /// protects it.
    Unsigned,
    /// The body is empty.
    Empty,
    /// The body's SHA-256, in hex.
    Sha256(String),
    /// An aws-chunked body whose checksum follows it in a trailer.
    StreamingUnsignedTrailer,
}

/// Sign `request` with SigV4 as the SDK signs S3 requests: the path as sent,
/// without normalization, and the payload hash in `x-amz-content-sha256`.
/// Temporary credentials add a signed `x-amz-security-token`.
fn sign(
    credentials: &Credentials,
    endpoint: &Endpoint,
    request: &mut http::Request<SdkBody>,
    payload: Payload,
) -> Result<(), BoxError> {
    use aws_sigv4::http_request::{
        sign, PayloadChecksumKind, PercentEncodingMode, SignableBody, SignableRequest,
        SigningSettings, UriPathNormalizationMode,
    };
    let mut settings = SigningSettings::default();
    settings.percent_encoding_mode = PercentEncodingMode::Single;
    settings.uri_path_normalization_mode = UriPathNormalizationMode::Disabled;
    settings.payload_checksum_kind = PayloadChecksumKind::XAmzSha256;
    let identity = credentials.clone().into();
    let params = aws_sigv4::sign::v4::SigningParams::builder()
        .identity(&identity)
        .region(&endpoint.region)
        .name(&endpoint.service)
        .time(SystemTime::now())
        .settings(settings)
        .build()?
        .into();
    let body = match &payload {
        Payload::Unsigned => SignableBody::UnsignedPayload,
        Payload::Empty => SignableBody::Bytes(&[]),
        Payload::Sha256(hash) => SignableBody::Precomputed(hash.clone()),
        Payload::StreamingUnsignedTrailer => SignableBody::StreamingUnsignedPayloadTrailer,
    };
    let uri = request.uri().to_string();
    let headers = request
        .headers()
        .iter()
        .map(|(name, value)| Ok((name.as_str(), value.to_str()?)))
        .collect::<Result<Vec<_>, http::header::ToStrError>>()?;
    let signable =
        SignableRequest::new(request.method().as_str(), &uri, headers.into_iter(), body)?;
    let (instructions, _) = sign(signable, &params)?.into_parts();
    instructions.apply_to_request_http1x(request);
    Ok(())
}

/// Where the SDK sends this bucket's object requests, and how it signs them.
#[derive(Debug, PartialEq, Eq)]
struct Endpoint {
    /// Everything before the object key: `https://bucket.host` for virtual
    /// hosted-style requests, `https://host/bucket` for path-style ones.
    base: String,
    region: String,
    service: String,
}

impl Endpoint {
    /// Have `sdk` build and sign a GetObject request, which it does not send,
    /// and read the endpoint and signing scope from it. This keeps every
    /// endpoint rule the SDK applies, such as FIPS or dual-stack endpoints,
    /// path-style requests to a custom endpoint, and a region corrected after
    /// a redirect.
    async fn capture(sdk: &aws_sdk_s3::Client, bucket: &str) -> Result<Self, BoxError> {
        let (uri, headers) = signed_probe(sdk, bucket, PROBE_KEY).await?;
        Self::parse(&uri, &headers)
    }

    fn parse(uri: &str, headers: &[(String, String)]) -> Result<Self, BoxError> {
        let header = |name: &str| {
            headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        };
        if header("x-amz-s3session-token").is_some() {
            return Err("s3-data-plane=direct does not support S3 directory buckets".into());
        }
        let path = uri.split_once('?').map_or(uri, |(path, _)| path);
        let base = path
            .strip_suffix(PROBE_KEY)
            .and_then(|base| base.strip_suffix('/'))
            .ok_or_else(|| format!("unexpected S3 request URI {uri}"))?;
        let unsupported =
            || -> BoxError { "s3-data-plane=direct supports only SigV4-signed S3 requests".into() };
        let credential = header("authorization")
            .and_then(|value| value.strip_prefix("AWS4-HMAC-SHA256 "))
            .and_then(|fields| {
                fields
                    .split(',')
                    .find_map(|field| field.trim().strip_prefix("Credential="))
            })
            .ok_or_else(unsupported)?;
        let mut scope = credential.rsplit('/');
        let (Some("aws4_request"), Some(service), Some(region)) =
            (scope.next(), scope.next(), scope.next())
        else {
            return Err(unsupported());
        };
        Ok(Self {
            base: base.to_owned(),
            region: region.to_owned(),
            service: service.to_owned(),
        })
    }
}

/// The URI and headers of a GetObject request for `key` that `sdk` builds and
/// signs, and does not send.
async fn signed_probe(
    sdk: &aws_sdk_s3::Client,
    bucket: &str,
    key: &str,
) -> Result<Signed, BoxError> {
    let captured = Arc::new(Mutex::new(None));
    let result = sdk
        .get_object()
        .bucket(bucket)
        .key(key)
        .customize()
        // Its failure is not a request that the outage stop counts.
        .config_override(super::client::without_sdk_retries())
        .interceptor(Capture(captured.clone()))
        .send()
        .await;
    let captured = captured.lock().unwrap().take();
    captured.ok_or_else(|| {
        let reason = match result {
            Err(error) => aws_smithy_types::error::display::DisplayErrorContext(&error).to_string(),
            Ok(_) => "the probe request was sent".into(),
        };
        format!("could not resolve the S3 endpoint: {reason}").into()
    })
}

/// Records the signed request and stops it before it is sent.
#[derive(Debug)]
struct Capture(Arc<Mutex<Option<Signed>>>);
/// A signed request's URI and headers.
type Signed = (String, Vec<(String, String)>);
impl Intercept for Capture {
    fn name(&self) -> &'static str {
        "SyqDirectEndpoint"
    }
    fn read_before_transmit(
        &self,
        context: &BeforeTransmitInterceptorContextRef<'_>,
        _: &RuntimeComponents,
        _: &mut ConfigBag,
    ) -> Result<(), BoxError> {
        let request = context.request();
        let headers = request
            .headers()
            .iter()
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect();
        *self.0.lock().unwrap() = Some((request.uri().to_owned(), headers));
        Err("endpoint captured; the request is not sent".into())
    }
}

/// A request that failed before any response.
enum Failed {
    Construction(BoxError),
    Dispatch(ConnectorError),
}
impl Failed {
    fn into_sdk<E>(self) -> SdkError<E, HttpResponse> {
        match self {
            Self::Construction(error) => SdkError::construction_failure(error),
            Self::Dispatch(error) => SdkError::dispatch_failure(error),
        }
    }
}

/// A transport failure, keeping its causes: a body error marked
/// [`super::retry::Permanent`] stays visible to the retry loops.
fn transport_error(error: hyper_util::client::legacy::Error) -> ConnectorError {
    let timed_out =
        std::iter::successors(Some(&error as &(dyn std::error::Error + 'static)), |e| {
            e.source()
        })
        .any(|e| e.is::<ConnectTimedOut>());
    if timed_out {
        ConnectorError::timeout(error.into())
    } else {
        ConnectorError::io(error.into())
    }
}

/// The SDK operation errors that a direct request can return.
trait OperationError {
    fn generic(metadata: ErrorMetadata) -> Self;
}
impl OperationError for PutObjectError {
    fn generic(metadata: ErrorMetadata) -> Self {
        Self::generic(metadata)
    }
}
impl OperationError for UploadPartError {
    fn generic(metadata: ErrorMetadata) -> Self {
        Self::generic(metadata)
    }
}
impl OperationError for GetObjectError {
    fn generic(metadata: ErrorMetadata) -> Self {
        Self::generic(metadata)
    }
}

/// The SDK error for an error response: its status and headers, such as
/// `Retry-After` and `x-amz-bucket-region`, and the code and message of its
/// XML body.
async fn service_error<E: OperationError>(
    parts: http::response::Parts,
    body: hyper::body::Incoming,
    stop: super::cancel::Stop,
) -> SdkError<E, HttpResponse> {
    let mut body = super::cancel::guard_body(SdkBody::from_body_1_x(body), stop);
    let mut bytes = Vec::new();
    // A body that cannot be read leaves the status to classify the error.
    while bytes.len() < ERROR_BODY_LIMIT {
        match http_body_util::BodyExt::frame(&mut body).await {
            Some(Ok(frame)) => {
                if let Some(data) = frame.data_ref() {
                    bytes.extend_from_slice(data);
                }
            }
            Some(Err(_)) | None => break,
        }
    }
    let (code, message) = error_fields(&bytes);
    let mut metadata = ErrorMetadata::builder();
    if let Some(code) = code {
        metadata = metadata.code(code);
    }
    if let Some(message) = message {
        metadata = metadata.message(message);
    }
    SdkError::service_error(
        E::generic(metadata.build()),
        raw_response(&parts, bytes.into()),
    )
}

fn error_fields(body: &[u8]) -> (Option<String>, Option<String>) {
    use aws_smithy_xml::decode::{try_data, Document};
    let Ok(xml) = std::str::from_utf8(body) else {
        return (None, None);
    };
    let mut document = Document::new(xml);
    let Ok(mut root) = document.root_element() else {
        return (None, None);
    };
    if !root.start_el().matches("Error") {
        return (None, None);
    }
    let (mut code, mut message) = (None, None);
    while let Some(mut field) = root.next_tag() {
        let value = match field.start_el().local() {
            "Code" => &mut code,
            "Message" => &mut message,
            _ => continue,
        };
        *value = try_data(&mut field).ok().map(|v| v.trim().to_owned());
    }
    (code, message)
}

fn raw_response(parts: &http::response::Parts, body: Bytes) -> HttpResponse {
    let mut response = HttpResponse::new(
        StatusCode::try_from(parts.status.as_u16()).expect("hyper accepted the status"),
        SdkBody::from(body),
    );
    for (name, value) in &parts.headers {
        if let Ok(value) = value.to_str() {
            response
                .headers_mut()
                .append(name.as_str().to_owned(), value.to_owned());
        }
    }
    response
}

fn text(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

/// The GetObject output for a successful response, with a body that fails
/// unless it matches its Content-Length and any full-object checksum.
fn get_output(
    parts: &http::response::Parts,
    body: hyper::body::Incoming,
    stop: super::cancel::Stop,
) -> Result<GetObjectOutput, BoxError> {
    let headers = &parts.headers;
    let length = text(headers, "content-length")
        .map(|value| value.parse::<u64>())
        .transpose()?;
    let mut body = SdkBody::from_body_1_x(body);
    if let Some(length) = length {
        body = SdkBody::from_body_1_x(Exact {
            body,
            remaining: length,
        });
    }
    if let Some((algorithm, expected)) = response_checksum(headers) {
        body = SdkBody::from_body_1_x(aws_smithy_checksums::body::validate::ChecksumBody::new(
            body,
            algorithm.into_impl(),
            expected,
        ));
    }
    let metadata = headers
        .iter()
        .filter_map(|(name, value)| {
            Some((
                name.as_str().strip_prefix("x-amz-meta-")?.to_owned(),
                value.to_str().ok()?.to_owned(),
            ))
        })
        .collect::<HashMap<_, _>>();
    let last_modified = text(headers, "last-modified")
        .map(|value| {
            aws_smithy_types::DateTime::from_str(
                &value,
                aws_smithy_types::date_time::Format::HttpDate,
            )
        })
        .transpose()?;
    Ok(GetObjectOutput::builder()
        .body(ByteStream::new(super::cancel::guard_body(body, stop)))
        .set_content_length(length.map(|n| n as i64))
        .set_content_range(text(headers, "content-range"))
        .set_content_type(text(headers, "content-type"))
        .set_e_tag(text(headers, "etag"))
        .set_version_id(text(headers, "x-amz-version-id"))
        .set_last_modified(last_modified)
        .set_metadata((!metadata.is_empty()).then_some(metadata))
        .build())
}

/// The full-object checksum to validate a GetObject body against, chosen as
/// the SDK chooses it. A multipart object's checksum of part checksums
/// (`…-N`) cannot be validated from the body and is skipped, as there.
fn response_checksum(
    headers: &HeaderMap,
) -> Option<(aws_smithy_checksums::ChecksumAlgorithm, Bytes)> {
    use base64::Engine as _;
    for name in aws_smithy_checksums::http::CHECKSUM_ALGORITHMS_IN_PRIORITY_ORDER {
        let algorithm: aws_smithy_checksums::ChecksumAlgorithm = name.parse().ok()?;
        let Some(value) = text(headers, algorithm.into_impl().header_name()) else {
            continue;
        };
        if part_level(&value) {
            return None;
        }
        return base64::engine::general_purpose::STANDARD
            .decode(value)
            .ok()
            .map(|expected| (algorithm, expected.into()));
    }
    None
}

fn part_level(checksum: &str) -> bool {
    checksum
        .rsplit_once('-')
        .is_some_and(|(_, parts)| !parts.is_empty() && parts.bytes().all(|b| b.is_ascii_digit()))
}

/// A response body that must deliver exactly its Content-Length.
struct Exact {
    body: SdkBody,
    remaining: u64,
}
impl http_body::Body for Exact {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = &mut *self;
        match ready!(Pin::new(&mut this.body).poll_frame(cx)) {
            Some(Ok(frame)) => {
                let n = frame.data_ref().map_or(0, |data| data.len() as u64);
                if n > this.remaining {
                    return Poll::Ready(Some(Err(
                        "S3 response body exceeded its Content-Length".into()
                    )));
                }
                this.remaining -= n;
                Poll::Ready(Some(Ok(frame)))
            }
            None if this.remaining > 0 => {
                let missing = std::mem::take(&mut this.remaining);
                Poll::Ready(Some(Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    format!("S3 response body ended {missing} bytes short of its Content-Length"),
                )))))
            }
            other => Poll::Ready(other),
        }
    }
    fn is_end_stream(&self) -> bool {
        self.remaining == 0 && self.body.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.remaining)
    }
}

/// An upload body in aws-chunked encoding with a CRC32 trailer, computed as
/// the bytes pass. The data is not copied: each chunk's size line and closing
/// CRLF are frames of their own around the body's bytes.
struct Chunked {
    body: SdkBody,
    checksum: Option<Box<dyn aws_smithy_checksums::http::HttpChecksum>>,
    /// Data bytes not yet sent.
    remaining: u64,
    /// Data bytes left in the open chunk, if one is open.
    chunk: Option<u64>,
    /// Bytes of the body read past the open chunk's end.
    carry: Option<Bytes>,
    /// Encoded bytes not yet sent.
    encoded: u64,
}
impl Chunked {
    fn new(body: SdkBody, length: u64) -> Self {
        let checksum = aws_smithy_checksums::ChecksumAlgorithm::Crc32.into_impl();
        let encoded = encoded_length(
            length,
            aws_smithy_checksums::http::HttpChecksum::size(&*checksum),
        );
        Self {
            body,
            checksum: Some(checksum),
            remaining: length,
            chunk: None,
            carry: None,
            encoded,
        }
    }
    fn header_name(&self) -> &'static str {
        self.checksum
            .as_ref()
            .expect("before the trailer")
            .header_name()
    }
    fn emit(&mut self, bytes: Bytes) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.encoded = self.encoded.saturating_sub(bytes.len() as u64);
        Poll::Ready(Some(Ok(Frame::data(bytes))))
    }
}

/// The aws-chunked length of `length` data bytes in [`AWS_CHUNK`] chunks,
/// with one trailer of `trailer` bytes (`name:value`).
fn encoded_length(length: u64, trailer: u64) -> u64 {
    let chunk = |n: u64| format!("{n:X}").len() as u64 + 2 + n + 2;
    let rest = length % AWS_CHUNK;
    (length / AWS_CHUNK) * chunk(AWS_CHUNK)
        + if rest > 0 { chunk(rest) } else { 0 }
        // "0\r\n", the trailer and its CRLF, then the final CRLF.
        + 3
        + trailer
        + 2
        + 2
}

impl http_body::Body for Chunked {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = &mut *self;
        loop {
            let Some(checksum) = this.checksum.as_mut() else {
                return Poll::Ready(None);
            };
            match this.chunk {
                Some(0) => {
                    this.chunk = None;
                    return this.emit(Bytes::from_static(b"\r\n"));
                }
                None if this.remaining > 0 => {
                    let n = this.remaining.min(AWS_CHUNK);
                    this.chunk = Some(n);
                    return this.emit(format!("{n:X}\r\n").into());
                }
                None => {
                    // Nothing may follow the declared length.
                    if this.carry.take().is_some_and(|extra| !extra.is_empty()) {
                        return Poll::Ready(Some(Err(longer())));
                    }
                    match ready!(Pin::new(&mut this.body).poll_frame(cx)) {
                        Some(Ok(frame)) if frame.data_ref().is_some_and(|d| !d.is_empty()) => {
                            return Poll::Ready(Some(Err(longer())));
                        }
                        Some(Ok(_)) => continue,
                        Some(Err(error)) => return Poll::Ready(Some(Err(error))),
                        None => {}
                    }
                    let checksum = this.checksum.take().expect("checked above");
                    let name = checksum.header_name();
                    let value = checksum.header_value();
                    let mut trailer = format!("0\r\n{name}:").into_bytes();
                    trailer.extend_from_slice(value.as_bytes());
                    trailer.extend_from_slice(b"\r\n\r\n");
                    return this.emit(trailer.into());
                }
                Some(left) => {
                    let mut data = match this.carry.take() {
                        Some(data) => data,
                        None => match ready!(Pin::new(&mut this.body).poll_frame(cx)) {
                            Some(Ok(frame)) => match frame.into_data() {
                                Ok(data) => data,
                                Err(_) => continue,
                            },
                            Some(Err(error)) => return Poll::Ready(Some(Err(error))),
                            None => {
                                return Poll::Ready(Some(Err(
                                    "upload body ended before its length".into(),
                                )))
                            }
                        },
                    };
                    let n = (data.len() as u64).min(left) as usize;
                    let piece = data.split_to(n);
                    if !data.is_empty() {
                        this.carry = Some(data);
                    }
                    if piece.is_empty() {
                        continue;
                    }
                    checksum.update(&piece);
                    this.chunk = Some(left - n as u64);
                    this.remaining -= n as u64;
                    return this.emit(piece);
                }
            }
        }
    }
    fn is_end_stream(&self) -> bool {
        self.checksum.is_none()
    }
    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.encoded)
    }
}

fn longer() -> BoxError {
    "upload body exceeded its length".into()
}

/// The system's trusted CA certificates, as the SDK's client loads them.
fn roots() -> rustls::RootCertStore {
    static ROOTS: std::sync::LazyLock<rustls::RootCertStore> = std::sync::LazyLock::new(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        roots
    });
    ROOTS.clone()
}

/// The copy's shared DNS lookups (`dns::CoalescingDns`), for hyper.
#[derive(Clone)]
struct Dns(super::dns::CoalescingDns);
impl tower_service::Service<hyper_util::client::legacy::connect::dns::Name> for Dns {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, BoxError>> + Send>>;
    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        Poll::Ready(Ok(()))
    }
    fn call(&mut self, name: hyper_util::client::legacy::connect::dns::Name) -> Self::Future {
        use aws_smithy_runtime_api::client::dns::ResolveDns as _;
        let dns = self.0.clone();
        Box::pin(async move {
            let addresses = dns.resolve_dns(name.as_str()).await?;
            Ok(addresses
                .into_iter()
                .map(|ip| SocketAddr::new(ip, 0))
                .collect::<Vec<_>>()
                .into_iter())
        })
    }
}

#[derive(Debug)]
struct ConnectTimedOut;
impl std::fmt::Display for ConnectTimedOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "no S3 connection within {} seconds",
            CONNECT_TIMEOUT.as_secs()
        )
    }
}
impl std::error::Error for ConnectTimedOut {}

/// Bounds connecting, including the TLS handshake, by [`CONNECT_TIMEOUT`].
#[derive(Clone)]
struct ConnectTimeout<C>(C);
impl<C> tower_service::Service<http::Uri> for ConnectTimeout<C>
where
    C: tower_service::Service<http::Uri>,
    C::Error: Into<BoxError>,
    C::Future: Send + 'static,
{
    type Response = C::Response;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<C::Response, BoxError>> + Send>>;
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        self.0.poll_ready(cx).map_err(Into::into)
    }
    fn call(&mut self, uri: http::Uri) -> Self::Future {
        let connecting = self.0.call(uri);
        Box::pin(async move {
            match tokio::time::timeout(CONNECT_TIMEOUT, connecting).await {
                Ok(result) => result.map_err(Into::into),
                Err(_) => Err(ConnectTimedOut.into()),
            }
        })
    }
}

#[cfg(test)]
mod tests;
