mod redaction;

use super::*;
use crate::s3::retry::Permanent;
use aws_smithy_runtime_api::client::{
    http::{
        http_client_fn, HttpClient, HttpConnector, HttpConnectorFuture, SharedHttpClient,
        SharedHttpConnector,
    },
    orchestrator::HttpRequest,
    result::ConnectorError,
};

tokio::task_local! {
    // One DeleteObject operation, including the SDK's retries. The signer
    // counts signatures against --max-delete, even for the same object.
    static DELETION: std::sync::OnceLock<(Unsigned, String)>;
}

pub(in crate::s3) async fn deleting<T>(send: impl std::future::Future<Output = T>) -> T {
    DELETION.scope(Default::default(), send).await
}

pub(super) async fn sign(
    authorization: Arc<Authorization>,
    request: Unsigned,
) -> Result<String, ConnectorError> {
    let deletion = authorization.pair.is_some()
        && request.method == "DELETE"
        && !request.query.contains_key("uploadId");
    if deletion {
        authorization.check_expiry().map_err(Permanent::connector)?;
        if let Ok(Some(url)) = DELETION.try_with(|saved| {
            saved
                .get()
                .filter(|(signed, _)| *signed == request)
                .map(|(_, url)| url.clone())
        }) {
            return Ok(url);
        }
    }
    let ahead = authorization.ahead.lock().unwrap().get(&request).cloned();
    if let Some(url) = ahead {
        authorization.check_expiry().map_err(Permanent::connector)?;
        return Ok(url);
    }
    let remember = deletion.then(|| request.clone());
    let url = if let Some((relay, source)) = &authorization.pair {
        authorization.check_expiry().map_err(Permanent::connector)?;
        // The other machine may take its time.
        let _waits = crate::s3::stall::waits_on_purpose();
        relay
            .sign(*source, request)
            .await
            .map_err(Permanent::connector)?
    } else {
        tokio::task::spawn_blocking(move || authorization.signed(request))
            .await
            .map_err(|_| failure("storage authorization task failed"))?
            .map_err(Permanent::connector)?
    };
    if let Some(request) = remember {
        let _ = DELETION.try_with(|saved| {
            saved.get_or_init(|| (request, url.clone()));
        });
    }
    Ok(url)
}

#[derive(Debug)]
struct Connector {
    inner: SharedHttpConnector,
    authorization: Arc<Authorization>,
}
impl HttpConnector for Connector {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let inner = self.inner.clone();
        let authorization = self.authorization.clone();
        let authorization_for_answer = self.authorization.clone();
        // Every failure before the request is sent is local: the request does
        // not fit the authorization, or the authorization has expired or was
        // refused. Sending it again cannot succeed.
        HttpConnectorFuture::new(async move {
            let mut request = request.try_into_http1x().map_err(Permanent::connector)?;
            // The SDK serializes tag XML and adds CRC32 only during send.
            // Use the existing late Content-MD5 capability, so prepared tag
            // writes can still run after the authorizer disconnects. Unlike an
            // x-amz-* checksum, this header need not enter the signed header set.
            if request.method() == "PUT"
                && request.uri().query().is_some_and(|query| {
                    url::form_urlencoded::parse(query.as_bytes()).any(|(name, _)| name == "tagging")
                })
            {
                let body = request
                    .body()
                    .bytes()
                    .ok_or_else(|| failure("tag request body is not buffered"))?;
                let md5 = crate::s3::checksum::Algorithm::Md5.digest(body).unwrap();
                request.headers_mut().remove("x-amz-checksum-crc32");
                request
                    .headers_mut()
                    .insert("content-md5", http::HeaderValue::from_str(&md5).unwrap());
            }
            let unsigned = describe(&mut request, &authorization).map_err(Permanent::connector)?;
            let payload = unsigned.payload_sha256().map_err(Permanent::connector)?;
            let google = crate::s3::is_google(&authorization.configuration.endpoint)
                && crate::s3::google::needs_own_form(&unsigned);
            let signing = tokio::time::Instant::now();
            let signed = sign(authorization, unsigned).await?;
            let signing = SigningWait(signing.elapsed());
            *request.uri_mut() = signed
                .parse()
                .map_err(|_| failure("invalid authorized storage URL"))?;
            request.headers_mut().remove("authorization");
            request.headers_mut().remove("x-amz-security-token");
            request.headers_mut().remove("x-amz-date");
            request.headers_mut().remove("host");
            request.headers_mut().insert(
                "x-amz-content-sha256",
                http::HeaderValue::from_str(payload.as_deref().unwrap_or("UNSIGNED-PAYLOAD"))
                    .map_err(|_| failure("invalid storage payload checksum"))?,
            );
            let mut request = HttpRequest::try_from(request)
                .map_err(|_| failure("invalid authorized storage request"))?;
            if google {
                crate::s3::google::send_to_link(&mut request).map_err(Permanent::connector)?;
            }
            let mut response = inner
                .call(request)
                .await
                .inspect(|_| authorization_for_answer.record_answer(true))
                .inspect_err(|_| authorization_for_answer.record_answer(false))
                .map_err(redaction::connector_error)?;
            response.add_extension(signing);
            Ok(response)
        })
    }
}

/// How long a storage request waited for its signature before it was sent.
/// Latency measured around the request leaves this out: it describes the
/// authorizing machine, not the storage service.
#[derive(Clone, Copy, Debug)]
pub(in crate::s3) struct SigningWait(pub Duration);
fn failure(message: &'static str) -> ConnectorError {
    Permanent::connector(anyhow::anyhow!(message))
}

pub(in crate::s3) fn http_client(
    client: impl HttpClient + 'static,
    authorization: Arc<Authorization>,
) -> SharedHttpClient {
    http_client_fn(move |settings, components| {
        SharedHttpConnector::new(Connector {
            inner: client.http_connector(settings, components),
            authorization: authorization.clone(),
        })
    })
}

pub(super) fn describe<B>(
    request: &mut http::Request<B>,
    authorization: &Authorization,
) -> Result<Unsigned> {
    let url = url::Url::parse(&request.uri().to_string()).context("invalid storage request URL")?;
    let endpoint = url::Url::parse(&authorization.configuration.endpoint)?;
    anyhow::ensure!(
        url.scheme() == endpoint.scheme()
            && url.host_str() == endpoint.host_str()
            && url.port_or_known_default() == endpoint.port_or_known_default(),
        "storage request endpoint differs from authorization"
    );
    let prefix = format!("{}/", endpoint.path().trim_end_matches('/'));
    let resource = request
        .uri()
        .path()
        .strip_prefix(&prefix)
        .context("storage request path differs from authorization")?;
    let (bucket, key) = resource.split_once('/').unwrap_or((resource, ""));
    let key = percent_encoding::percent_decode_str(key)
        .decode_utf8()
        .context("storage key is not UTF-8")?;
    let mut result =
        Unsigned::new(request.method().as_str(), &key).bucket(bucket, &authorization.bucket);
    for (name, value) in url.query_pairs() {
        if name == "x-id" {
            continue;
        }
        anyhow::ensure!(
            result
                .query
                .insert(name.into_owned(), value.into_owned())
                .is_none(),
            "duplicate storage query field"
        );
    }
    // The engine supplies explicit integrity checks. These optional SDK hints
    // must not cause the signature to depend on an SDK-generated header.
    request.headers_mut().remove("x-amz-sdk-checksum-algorithm");
    request.headers_mut().remove("x-amz-checksum-mode");
    request.headers_mut().remove("x-amz-user-agent");
    for (name, value) in request.headers() {
        if signed_header(name.as_str(), request.method().as_str())
            && !(name == "content-length" && request.headers().contains_key("x-amz-copy-source"))
        {
            result.headers.insert(
                name.as_str().into(),
                value.to_str().context("invalid storage header")?.into(),
            );
        }
    }
    Ok(result)
}

pub(in crate::s3) fn signed_header(name: &str, method: &str) -> bool {
    (name.starts_with("x-amz-")
        && !matches!(
            name,
            "x-amz-date"
                | "x-amz-security-token"
                | "x-amz-content-sha256"
                | "x-amz-sdk-checksum-algorithm"
                | "x-amz-checksum-mode"
                | "x-amz-user-agent"
        ))
        // Google Cloud Storage refuses those that a signature does not cover.
        || crate::s3::google::is_own(name)
        || matches!(
            name,
            "content-md5"
                | "if-match"
                | "if-none-match"
                | "cf-copy-destination-if-match"
                | "cf-copy-destination-if-none-match"
        )
        || (method == "PUT" && name == "content-length")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct CheckPayload {
        expected: String,
        signed: String,
    }
    impl HttpConnector for CheckPayload {
        fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
            assert_eq!(request.uri(), self.signed);
            assert_eq!(
                request.headers().get("x-amz-content-sha256"),
                Some(self.expected.as_str())
            );
            assert!(request.headers().get("authorization").is_none());
            if request.uri().contains("?tagging") {
                assert!(request.headers().get("x-amz-checksum-crc32").is_none());
                assert_eq!(
                    request.headers().get("content-md5"),
                    Some(
                        crate::s3::checksum::Algorithm::Md5
                            .digest(request.body().bytes().unwrap())
                            .unwrap()
                            .as_str()
                    )
                );
            }
            HttpConnectorFuture::ready(Ok(
                aws_smithy_runtime_api::client::orchestrator::HttpResponse::new(
                    200.try_into().unwrap(),
                    aws_smithy_types::body::SdkBody::empty(),
                ),
            ))
        }
    }

    #[tokio::test]
    async fn delegated_transport_preserves_approved_payload_digest() {
        let checksum = crate::s3::checksum::Algorithm::Sha256
            .digest(b"abc")
            .unwrap();
        for (method, query, header, value, expected) in [
            (
                "PUT",
                "",
                "x-amz-checksum-sha256",
                checksum.as_str(),
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                "PUT",
                "?uploadId=upload&partNumber=1",
                "x-amz-checksum-sha256",
                checksum.as_str(),
                "UNSIGNED-PAYLOAD",
            ),
            (
                "PUT",
                "",
                "content-md5",
                "kAFQmDzST7DWlj99KOF/cg==",
                "UNSIGNED-PAYLOAD",
            ),
            ("GET", "", "if-match", "etag", "UNSIGNED-PAYLOAD"),
        ] {
            let (socket, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
            let authorization = Arc::new(Authorization::new(
                "fixture".into(),
                Configuration {
                    endpoint: "https://storage.example".into(),
                    region: "auto".into(),
                    expires_at: now().unwrap() + 60,
                    requested_lifetime: 60,
                },
                socket,
            ));
            let mut request = http::Request::builder()
                .method(method)
                .uri(format!("https://storage.example/fixture/key{query}"))
                .header(header, value)
                .header("authorization", "local credentials")
                .header("x-amz-content-sha256", "UNSIGNED-PAYLOAD")
                .body(aws_smithy_types::body::SdkBody::empty())
                .unwrap();
            let unsigned = describe(&mut request, &authorization).unwrap();
            let signed = format!(
                "https://storage.example/fixture/key{query}{}X-Amz-Signature=fixture",
                if query.is_empty() { "?" } else { "&" }
            );
            authorization
                .state
                .lock()
                .unwrap()
                .requests
                .insert(unsigned, signed.clone());
            let connector = Connector {
                inner: SharedHttpConnector::new(CheckPayload {
                    expected: expected.into(),
                    signed,
                }),
                authorization,
            };
            connector
                .call(HttpRequest::try_from(request).unwrap())
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn delegated_tag_update_reuses_prepared_request_after_disconnect() {
        use aws_sdk_s3::{
            config::{Builder, Credentials, Region, RequestChecksumCalculation},
            types::{Tag, Tagging},
        };
        let (socket, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let authorization = Arc::new(Authorization::new(
            "fixture".into(),
            Configuration {
                endpoint: "https://storage.example".into(),
                region: "auto".into(),
                expires_at: now().unwrap() + 60,
                requested_lifetime: 60,
            },
            socket,
        ));
        let signed = "https://storage.example/fixture/key?tagging&X-Amz-Signature=fixture";
        {
            let mut state = authorization.state.lock().unwrap();
            state.connection = None;
            state.requests.insert(
                Unsigned::new("PUT", "key").query("tagging", ""),
                signed.into(),
            );
        }
        let inner = http_client_fn(move |_, _| {
            SharedHttpConnector::new(CheckPayload {
                expected: "UNSIGNED-PAYLOAD".into(),
                signed: signed.into(),
            })
        });
        let client = aws_sdk_s3::Client::from_conf(
            Builder::new()
                .behavior_version_latest()
                .region(Region::new("auto"))
                .endpoint_url("https://storage.example")
                .force_path_style(true)
                .credentials_provider(Credentials::new("fixture", "fixture", None, None, "test"))
                .request_checksum_calculation(RequestChecksumCalculation::WhenRequired)
                .http_client(http_client(inner, authorization))
                .build(),
        );
        client
            .put_object_tagging()
            .bucket("fixture")
            .key("key")
            .tagging(
                Tagging::builder()
                    .tag_set(Tag::builder().key("tag").value("value").build().unwrap())
                    .build()
                    .unwrap(),
            )
            .send()
            .await
            .unwrap();
    }

    #[derive(Debug, Clone)]
    struct ResetOnce {
        attempts: Arc<std::sync::atomic::AtomicUsize>,
        include_url: bool,
    }
    impl HttpConnector for ResetOnce {
        fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
            use std::sync::atomic::Ordering::Relaxed;
            let result = if self.attempts.fetch_add(1, Relaxed) == 0 {
                let details = if self.include_url {
                    format!("connection reset while accessing {}", request.uri())
                } else {
                    "connection reset".to_owned()
                };
                Err(ConnectorError::io(
                    std::io::Error::new(std::io::ErrorKind::ConnectionReset, details).into(),
                ))
            } else {
                let mut response = aws_smithy_runtime_api::client::orchestrator::HttpResponse::new(
                    200.try_into().unwrap(),
                    aws_smithy_types::body::SdkBody::empty(),
                );
                response.headers_mut().insert("content-length", "0");
                Ok(response)
            };
            HttpConnectorFuture::ready(result)
        }
    }

    #[tokio::test]
    async fn delegated_head_retries_connection_resets_like_ordinary_head() {
        use aws_sdk_s3::config::{retry::RetryConfig, Builder, Credentials, Region};
        for delegated in [false, true] {
            for include_url in [false, true] {
                let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let connector = ResetOnce {
                    attempts: attempts.clone(),
                    include_url,
                };
                let client =
                    http_client_fn(move |_, _| SharedHttpConnector::new(connector.clone()));
                let client = if delegated {
                    let (socket, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
                    let authorization = Arc::new(Authorization::new(
                        "fixture".into(),
                        Configuration {
                            endpoint: "https://storage.example".into(),
                            region: "auto".into(),
                            expires_at: now().unwrap() + 60,
                            requested_lifetime: 60,
                        },
                        socket,
                    ));
                    {
                        let mut state = authorization.state.lock().unwrap();
                        state.connection = None;
                        state.requests.insert(Unsigned::new("HEAD", "key"),
                            "https://storage.example/fixture/key?X-Amz-Signature=secret&X-Amz-Security-Token=token".into());
                    }
                    http_client(client, authorization)
                } else {
                    client
                };
                let client = aws_sdk_s3::Client::from_conf(
                    Builder::new()
                        .behavior_version_latest()
                        .region(Region::new("auto"))
                        .endpoint_url("https://storage.example")
                        .force_path_style(true)
                        .credentials_provider(Credentials::new(
                            "fixture", "fixture", None, None, "test",
                        ))
                        .retry_config(RetryConfig::standard().with_max_attempts(2))
                        .http_client(client)
                        .build(),
                );
                client
                    .head_object()
                    .bucket("fixture")
                    .key("key")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(attempts.load(std::sync::atomic::Ordering::Relaxed), 2);
            }
        }
    }

    #[test]
    fn sdk_telemetry_and_ranges_do_not_change_the_prepared_request() {
        let (socket, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let authorization = Authorization::new(
            "fixture".into(),
            Configuration {
                endpoint: "https://storage.example".into(),
                region: "auto".into(),
                expires_at: 0,
                requested_lifetime: 0,
            },
            socket,
        );
        let mut request = http::Request::builder().method("PUT")
            .uri("https://storage.example/fixture/a%20%2B%3F%23%E9%9B%AA?uploadId=a%2B%2F%3D&partNumber=1&x-id=UploadPart")
            .header("content-length", "123").header("x-amz-checksum-sha256", "checksum")
            .header("x-amz-user-agent", "sdk/changes-between-attempts")
            .header("x-amz-sdk-checksum-algorithm", "SHA256")
            .header("x-amz-date", "today").body(()).unwrap();
        assert_eq!(
            describe(&mut request, &authorization).unwrap(),
            Unsigned::new("PUT", "a +?#雪")
                .query("uploadId", "a+/=")
                .query("partNumber", "1")
                .header("content-length", "123")
                .header("x-amz-checksum-sha256", "checksum")
        );
        let mut request = http::Request::builder()
            .uri("https://storage.example/fixture/key")
            .header("if-match", "etag")
            .header("range", "bytes=5-10")
            .body(())
            .unwrap();
        assert_eq!(
            describe(&mut request, &authorization).unwrap(),
            Unsigned::new("GET", "key").header("if-match", "etag")
        );
        *request.uri_mut() = "https://another.example/fixture/key".parse().unwrap();
        assert!(describe(&mut request, &authorization).is_err());
    }

    /// A delegated authorization that expired, or that cannot sign a request
    /// it did not prepare, ends an upload at once instead of after retries.
    #[tokio::test(start_paused = true)]
    async fn unusable_authorization_fails_uploads_without_retries() {
        use crate::s3::upload_send::tests::{client_with, failed_put, static_credentials, Failing};
        let unreachable = Failing(|| unreachable!("no request is sent"));
        let unreachable = http_client_fn(move |_, _| SharedHttpConnector::new(unreachable.clone()));
        let authorization = |expires_at, connected: bool| {
            let (socket, peer) = std::os::unix::net::UnixStream::pair().unwrap();
            drop(peer);
            let authorization = Arc::new(Authorization::new(
                "b".into(),
                Configuration {
                    endpoint: "https://storage.example".into(),
                    region: "auto".into(),
                    expires_at,
                    requested_lifetime: 60,
                },
                socket,
            ));
            if !connected {
                authorization.state.lock().unwrap().connection = None;
            }
            authorization
        };
        let later = now().unwrap() + 60;
        for (authorization, message) in [
            (
                authorization(0, false),
                "storage authorization expired; rerun the copy for fresh approval",
            ),
            (
                authorization(later, false),
                "was not prepared before storage authorization disconnected",
            ),
            (
                authorization(later, true),
                "authorizing machine disconnected during preparation",
            ),
        ] {
            let client = client_with(
                http_client(unreachable.clone(), authorization),
                static_credentials(),
            );
            let (attempts, waited, error) = failed_put(&client).await;
            assert_eq!(
                (attempts, waited),
                (1, std::time::Duration::ZERO),
                "{error:#}"
            );
            assert!(format!("{error:#}").contains(message), "{error:#}");
        }
        // The authorizing machine refuses the request; the refusal is final.
        let (socket, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let authorizer = std::thread::spawn(move || {
            crate::destination::read_message::<serde_json::Value>(&mut peer).unwrap();
            crate::destination::write_message(
                &mut peer,
                &serde_json::json!({ "Error": "outside approved paths" }),
            )
            .unwrap();
        });
        let authorization = Arc::new(Authorization::new(
            "b".into(),
            Configuration {
                endpoint: "https://storage.example".into(),
                region: "auto".into(),
                expires_at: later,
                requested_lifetime: 60,
            },
            socket,
        ));
        let client = client_with(
            http_client(unreachable, authorization),
            static_credentials(),
        );
        let (attempts, waited, error) = failed_put(&client).await;
        authorizer.join().unwrap();
        assert_eq!(
            (attempts, waited),
            (1, std::time::Duration::ZERO),
            "{error:#}"
        );
        assert!(
            format!("{error:#}").contains("authorizing machine: outside approved paths"),
            "{error:#}"
        );
    }

    /// What a copy is sent with is what was signed for it, but for the SDK's own headers.
    #[test]
    fn the_conditions_of_a_copy_are_signed() {
        for (name, signed) in [
            ("x-amz-copy-source-if-match", true),
            ("x-amz-copy-source", true),
            ("if-none-match", true),
            ("cf-copy-destination-if-none-match", true),
            ("x-amz-date", false),
            ("user-agent", false),
        ] {
            assert_eq!(signed_header(name, "PUT"), signed, "{name}");
        }
    }

    /// Redacting a connector error keeps its mark as permanent.
    #[test]
    fn redaction_keeps_a_permanent_mark() {
        let error = crate::s3::retry::Permanent::connector(anyhow::anyhow!(
            "source changed: https://storage.example/key?X-Amz-Signature=secret"
        ));
        let redacted = redaction::connector_error(error);
        assert!(!format!("{redacted:?}").contains("secret"));
        assert!(crate::s3::retry::marked_permanent(&redacted));
    }
}
