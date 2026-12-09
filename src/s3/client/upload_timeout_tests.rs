use super::*;
use aws_smithy_runtime_api::client::{
    http::{http_client_fn, HttpConnector, HttpConnectorFuture, SharedHttpConnector},
    orchestrator::{HttpRequest, HttpResponse},
};
use aws_smithy_types::body::SdkBody;

#[derive(Debug)]
struct SlowTransport {
    delay: Duration,
}
impl HttpConnector for SlowTransport {
    fn call(&self, mut request: HttpRequest) -> HttpConnectorFuture {
        let delay = self.delay;
        let upload = request.method() == "PUT";
        let complete = request.method() == "POST" && request.uri().contains("uploadId=");
        HttpConnectorFuture::new(async move {
            // Backpressure can leave a buffered body unpolled for much
            // longer than the SDK's stalled-stream grace period.
            tokio::time::sleep(delay).await;
            if upload {
                let mut bytes = Vec::new();
                while let Some(frame) = futures_util::future::poll_fn(|cx| {
                    http_body::Body::poll_frame(std::pin::Pin::new(request.body_mut()), cx)
                })
                .await
                {
                    if let Ok(data) = frame.unwrap().into_data() {
                        bytes.extend_from_slice(&data);
                    }
                }
                assert_eq!(&bytes, b"slow upload");
            }
            // Body handoff is not server receipt. The provider may take
            // longer to receive the bytes and acknowledge the PUT.
            tokio::time::sleep(delay).await;
            let body = if complete {
                SdkBody::from(
                    "<CompleteMultipartUploadResult><ETag>\"test\"</ETag></CompleteMultipartUploadResult>",
                )
            } else {
                SdkBody::empty()
            };
            let len = body.content_length().unwrap_or(0);
            let mut response = HttpResponse::new(200.try_into().unwrap(), body);
            response.headers_mut().insert("etag", "\"test\"");
            response
                .headers_mut()
                .insert("content-length", len.to_string());
            Ok(response)
        })
    }
}

#[derive(Debug)]
struct RequestPolicy {
    expected_read_timeout: Option<Duration>,
}
impl Intercept for RequestPolicy {
    fn name(&self) -> &'static str {
        "CheckRequestPolicy"
    }
    fn read_before_transmit(
        &self,
        _: &aws_smithy_runtime_api::client::interceptors::context::BeforeTransmitInterceptorContextRef<'_>,
        _: &RuntimeComponents,
        cfg: &mut ConfigBag,
    ) -> std::result::Result<(), BoxError> {
        let timeout = cfg.load::<TimeoutConfig>().unwrap();
        assert_eq!(timeout.connect_timeout(), Some(CONNECT_TIMEOUT));
        assert_eq!(timeout.read_timeout(), self.expected_read_timeout);
        assert_eq!(timeout.operation_timeout(), None);
        assert_eq!(timeout.operation_attempt_timeout(), None);
        let protection = cfg
            .load::<aws_sdk_s3::config::StalledStreamProtectionConfig>()
            .unwrap();
        assert!(!protection.upload_enabled());
        assert!(!protection.download_enabled());
        Ok(())
    }
}

fn test_client(delay: Duration) -> Client {
    let raw = http_client_fn(move |settings, _| {
        assert_eq!(settings.connect_timeout(), Some(CONNECT_TIMEOUT));
        // `cancel::client` strips `read_timeout` before reaching the inner
        // Hyper client so uploads, control requests, and long copies share
        // one connection pool.
        assert_eq!(settings.read_timeout(), None);
        SharedHttpConnector::new(SlowTransport { delay })
    });
    let transport = super::super::cancel::client(raw, std::sync::Arc::default());
    Client::from_conf(
        aws_sdk_s3::config::Builder::new()
            .behavior_version_latest()
            .region(Region::new("us-east-1"))
            .credentials_provider(aws_sdk_s3::config::Credentials::new(
                "test", "test", None, None, "fixture",
            ))
            .retry_config(RetryConfig::disabled())
            .timeout_config(request_timeouts())
            .stalled_stream_protection(
                aws_sdk_s3::config::StalledStreamProtectionConfig::disabled(),
            )
            .http_client(transport)
            .request_checksum_calculation(RequestChecksumCalculation::WhenRequired)
            .build(),
    )
}

#[tokio::test(start_paused = true)]
async fn uploads_can_take_hours_while_reads_and_copies_have_header_timeouts() {
    let slow = test_client(Duration::from_secs(3600));
    let start = tokio::time::Instant::now();
    slow.put_object()
        .bucket("bucket")
        .key("object")
        .body(aws_sdk_s3::primitives::ByteStream::from_static(
            b"slow upload",
        ))
        .customize()
        .config_override(upload_config())
        .interceptor(RequestPolicy {
            expected_read_timeout: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(start.elapsed(), Duration::from_secs(7200));

    let start = tokio::time::Instant::now();
    slow.upload_part()
        .bucket("bucket")
        .key("object")
        .upload_id("upload")
        .part_number(1)
        .body(aws_sdk_s3::primitives::ByteStream::from_static(
            b"slow upload",
        ))
        .customize()
        .config_override(upload_config())
        .interceptor(RequestPolicy {
            expected_read_timeout: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(start.elapsed(), Duration::from_secs(7200));

    let start = tokio::time::Instant::now();
    let head = slow
        .head_object()
        .bucket("bucket")
        .key("object")
        .customize()
        .interceptor(RequestPolicy {
            expected_read_timeout: Some(HEADER_TIMEOUT),
        })
        .send()
        .await;
    assert!(head.is_err(), "silent HEAD must time out");
    assert_eq!(start.elapsed(), HEADER_TIMEOUT);

    let start = tokio::time::Instant::now();
    let get = slow
        .get_object()
        .bucket("bucket")
        .key("object")
        .customize()
        .config_override(without_sdk_retries())
        .interceptor(RequestPolicy {
            expected_read_timeout: Some(HEADER_TIMEOUT),
        })
        .send()
        .await;
    assert!(get.is_err(), "silent GET must time out");
    assert_eq!(start.elapsed(), HEADER_TIMEOUT);

    let start = tokio::time::Instant::now();
    let copy = slow
        .copy_object()
        .bucket("bucket")
        .key("object")
        .copy_source("bucket/source")
        .customize()
        .config_override(long_response_timeouts())
        .interceptor(RequestPolicy {
            expected_read_timeout: Some(LONG_RESPONSE_TIMEOUT),
        })
        .send()
        .await;
    assert!(copy.is_err(), "silent CopyObject must time out");
    assert_eq!(start.elapsed(), LONG_RESPONSE_TIMEOUT);

    // Server-side copy taking 2 minutes succeeds under LONG_RESPONSE_TIMEOUT.
    let copy_ok = test_client(Duration::from_secs(60));
    let start = tokio::time::Instant::now();
    copy_ok
        .complete_multipart_upload()
        .bucket("bucket")
        .key("object")
        .upload_id("upload")
        .customize()
        .config_override(long_response_timeouts())
        .interceptor(RequestPolicy {
            expected_read_timeout: Some(LONG_RESPONSE_TIMEOUT),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(start.elapsed(), Duration::from_secs(120));
}

#[tokio::test]
async fn different_timeout_policies_share_one_hyper_connection_pool() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering::Relaxed},
        Arc,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct AbortOnDrop(tokio::task::JoinHandle<()>);
    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let connections = Arc::new(AtomicUsize::new(0));
    let server_connections = connections.clone();
    let _server = AbortOnDrop(tokio::spawn(async move {
        let mut handlers = tokio::task::JoinSet::new();
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            server_connections.fetch_add(1, Relaxed);
            handlers.spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let header_end = loop {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                        let Ok(n) = socket.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    };
                    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                    let content_len = head
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())?
                        })
                        .unwrap_or(0);
                    while buf.len() < header_end + content_len {
                        let Ok(n) = socket.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    buf.drain(..header_end + content_len);
                    let first_line = head.lines().next().unwrap_or("");
                    let body: &[u8] = if first_line.starts_with("POST ") {
                        b"<CompleteMultipartUploadResult><ETag>\"test\"</ETag></CompleteMultipartUploadResult>"
                    } else if first_line.starts_with("GET ") {
                        b"ok"
                    } else {
                        b""
                    };
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nETag: \"test\"\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                        body.len()
                    );
                    if socket.write_all(response.as_bytes()).await.is_err()
                        || socket.write_all(body).await.is_err()
                    {
                        return;
                    }
                }
            });
        }
    }));

    let raw = aws_smithy_http_client::Builder::new()
        .tls_provider(aws_smithy_http_client::tls::Provider::Rustls(
            aws_smithy_http_client::tls::rustls_provider::CryptoMode::AwsLc,
        ))
        .build_with_resolver(super::super::dns::CoalescingDns::default());
    let transport = super::super::cancel::client(raw, Arc::default());
    let client = Client::from_conf(
        aws_sdk_s3::config::Builder::new()
            .behavior_version_latest()
            .region(Region::new("us-east-1"))
            .credentials_provider(aws_sdk_s3::config::Credentials::new(
                "test", "test", None, None, "fixture",
            ))
            .endpoint_url(&endpoint)
            .force_path_style(true)
            .retry_config(RetryConfig::disabled())
            .timeout_config(request_timeouts())
            .http_client(transport)
            .request_checksum_calculation(RequestChecksumCalculation::WhenRequired)
            .build(),
    );

    // HEAD (60s policy), PUT (no header timeout), CompleteMultipartUpload
    // (600s policy), and GET (60s policy) must all reuse one TCP connection.
    client
        .head_object()
        .bucket("bucket")
        .key("object")
        .send()
        .await
        .unwrap();
    client
        .put_object()
        .bucket("bucket")
        .key("object")
        .body(aws_sdk_s3::primitives::ByteStream::from_static(b"payload"))
        .customize()
        .config_override(upload_config())
        .send()
        .await
        .unwrap();
    client
        .complete_multipart_upload()
        .bucket("bucket")
        .key("object")
        .upload_id("u1")
        .customize()
        .config_override(long_response_timeouts())
        .send()
        .await
        .unwrap();
    let got = client
        .get_object()
        .bucket("bucket")
        .key("object")
        .send()
        .await
        .unwrap()
        .body
        .collect()
        .await
        .unwrap()
        .into_bytes();
    assert_eq!(got.as_ref(), b"ok");
    assert_eq!(
        connections.load(Relaxed),
        1,
        "HEAD, PUT, CompleteMultipartUpload, and GET must share one Hyper connection pool"
    );
}
