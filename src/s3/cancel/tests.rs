use super::*;
use aws_smithy_runtime_api::client::orchestrator::HttpResponse;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn cancellation_retires_buffered_and_file_uploads_and_rejects_new_requests() {
    for from_file in [false, true] {
        for phase in ["upload", "response-headers", "response-body"] {
            let await_response = phase != "upload";
            let temp = crate::test_support::tempdir().unwrap();
            let path = temp.path().join("source");
            let size = if await_response {
                4096
            } else {
                16 * 1024 * 1024
            };
            std::fs::File::create(&path).unwrap().set_len(size).unwrap();
            let args = crate::cli::Args::parse_args(
                &[
                    "cp",
                    path.to_str().unwrap(),
                    "--to",
                    "s3://bucket",
                    "--as",
                    "object",
                ]
                .map(std::ffi::OsString::from),
            )
            .unwrap();
            let source = crate::s3::local::upload_plan(&args)
                .unwrap()
                .sources
                .pop()
                .unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = format!("http://{}", listener.local_addr().unwrap());
            let (ready, started) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut headers = Vec::new();
                while !headers.ends_with(b"\r\n\r\n") {
                    headers.push(socket.read_u8().await.unwrap());
                    assert!(headers.len() < 65536);
                }
                if await_response {
                    let mut data = vec![0; size as usize];
                    socket.read_exact(&mut data).await.unwrap();
                    assert!(data.iter().all(|b| *b == 0));
                }
                if phase == "response-body" {
                    socket
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 128\r\n\r\nx")
                        .await
                        .unwrap();
                }
                ready.send(()).unwrap();
                // Do not send a response. Cancellation must retire the client
                // without a provider reply or a request-duration timeout.
                let mut buffer = [0; 65536];
                loop {
                    match socket.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
            });
            let cancellation = Arc::new(Cancellation::default());
            let transport = aws_smithy_http_client::Builder::new()
                .tls_provider(aws_smithy_http_client::tls::Provider::Rustls(
                    aws_smithy_http_client::tls::rustls_provider::CryptoMode::AwsLc,
                ))
                .build_https();
            let sdk = aws_sdk_s3::Client::from_conf(
                aws_sdk_s3::config::Builder::new()
                    .behavior_version_latest()
                    .region(aws_sdk_s3::config::Region::new("us-east-1"))
                    .credentials_provider(aws_sdk_s3::config::Credentials::new(
                        "test", "test", None, None, "fixture",
                    ))
                    .timeout_config(crate::s3::client::request_timeouts())
                    .stalled_stream_protection(
                        aws_sdk_s3::config::StalledStreamProtectionConfig::disabled(),
                    )
                    .endpoint_url(endpoint)
                    .force_path_style(true)
                    .http_client(client(transport, cancellation.clone()))
                    .request_checksum_calculation(
                        aws_sdk_s3::config::RequestChecksumCalculation::WhenRequired,
                    )
                    .build(),
            );
            let stream = if from_file {
                let file = source.open().unwrap();
                let opened = crate::s3::file_body::Opened::new(source, file, None);
                aws_sdk_s3::primitives::ByteStream::new(crate::s3::file_body::body(
                    &opened, 0, size, None,
                ))
            } else {
                aws_sdk_s3::primitives::ByteStream::from(vec![0; size as usize])
            };
            let request = sdk
                .put_object()
                .bucket("bucket")
                .key("object")
                .content_length(size as i64)
                .body(stream)
                .customize()
                .config_override(crate::s3::client::without_sdk_retries())
                .disable_payload_signing();
            let worker = tokio::spawn(request.send());
            let observed = tokio::time::timeout(Duration::from_secs(10), started).await;
            // Also release the request if the fixture failed to start.
            cancellation.cancel();
            let outcome = tokio::time::timeout(Duration::from_secs(10), worker).await;
            assert!(observed.unwrap().is_ok());
            assert!(outcome.unwrap().unwrap().is_err());
            tokio::time::timeout(Duration::from_secs(10), server)
                .await
                .unwrap()
                .unwrap();
            assert!(sdk
                .put_object()
                .bucket("bucket")
                .key("later")
                .customize()
                .config_override(crate::s3::client::without_sdk_retries())
                .send()
                .await
                .is_err());
        }
    }
}

#[tokio::test]
async fn cancellation_retires_download_and_control_response_bodies() {
    for control in [false, true] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let (ready, started) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut headers = Vec::new();
            while !headers.ends_with(b"\r\n\r\n") {
                headers.push(socket.read_u8().await.unwrap());
                assert!(headers.len() < 65536);
            }
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 128\r\n\r\nx")
                .await
                .unwrap();
            ready.send(()).unwrap();
            let mut buffer = [0; 128];
            assert!(matches!(socket.read(&mut buffer).await, Ok(0) | Err(_)));
        });
        let cancellation = Arc::new(Cancellation::default());
        let transport = aws_smithy_http_client::Builder::new()
            .tls_provider(aws_smithy_http_client::tls::Provider::Rustls(
                aws_smithy_http_client::tls::rustls_provider::CryptoMode::AwsLc,
            ))
            .build_https();
        let sdk = aws_sdk_s3::Client::from_conf(
            aws_sdk_s3::config::Builder::new()
                .behavior_version_latest()
                .region(aws_sdk_s3::config::Region::new("us-east-1"))
                .credentials_provider(aws_sdk_s3::config::Credentials::new(
                    "test", "test", None, None, "fixture",
                ))
                .endpoint_url(endpoint)
                .force_path_style(true)
                .retry_config(aws_sdk_s3::config::retry::RetryConfig::disabled())
                .timeout_config(crate::s3::client::request_timeouts())
                .stalled_stream_protection(
                    aws_sdk_s3::config::StalledStreamProtectionConfig::disabled(),
                )
                .http_client(client(transport, cancellation.clone()))
                .build(),
        );
        let worker = tokio::spawn(async move {
            if control {
                sdk.list_objects_v2()
                    .bucket("bucket")
                    .send()
                    .await
                    .map(|_| ())
                    .map_err(anyhow::Error::from)
            } else {
                let response = sdk
                    .get_object()
                    .bucket("bucket")
                    .key("object")
                    .send()
                    .await?;
                response
                    .body
                    .collect()
                    .await
                    .map(|_| ())
                    .map_err(anyhow::Error::from)
            }
        });
        tokio::time::timeout(Duration::from_secs(10), started)
            .await
            .unwrap()
            .unwrap();
        // Give the client time to receive the headers and start consuming the
        // unfinished response; cancellation must cover this later phase too.
        tokio::time::sleep(Duration::from_millis(50)).await;
        cancellation.cancel();
        assert!(tokio::time::timeout(Duration::from_secs(10), worker)
            .await
            .unwrap()
            .unwrap()
            .is_err());
        tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .unwrap()
            .unwrap();
    }
}

/// After cancellation a multipart upload's abort still goes out, so an upload
/// without a recovery record is not left on the server, but only for the
/// grace: a server that does not answer, stalls its reply, or asks for a
/// later retry cannot hold up cancellation.
#[tokio::test]
async fn multipart_aborts_still_go_out_for_a_while_after_cancellation() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let server = tokio::spawn({
        let seen = seen.clone();
        async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let seen = seen.clone();
                tokio::spawn(async move {
                    let mut headers = Vec::new();
                    while !headers.ends_with(b"\r\n\r\n") {
                        let Ok(byte) = socket.read_u8().await else {
                            return;
                        };
                        headers.push(byte);
                    }
                    let line = String::from_utf8_lossy(&headers)
                        .lines()
                        .next()
                        .unwrap()
                        .to_owned();
                    seen.lock().unwrap().push(line.clone());
                    let reply: &[u8] = if line.contains("/bucket/answered?") {
                        b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
                    } else if line.contains("/bucket/throttled?") {
                        b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 20\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                    } else if line.contains("/bucket/partial?") {
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 128\r\n\r\n<"
                    } else {
                        b""
                    };
                    socket.write_all(reply).await.unwrap();
                    let mut buffer = [0; 1024];
                    while matches!(socket.read(&mut buffer).await, Ok(1..)) {}
                });
            }
        }
    });
    let cancellation = Arc::new(Cancellation::default());
    let transport = aws_smithy_http_client::Builder::new()
        .tls_provider(aws_smithy_http_client::tls::Provider::Rustls(
            aws_smithy_http_client::tls::rustls_provider::CryptoMode::AwsLc,
        ))
        .build_https();
    // Retries as copies make them.
    let sdk =
        aws_sdk_s3::Client::from_conf(
            aws_sdk_s3::config::Builder::new()
                .behavior_version_latest()
                .region(aws_sdk_s3::config::Region::new("us-east-1"))
                .credentials_provider(aws_sdk_s3::config::Credentials::new(
                    "test", "test", None, None, "fixture",
                ))
                .endpoint_url(endpoint)
                .force_path_style(true)
                .retry_config(
                    aws_sdk_s3::config::retry::RetryConfig::standard().with_max_attempts(3),
                )
                .retry_classifier(crate::s3::client::Throttling)
                .sleep_impl(aws_sdk_s3::config::SharedAsyncSleep::new(Sleep(
                    cancellation.clone(),
                )))
                .timeout_config(crate::s3::client::request_timeouts())
                .stalled_stream_protection(
                    aws_sdk_s3::config::StalledStreamProtectionConfig::disabled(),
                )
                .http_client(client(transport, cancellation.clone()))
                .build(),
        );
    let abort = |key: &'static str| abort_upload(&sdk, "bucket", key, "upload");
    let cancelled = tokio::time::Instant::now();
    cancellation.cancel();
    abort("answered").await.unwrap();
    let delete = sdk.delete_object().bucket("bucket").key("other").send();
    let (silent, partial, throttled, delete) =
        tokio::time::timeout(Duration::from_secs(60), async {
            tokio::join!(
                abort("silent"),
                abort("partial"),
                abort("throttled"),
                delete
            )
        })
        .await
        .unwrap();
    assert!(silent.is_err());
    assert!(partial.is_err());
    assert!(throttled.is_err());
    assert!(delete.is_err());
    assert!(cancelled.elapsed() >= ABORT_GRACE);
    // Not the 20 seconds the server asked the throttled abort to wait.
    assert!(cancelled.elapsed() < ABORT_GRACE + Duration::from_secs(3));
    // The grace is counted from cancellation, not from each abort.
    let late = tokio::time::Instant::now();
    assert!(abort("answered").await.is_err());
    assert!(late.elapsed() < Duration::from_secs(1));
    let mut seen = seen.lock().unwrap().clone();
    seen.sort();
    assert_eq!(seen.len(), 4, "{seen:?}");
    for (line, key) in seen
        .iter()
        .zip(["answered", "partial", "silent", "throttled"])
    {
        assert!(
            line.starts_with(&format!("DELETE /bucket/{key}?")) && line.contains("uploadId=upload"),
            "{line}"
        );
    }
    server.abort();
}

/// A service can ask for a wait before the next attempt. Cancellation ends it,
/// and the request is not sent again. An abort still goes out when it should,
/// but its grace ends the waits of one that is refused time and again.
#[tokio::test(start_paused = true)]
async fn cancellation_ends_waits_between_attempts() {
    #[derive(Clone, Debug, Default)]
    struct Busy(Arc<Mutex<Vec<String>>>);
    impl HttpConnector for Busy {
        fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
            let answered = self.0.clone();
            HttpConnectorFuture::new(async move {
                tokio::time::sleep(Duration::from_millis(25)).await;
                let key = request.uri().split(['?', '/']).nth(3).unwrap();
                let line = format!("{} {key}", request.method());
                let mut answered = answered.lock().unwrap();
                let accepted = key == "once" && answered.contains(&line);
                let mut response = HttpResponse::new(
                    if accepted { 204 } else { 429 }.try_into().unwrap(),
                    aws_smithy_types::body::SdkBody::empty(),
                );
                response.headers_mut().insert("retry-after", "3");
                answered.push(line);
                Ok(response)
            })
        }
    }
    let service = Busy::default();
    let cancellation = Arc::new(Cancellation::default());
    let sdk =
        crate::s3::client::throttling_tests::cancellable(service.clone(), cancellation.clone());
    let head = sdk.head_object().bucket("bucket").key("once").send();
    let once = abort_upload(&sdk, "bucket", "once", "upload");
    let always = abort_upload(&sdk, "bucket", "always", "upload");
    tokio::pin!(head, once, always);
    let all = async { tokio::join!(&mut head, &mut once, &mut always) };
    let waited = tokio::time::timeout(Duration::from_secs(1), all).await;
    assert!(waited.is_err());

    let cancelled = tokio::time::Instant::now();
    cancellation.cancel();
    assert!(head.await.is_err());
    assert_eq!(cancelled.elapsed(), Duration::ZERO);
    // One of the three seconds had passed.
    let once = async {
        assert!(once.await.is_ok());
        assert_eq!(cancelled.elapsed().as_secs(), 2);
    };
    let always = async {
        assert!(always.await.is_err());
        let late = cancelled.elapsed().checked_sub(ABORT_GRACE).unwrap();
        assert!(late < Duration::from_millis(5), "{late:?}");
    };
    tokio::join!(once, always);
    let mut answered = service.0.lock().unwrap().clone();
    answered.sort();
    assert_eq!(
        answered,
        [
            "DELETE always",
            "DELETE always",
            "DELETE once",
            "DELETE once",
            "HEAD once"
        ]
    );
}

/// The SDK retries a request whose answer breaks off. Cancellation breaks
/// answers off as well, and ends the wait before that retry too.
#[tokio::test(start_paused = true)]
async fn a_request_does_not_wait_to_retry_an_answer_that_cancellation_broke_off() {
    #[derive(Clone, Debug, Default)]
    struct Unfinished(Arc<Mutex<usize>>);
    impl HttpConnector for Unfinished {
        fn call(&self, _: HttpRequest) -> HttpConnectorFuture {
            let sent = self.0.clone();
            HttpConnectorFuture::new(async move {
                *sent.lock().unwrap() += 1;
                let body = http_body_util::StreamBody::new(futures_util::stream::pending::<
                    io::Result<http_body::Frame<bytes::Bytes>>,
                >());
                let body = aws_smithy_types::body::SdkBody::from_body_1_x(body);
                Ok(HttpResponse::new(200.try_into().unwrap(), body))
            })
        }
    }
    let service = Unfinished::default();
    let cancellation = Arc::new(Cancellation::default());
    let sdk =
        crate::s3::client::throttling_tests::cancellable(service.clone(), cancellation.clone());
    let complete = sdk
        .complete_multipart_upload()
        .bucket("bucket")
        .key("key")
        .upload_id("upload")
        .send();
    tokio::pin!(complete);
    let waited = tokio::time::timeout(Duration::from_secs(1), &mut complete).await;
    assert!(waited.is_err());
    let cancelled = tokio::time::Instant::now();
    cancellation.cancel();
    assert!(complete.await.is_err());
    assert_eq!(cancelled.elapsed(), Duration::ZERO);
    assert_eq!(*service.0.lock().unwrap(), 1);
}

/// All requests wait together for credentials that expired, which an external
/// helper may load. Cancellation does not make them ask for them again, and an
/// abort can still use them, unless they take longer than its grace.
#[tokio::test(start_paused = true)]
async fn credentials_that_are_being_loaded_outlast_cancellation() {
    use aws_credential_types::provider::{future, ProvideCredentials};
    #[derive(Clone, Debug)]
    struct Slow(Duration, Arc<Mutex<usize>>);
    impl ProvideCredentials for Slow {
        fn provide_credentials<'a>(&'a self) -> future::ProvideCredentials<'a>
        where
            Self: 'a,
        {
            *self.1.lock().unwrap() += 1;
            future::ProvideCredentials::new(async {
                tokio::time::sleep(self.0).await;
                Ok(aws_credential_types::Credentials::new(
                    "test", "test", None, None, "fixture",
                ))
            })
        }
    }
    #[derive(Clone, Debug)]
    struct Accepts;
    impl HttpConnector for Accepts {
        fn call(&self, _: HttpRequest) -> HttpConnectorFuture {
            let body = aws_smithy_types::body::SdkBody::empty();
            HttpConnectorFuture::ready(Ok(HttpResponse::new(204.try_into().unwrap(), body)))
        }
    }
    for (seconds, ends) in [(8, 4), (60, ABORT_GRACE.as_secs())] {
        let slow = Slow(Duration::from_secs(seconds), Default::default());
        let cancellation = Arc::new(Cancellation::default());
        let sdk = crate::s3::client::throttling_tests::cancellable(Accepts, cancellation.clone());
        // The SDK derives its limit from the attempts and the time to connect.
        let config = sdk
            .config()
            .to_builder()
            .credentials_provider(slow.clone())
            .retry_config(aws_sdk_s3::config::retry::RetryConfig::standard().with_max_attempts(1))
            .timeout_config(crate::s3::client::request_timeouts());
        let sdk = aws_sdk_s3::Client::from_conf(config.build());
        let heads = futures_util::future::join_all((0..4).map(|key| {
            let head = sdk.head_object().bucket("bucket").key(key.to_string());
            head.send()
        }));
        tokio::pin!(heads);
        let waited = tokio::time::timeout(Duration::from_secs(4), &mut heads).await;
        assert!(waited.is_err());

        let cancelled = tokio::time::Instant::now();
        cancellation.cancel();
        let (heads, abort) = tokio::join!(heads, abort_upload(&sdk, "bucket", "key", "upload"));
        assert_eq!(cancelled.elapsed().as_secs(), ends);
        assert!(heads.iter().all(Result::is_err));
        assert_eq!(abort.is_ok(), seconds == 8);
        if abort.is_ok() {
            assert_eq!(*slow.1.lock().unwrap(), 1);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn response_body_times_out_when_idle_but_not_when_paced_or_trickling() {
    use aws_smithy_types::body::SdkBody;
    use std::collections::VecDeque;

    struct ScriptedBody {
        chunks: VecDeque<(Duration, bytes::Bytes)>,
        sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    }
    impl http_body::Body for ScriptedBody {
        type Data = bytes::Bytes;
        type Error = io::Error;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            let Some(&(delay, _)) = self.chunks.front() else {
                return Poll::Ready(None);
            };
            if !delay.is_zero() {
                let sleep = self
                    .sleep
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(delay)));
                if sleep.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                self.sleep = None;
            }
            let (_, data) = self.chunks.pop_front().unwrap();
            Poll::Ready(Some(Ok(http_body::Frame::data(data))))
        }
    }

    #[derive(Clone, Debug)]
    struct MockConnector;
    impl HttpConnector for MockConnector {
        fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
            let uri = request.uri().to_owned();
            HttpConnectorFuture::ready(Ok({
                let chunks: VecDeque<(Duration, bytes::Bytes)> =
                    if uri.contains("/paced-then-stalled") {
                        VecDeque::from([
                            (Duration::from_secs(30), bytes::Bytes::from_static(b"ok")),
                            (Duration::from_secs(70), bytes::Bytes::from_static(b"late")),
                        ])
                    } else if uri.contains("/stalled") {
                        VecDeque::from([
                            (Duration::ZERO, bytes::Bytes::from_static(b"hi")),
                            (Duration::from_secs(70), bytes::Bytes::from_static(b"late")),
                        ])
                    } else if uri.contains("/paced") {
                        VecDeque::from([
                            (Duration::ZERO, bytes::Bytes::from_static(b"aa")),
                            (Duration::ZERO, bytes::Bytes::from_static(b"bb")),
                        ])
                    } else {
                        VecDeque::from([
                            (Duration::from_secs(30), bytes::Bytes::from_static(b"11")),
                            (Duration::from_secs(30), bytes::Bytes::from_static(b"22")),
                            (Duration::from_secs(30), bytes::Bytes::from_static(b"33")),
                            (Duration::from_secs(30), bytes::Bytes::from_static(b"44")),
                        ])
                    };
                let mut response = HttpResponse::new(
                    200.try_into().unwrap(),
                    SdkBody::from_body_1_x(ScriptedBody {
                        chunks,
                        sleep: None,
                    }),
                );
                response.headers_mut().insert("etag", "\"v1\"");
                response
            }))
        }
    }

    let cancellation = Arc::new(Cancellation::default());
    let base = http_client_fn(|_, _| SharedHttpConnector::new(MockConnector));
    let sdk =
        aws_sdk_s3::Client::from_conf(
            aws_sdk_s3::config::Builder::new()
                .behavior_version_latest()
                .region(aws_sdk_s3::config::Region::new("us-east-1"))
                .credentials_provider(aws_sdk_s3::config::Credentials::new(
                    "test", "test", None, None, "fixture",
                ))
                .retry_config(aws_sdk_s3::config::retry::RetryConfig::disabled())
                .timeout_config(crate::s3::client::request_timeouts())
                .stalled_stream_protection(
                    aws_sdk_s3::config::StalledStreamProtectionConfig::disabled(),
                )
                .http_client(client(base, cancellation))
                .build(),
        );

    // 1. Stalled after first chunk: times out at BODY_IDLE_TIMEOUT (60s).
    let start = tokio::time::Instant::now();
    let mut reply = sdk
        .get_object()
        .bucket("bucket")
        .key("stalled")
        .send()
        .await
        .unwrap();
    assert_eq!(reply.body.next().await.unwrap().unwrap().as_ref(), b"hi");
    let err = anyhow::Error::from(reply.body.next().await.unwrap().unwrap_err());
    assert!(
        format!("{err:#}").contains("stalled"),
        "expected stall error: {err:#}"
    );
    assert_eq!(start.elapsed(), crate::s3::client::BODY_IDLE_TIMEOUT);

    // 2. Paused between caller polls (bandwidth pacing): does not time out.
    let mut reply = sdk
        .get_object()
        .bucket("bucket")
        .key("paced")
        .send()
        .await
        .unwrap();
    assert_eq!(reply.body.next().await.unwrap().unwrap().as_ref(), b"aa");
    tokio::time::sleep(Duration::from_secs(90)).await;
    assert_eq!(reply.body.next().await.unwrap().unwrap().as_ref(), b"bb");
    assert!(reply.body.next().await.is_none());

    // 3. Steady trickle below idle timeout: succeeds well past 60s total.
    let start = tokio::time::Instant::now();
    let mut reply = sdk
        .get_object()
        .bucket("bucket")
        .key("trickle")
        .send()
        .await
        .unwrap();
    let mut collected = Vec::new();
    while let Some(chunk) = reply.body.next().await {
        collected.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(&collected, b"11223344");
    assert_eq!(start.elapsed(), Duration::from_secs(120));

    // 4. Slow first chunk, long unpolled pacing gap, then stall: timer resets
    // cleanly and times out at BODY_IDLE_TIMEOUT (60s) from the second poll.
    let mut reply = sdk
        .get_object()
        .bucket("bucket")
        .key("paced-then-stalled")
        .send()
        .await
        .unwrap();
    assert_eq!(reply.body.next().await.unwrap().unwrap().as_ref(), b"ok");
    tokio::time::sleep(Duration::from_secs(90)).await;
    let poll_started = tokio::time::Instant::now();
    let err = anyhow::Error::from(reply.body.next().await.unwrap().unwrap_err());
    assert!(
        format!("{err:#}").contains("stalled"),
        "expected stall error after reset: {err:#}"
    );
    assert_eq!(poll_started.elapsed(), crate::s3::client::BODY_IDLE_TIMEOUT);
}
