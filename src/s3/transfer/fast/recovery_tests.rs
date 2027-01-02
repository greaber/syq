//! Exercise recovery with the real SDK response decoder and download/publication
//! code, but scripted bodies and a virtual clock instead of slow TCP fixtures.
use super::*;
use aws_smithy_runtime_api::client::{
    http::{http_client_fn, HttpConnector, HttpConnectorFuture, SharedHttpConnector},
    orchestrator::{HttpRequest, HttpResponse},
};
use aws_smithy_types::body::SdkBody;
use std::{
    collections::VecDeque,
    pin::Pin,
    sync::Mutex,
    task::{Context, Poll},
};
use tokio::time::{Instant, Sleep};

const SIZE: usize = 65536;
fn data_sized(size: usize) -> Vec<u8> {
    (0..size).map(|n| (n % 251) as u8).collect()
}
fn data() -> Vec<u8> {
    data_sized(SIZE)
}

struct Body {
    chunks: VecDeque<bytes::Bytes>,
    delay: Duration,
    ready: Pin<Box<Sleep>>,
    dropped: Option<Arc<Mutex<Option<Instant>>>>,
}
impl Body {
    fn slow(bytes: &[u8], idle: bool) -> Self {
        Self {
            dropped: None,
            chunks: bytes
                .chunks(1024)
                .map(bytes::Bytes::copy_from_slice)
                .collect(),
            delay: Duration::from_millis(40),
            ready: Box::pin(tokio::time::sleep(if idle {
                Duration::from_secs(3)
            } else {
                Duration::from_millis(40)
            })),
        }
    }
}
impl Drop for Body {
    fn drop(&mut self) {
        if let Some(dropped) = &self.dropped {
            *dropped.lock().unwrap() = Some(Instant::now());
        }
    }
}
impl http_body::Body for Body {
    type Data = bytes::Bytes;
    type Error = std::io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        use std::future::Future;
        if self.chunks.is_empty() {
            return Poll::Ready(None);
        }
        std::task::ready!(self.ready.as_mut().poll(cx));
        let next = Instant::now() + self.delay;
        self.ready.as_mut().reset(next);
        Poll::Ready(
            self.chunks
                .pop_front()
                .map(|b| Ok(http_body::Frame::data(b))),
        )
    }
}

#[derive(Debug, Clone)]
struct Responses {
    size: usize,
    fault: &'static str,
    requests: Arc<Mutex<Vec<(usize, Instant)>>>,
}
impl HttpConnector for Responses {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let size = self.size;
        let last = size - 1;
        let suffix = format!("-{last}");
        let start = request
            .headers()
            .get("range")
            .unwrap()
            .strip_prefix("bytes=")
            .unwrap()
            .strip_suffix(&suffix)
            .unwrap()
            .parse::<usize>()
            .unwrap();
        assert_eq!(request.headers().get("if-match"), None);
        let mut requests = self.requests.lock().unwrap();
        requests.push((start, Instant::now()));
        let number = requests.len();
        drop(requests);
        let fault = self.fault;
        HttpConnectorFuture::new(async move {
            if fault == "stalled-header" && number == 1 {
                tokio::time::sleep(Duration::from_secs(70)).await;
            } else if fault == "stalled-header-peers" && number == 1 {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            let mut response = HttpResponse::new(206.try_into().unwrap(), SdkBody::empty());
            if fault == "unreadable-metadata" {
                let mut raw = response.try_into_http1x().unwrap();
                raw.headers_mut().insert(
                    "x-amz-meta-label",
                    http::HeaderValue::from_bytes(b"caf\xe9").unwrap(),
                );
                response = HttpResponse::try_from(raw).unwrap();
            }
            if fault == "throttled" && number == 1 {
                *response.status_mut() = 503.try_into().unwrap();
                *response.body_mut() = SdkBody::from("<Error><Code>SlowDown</Code></Error>");
                response.headers_mut().insert("x-amz-retry-after", "5000");
                return Ok(response);
            }
            response.headers_mut().insert(
                "etag",
                if fault == "changed" {
                    "\"fixture-v2\""
                } else {
                    "\"fixture-v1\""
                },
            );
            response
                .headers_mut()
                .insert("content-length", (size - start).to_string());
            response.headers_mut().insert(
                "content-range",
                format!(
                    "bytes {}-{last}/{size}",
                    if fault == "range" { 0 } else { start }
                ),
            );
            let bytes = data_sized(size);
            *response.body_mut() = match fault {
                "retry-slow" => SdkBody::from_body_1_x(Body::slow(&bytes[start..], false)),
                "truncated" if number == 1 => {
                    SdkBody::from(bytes[start..start + (size - start) / 2].to_vec())
                }
                "corrupt" => SdkBody::from(vec![b'y'; size - start]),
                _ => SdkBody::from(bytes[start..].to_vec()),
            };
            Ok(response)
        })
    }
}

async fn copy(fault: &'static str, retries: u32, peers: bool, paced: bool) {
    copy_sized(SIZE, fault, retries, peers, paced).await;
}

async fn copy_sized(size: usize, fault: &'static str, retries: u32, peers: bool, paced: bool) {
    let dir = crate::test_support::tempdir().unwrap();
    let mut extra = vec!["--integrity-checking=transfer=blake3"];
    if paced && fault == "stalled-header-peers" {
        extra.extend(["--resource-limits", "bandwidth=1GiB"]);
    } else if paced {
        extra.extend(["--resource-limits", "bandwidth=16KiB"]);
    }
    let mut engine = super::buffer_tests::planning_engine(&extra);
    engine.options.retries = retries;
    if fault == "paced-link" {
        engine.options.provider_rate = 16 << 10;
    }
    let requests = Arc::new(Mutex::new(Vec::new()));
    let connector = Responses {
        size,
        fault,
        requests: requests.clone(),
    };
    let config = aws_sdk_s3::config::Builder::new()
        .behavior_version_latest()
        .region(aws_sdk_s3::config::Region::new("us-east-1"))
        .credentials_provider(aws_sdk_s3::config::Credentials::new(
            "test", "test", None, None, "fixture",
        ))
        .retry_config(aws_sdk_s3::config::retry::RetryConfig::disabled())
        .http_client(http_client_fn(move |_, _| {
            SharedHttpConnector::new(connector.clone())
        }))
        .build();
    engine.client = Client::from_conf(config);
    let engine = Arc::new(engine);
    let observe = engine.clone();
    let seed = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if peers {
            for _ in 0..32 {
                observe.tuning.reads.completed(
                    size as u64,
                    if fault == "uniform" {
                        Duration::from_secs(3)
                    } else {
                        Duration::from_millis(100)
                    },
                    Instant::now(),
                );
            }
        }
    });
    let bytes = data_sized(size);
    let metadata = Metadata {
        kind: crate::s3::client::ObjectKind::File,
        mode: 0o644,
        uid: unsafe { libc::geteuid() },
        gid: unsafe { libc::getegid() },
        mtime: 1700000000,
        nsec: 0,
        hash: Some(Digest::hash_bytes(HashAlgorithm::Blake3, &bytes).value),
        hash_algorithm: HashAlgorithm::Blake3,
    };
    let object = Object {
        key: "object".into(),
        size: size as u64,
        etag: "\"fixture-v1\"".into(),
        version: None,
        metadata: None,
        checksums: Default::default(),
        mtime: metadata.mtime,
        metageneration: None,
    };
    let root = Arc::new(Root::open(dir.path()).unwrap());
    let path = RelativePath::new(b"destination").unwrap();
    let dropped = Arc::new(Mutex::new(None));
    let initial = if paced && fault != "stalled-header-peers" {
        Some(ByteStream::from(bytes.clone()))
    } else if matches!(fault, "stalled-header" | "stalled-header-peers") {
        None
    } else {
        let mut body = Body::slow(&bytes, fault == "idle");
        if fault == "long-pause" {
            body.delay = Duration::from_secs(120);
            body.ready = Box::pin(tokio::time::sleep(Duration::from_secs(3600)));
        } else if fault == "slow-trickle" {
            body.delay = Duration::from_secs(30);
            body.ready = Box::pin(tokio::time::sleep(Duration::from_secs(30)));
        }
        body.dropped = Some(dropped.clone());
        Some(ByteStream::new(SdkBody::from_body_1_x(body)))
    };
    let started = Instant::now();
    let result = engine
        .download_single(
            &object,
            &root,
            &path,
            (&metadata, None, Default::default()),
            (None, None),
            SingleBody::Request(initial.map(Into::into), None),
        )
        .await;
    let elapsed = started.elapsed();
    seed.await.unwrap();
    let failed = matches!(
        fault,
        "changed" | "corrupt" | "range" | "unreadable-metadata"
    ) || (fault == "long-pause" && retries == 0);
    assert_eq!(result.is_err(), failed, "{fault}: {result:?}");
    if fault == "unreadable-metadata" {
        let message = format!("{:#}", result.as_ref().unwrap_err());
        assert!(message.contains("S3 GET failed"), "{message}");
        assert!(message.contains("Metadata"), "{message}");
    }
    if fault == "stalled-header-peers" {
        assert!(
            elapsed < Duration::from_secs(5),
            "peer recovery should beat the header stall: {elapsed:?}"
        );
    } else if fault == "stalled-header" {
        assert!(
            elapsed >= client::BODY_IDLE_TIMEOUT && elapsed < Duration::from_secs(70),
            "idle timeout should fire at 60s: {elapsed:?}"
        );
    } else if fault == "slow-trickle" {
        assert!(
            elapsed >= Duration::from_secs(1800),
            "steady slow trickle must finish without timeout: {elapsed:?}"
        );
    }
    let expected_requests = if matches!(fault, "stalled-header" | "stalled-header-peers") {
        2
    } else if fault == "long-pause" {
        usize::from(retries > 0)
    } else if retries == 0
        || !peers
        || paced
        || matches!(fault, "uniform" | "slow-trickle" | "paced-link")
    {
        0
    } else if matches!(fault, "truncated" | "throttled") {
        2
    } else {
        1
    };
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), expected_requests, "{fault}: {requests:?}");
    if let Some((offset, sent)) = requests.first() {
        if matches!(
            fault,
            "idle" | "long-pause" | "stalled-header" | "stalled-header-peers"
        ) {
            assert_eq!(*offset, 0);
        } else {
            assert!(*offset >= 16384, "{fault}: processed prefix fetched again");
        }
        // The first body is dropped by the recovery decision. The replacement
        // must not wait for the ordinary 100 ms transport-error backoff.
        if !matches!(
            fault,
            "long-pause" | "stalled-header" | "stalled-header-peers"
        ) {
            assert!(
                *sent - dropped.lock().unwrap().unwrap() < Duration::from_millis(100),
                "{fault}: delayed speculative restart"
            );
        }
    }
    if requests.len() == 2 && !matches!(fault, "stalled-header" | "stalled-header-peers") {
        if fault == "throttled" {
            assert!(requests[1].1 - requests[0].1 >= Duration::from_secs(5));
        }
        assert_eq!(
            requests[1].0, 0,
            "transport error must restart the whole range"
        );
        assert!(
            requests[1].1 - requests[0].1 >= Duration::from_millis(200),
            "transport retry lost its backoff"
        );
    }
    if failed {
        assert!(!dir.path().join("destination").exists());
    } else {
        assert_eq!(
            std::fs::read(dir.path().join("destination")).unwrap(),
            bytes
        );
    }
    assert_eq!(
        std::fs::read_dir(dir.path()).unwrap().count(),
        usize::from(!failed),
        "partial file leaked"
    );
}

#[tokio::test(start_paused = true)]
async fn slow_read_recovery_preserves_contents_and_identity() {
    for size in [SIZE, 256 * 1024] {
        for fault in [
            "ok",
            "changed",
            "retry-slow",
            "idle",
            "corrupt",
            "range",
            "truncated",
        ] {
            copy_sized(
                size,
                fault,
                if fault == "truncated" { 2 } else { 1 },
                true,
                false,
            )
            .await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn paired_range_retry_discards_both_recovery_hashes_and_restarts_the_tree() {
    for key in [None, Some(Key::of(7))] {
        paired_range_retry(key).await;
    }
}

async fn paired_range_retry(key: Option<Key>) {
    let size = SIZE - 13;
    let bytes = data_sized(size);
    let requests = Arc::new(Mutex::new(Vec::new()));
    let connector = Responses {
        size,
        fault: "ok",
        requests: requests.clone(),
    };
    let mut engine = super::buffer_tests::planning_engine(&["--s3-retries", "1"]);
    engine.client = Client::from_conf(
        aws_sdk_s3::config::Builder::new()
            .behavior_version_latest()
            .region(aws_sdk_s3::config::Region::new("us-east-1"))
            .credentials_provider(aws_sdk_s3::config::Credentials::new(
                "test", "test", None, None, "fixture",
            ))
            .retry_config(aws_sdk_s3::config::retry::RetryConfig::disabled())
            .http_client(http_client_fn(move |_, _| {
                SharedHttpConnector::new(connector.clone())
            }))
            .build(),
    );
    let object = Object {
        key: "object".into(),
        size: size as u64,
        etag: "\"fixture-v1\"".into(),
        version: None,
        metadata: None,
        checksums: Default::default(),
        mtime: 0,
        metageneration: None,
    };
    // Truncate the first response after crossing the recovery boundary.
    let part = SIZE / 2;
    let initial = ByteStream::from(vec![b'x'; part + 1]);
    let mut chunks = Vec::new();
    let mut tree = subtrees::Part::new(0, object.size);
    let algorithm = HashAlgorithm::Blake3;
    let check = PartCheck::new(key, algorithm);
    let (first, second) = engine
        .download_fast_range_into(
            &object,
            DownloadSink::Memory(&mut chunks),
            0,
            object.size,
            Some(initial.into()),
            None,
            Some((check, part as u64)),
            Some(&mut tree),
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(requests.lock().unwrap()[0].0, 0);
    assert_eq!(chunks.concat(), bytes);
    for (sum, part) in [(first, &bytes[..part]), (second.unwrap(), &bytes[part..])] {
        let mut expected = check.again(&sum);
        expected.update(part);
        assert_eq!(sum, expected.finish());
        if key.is_none() {
            assert_eq!(sum, Digest::hash_bytes(algorithm, part).value);
        }
    }
    assert_eq!(
        subtrees::merge(&tree.finish(), object.size),
        algorithm.hash(&bytes)
    );
}

#[tokio::test(start_paused = true)]
async fn only_added_bodies_can_enable_the_second_increase() {
    let engine = super::buffer_tests::planning_engine(&["--s3-retries", "0"]);
    let ramp = RangeRamp::new(16);
    let object = Object {
        key: "object".into(),
        size: 20 << 20,
        etag: "\"fixture-v1\"".into(),
        version: None,
        metadata: None,
        checksums: Default::default(),
        mtime: 0,
        metageneration: None,
    };
    let chunk = bytes::Bytes::from(vec![b'x'; 1 << 20]);
    // Even four complete slow responses cannot open sixteen readers.
    // Two of the new readers must sustain the earlier rate.
    assert!(!ramp.sampling(4));
    for (index, (ms, slots)) in [
        (10, 4),
        (10, 8),
        (10, 8),
        (10, 8),
        (20, 8),
        (10, 8),
        (20, 8),
        (10, 16),
    ]
    .into_iter()
    .enumerate()
    {
        let index = index as u64;
        assert!(ramp.sampling(index));
        let delay = Duration::from_millis(ms);
        let body = Body {
            chunks: VecDeque::from(vec![chunk.clone(); 20]),
            delay,
            ready: Box::pin(tokio::time::sleep(delay)),
            dropped: None,
        };
        engine
            .download_fast_range_into(
                &object,
                DownloadSink::Memory(&mut Vec::new()),
                0,
                object.size,
                Some(ByteStream::new(SdkBody::from_body_1_x(body)).into()),
                None,
                None,
                None,
                Some((&ramp, index)),
                None,
            )
            .await
            .unwrap();
        assert_eq!(ramp.slots.available_permits(), slots);
    }
}

#[tokio::test(start_paused = true)]
async fn memory_sink_transport_retry_clears_flushed_batches() {
    // 20 fragments of 4 KiB (80 KiB <= 128 KiB inline limit) flush at least one
    // 16-slice batch into DownloadSink::Memory before the transport error hits.
    struct FailingAfterBatch {
        chunks: VecDeque<bytes::Bytes>,
    }
    impl http_body::Body for FailingAfterBatch {
        type Data = bytes::Bytes;
        type Error = std::io::Error;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            if let Some(chunk) = self.chunks.pop_front() {
                Poll::Ready(Some(Ok(http_body::Frame::data(chunk))))
            } else {
                Poll::Ready(Some(Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "simulated mid-body reset",
                ))))
            }
        }
    }
    let size = 80 * 1024;
    let bytes = data_sized(size);
    let requests = Arc::new(Mutex::new(Vec::new()));
    let connector = Responses {
        size,
        fault: "ok",
        requests: requests.clone(),
    };
    let mut engine = super::buffer_tests::planning_engine(&[
        "--s3-retries",
        "2",
        "--integrity-checking=transfer=blake3",
    ]);
    engine.client = Client::from_conf(
        aws_sdk_s3::config::Builder::new()
            .behavior_version_latest()
            .region(aws_sdk_s3::config::Region::new("us-east-1"))
            .credentials_provider(aws_sdk_s3::config::Credentials::new(
                "test", "test", None, None, "fixture",
            ))
            .retry_config(aws_sdk_s3::config::retry::RetryConfig::disabled())
            .http_client(http_client_fn(move |_, _| {
                SharedHttpConnector::new(connector.clone())
            }))
            .build(),
    );
    let engine = Arc::new(engine);
    let dir = crate::test_support::tempdir().unwrap();
    let root = Arc::new(Root::open(dir.path()).unwrap());
    let path = RelativePath::new(b"destination").unwrap();
    let metadata = Metadata {
        kind: crate::s3::client::ObjectKind::File,
        mode: 0o644,
        uid: unsafe { libc::geteuid() },
        gid: unsafe { libc::getegid() },
        mtime: 1700000000,
        nsec: 0,
        hash: Some(Digest::hash_bytes(HashAlgorithm::Blake3, &bytes).value),
        hash_algorithm: HashAlgorithm::Blake3,
    };
    let object = Object {
        key: "object".into(),
        size: size as u64,
        etag: "\"fixture-v1\"".into(),
        version: None,
        metadata: None,
        checksums: Default::default(),
        mtime: metadata.mtime,
        metageneration: None,
    };
    let initial = ByteStream::new(SdkBody::from_body_1_x(FailingAfterBatch {
        chunks: bytes[..72 * 1024]
            .chunks(4096)
            .map(bytes::Bytes::copy_from_slice)
            .collect(),
    }));
    engine
        .download_single(
            &object,
            &root,
            &path,
            (&metadata, None, Default::default()),
            (None, None),
            SingleBody::Request(Some(initial.into()), None),
        )
        .await
        .unwrap();
    assert_eq!(requests.lock().unwrap().len(), 1);
    assert_eq!(
        std::fs::read(dir.path().join("destination")).unwrap(),
        bytes
    );
}

#[test]
fn inline_download_cancelled_while_placement_queued_does_not_publish() {
    // One blocking thread lets us hold the blocking pool while the inline
    // download queues its placement closure, then cancel before it runs.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let dir = crate::test_support::tempdir().unwrap();
        let destination = dir.path().join("destination");
        std::fs::write(&destination, b"keep-original").unwrap();
        let root = Arc::new(Root::open(dir.path()).unwrap());
        let path = RelativePath::new(b"destination").unwrap();
        let engine = Arc::new(super::buffer_tests::planning_engine(&[]));
        let bytes = b"replacement payload".to_vec();
        let metadata = Metadata {
            kind: crate::s3::client::ObjectKind::File,
            mode: 0o644,
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
            mtime: 1700000000,
            nsec: 0,
            hash: Some(Digest::hash_bytes(HashAlgorithm::Blake3, &bytes).value),
            hash_algorithm: HashAlgorithm::Blake3,
        };
        let object = Object {
            key: "object".into(),
            size: bytes.len() as u64,
            etag: "\"fixture-v1\"".into(),
            version: None,
            metadata: None,
            checksums: Default::default(),
            mtime: metadata.mtime,
            metageneration: None,
        };
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let blocker = tokio::task::spawn_blocking(move || {
            entered_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        entered_rx.recv().unwrap();
        let download_engine = engine.clone();
        let download = tokio::spawn(async move {
            download_engine
                .download_single(
                    &object,
                    &root,
                    &path,
                    (&metadata, None, Default::default()),
                    (None, None),
                    SingleBody::Request(Some(ByteStream::from(bytes).into()), None),
                )
                .await
        });
        // Yield until download_single has verified the body and queued its
        // placement closure behind `blocker`.
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        engine
            .cancelled
            .store(true, std::sync::atomic::Ordering::Release);
        release_tx.send(()).unwrap();
        blocker.await.unwrap();
        assert!(download.await.unwrap().is_err());
        assert_eq!(std::fs::read(&destination).unwrap(), b"keep-original");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    });
}

#[tokio::test(start_paused = true)]
async fn unreadable_metadata_in_replacement_get_reports_header() {
    copy("unreadable-metadata", 3, true, false).await;
}

#[tokio::test(start_paused = true)]
async fn download_throttling_honors_server_delay_before_restarting() {
    copy("throttled", 2, true, false).await;
}

#[tokio::test(start_paused = true)]
async fn a_deliberately_paced_get_is_not_restarted_when_peers_finish() {
    copy("paced-link", 1, true, false).await;
}

#[tokio::test(start_paused = true)]
async fn uniformly_slow_or_retry_disabled_reads_are_not_restarted() {
    copy("uniform", 1, true, false).await;
    copy("ok", 0, true, false).await;
    copy("ok", 1, false, false).await;
    copy("ok", 1, true, true).await;
}

#[tokio::test(start_paused = true)]
async fn stalled_download_without_peers_times_out_and_retries() {
    for size in [SIZE, 256 * 1024] {
        copy_sized(size, "long-pause", 1, false, false).await;
        copy_sized(size, "long-pause", 0, false, false).await;
    }
}

#[tokio::test(start_paused = true)]
async fn slow_download_making_steady_progress_can_take_hours() {
    for size in [SIZE, 256 * 1024] {
        copy_sized(size, "slow-trickle", 0, false, false).await;
    }
}

#[tokio::test(start_paused = true)]
async fn stalled_download_headers_recover_from_peers_and_timeout() {
    copy("stalled-header-peers", 1, true, false).await;
    copy("stalled-header-peers", 1, true, true).await;
    copy("stalled-header", 1, false, false).await;
}

#[tokio::test(start_paused = true)]
async fn direct_download_allows_steady_slow_progress_and_times_out_stalls() {
    use std::os::unix::fs::FileExt;
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("large");
    let size = 256 * 1024 * 1024;
    let file = Arc::new(
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap(),
    );
    file.set_len(size).unwrap();
    let output = writer::Writer::with_readback(file.clone(), size, false).unwrap();
    // macOS uses the buffered path. Linux exercises the production direct-I/O
    // path when the temporary filesystem supports it.
    let bytes = data();
    let offset = size - bytes.len() as u64;
    let object = Object {
        key: "object".into(),
        size,
        etag: "fixture".into(),
        version: None,
        metadata: None,
        checksums: Default::default(),
        mtime: 0,
        metageneration: None,
    };
    let engine = super::buffer_tests::planning_engine(&["--s3-retries", "0"]);
    // 64 chunks of 1 KiB, 30s apart = 1920s inside one DIRECT_CHUNK read.
    let mut steady = Body::slow(&bytes, false);
    steady.delay = Duration::from_secs(30);
    steady.ready = Box::pin(tokio::time::sleep(Duration::from_secs(30)));
    let body = ByteStream::new(SdkBody::from_body_1_x(steady));
    let started = Instant::now();
    let hash = engine
        .download_fast_range(
            &object,
            &output,
            offset,
            bytes.len() as u64,
            Some(body.into()),
            None,
            Some(HashAlgorithm::Blake3),
            None,
        )
        .await
        .unwrap();
    assert!(started.elapsed() >= Duration::from_secs(1800));
    output.finish().await.unwrap();
    let mut actual = vec![0; bytes.len()];
    file.read_exact_at(&mut actual, offset).unwrap();
    assert_eq!(actual, bytes);
    assert_eq!(
        hash,
        Digest::hash_bytes(HashAlgorithm::Blake3, &bytes).value
    );

    // A stalled direct-I/O read with no peers times out at BODY_IDLE_TIMEOUT.
    let output = writer::Writer::with_readback(file.clone(), size, false).unwrap();
    let mut stalled = Body::slow(&bytes, true);
    stalled.delay = Duration::from_secs(120);
    stalled.ready = Box::pin(tokio::time::sleep(Duration::from_secs(3600)));
    let body = ByteStream::new(SdkBody::from_body_1_x(stalled));
    let started = Instant::now();
    let err = engine
        .download_fast_range(
            &object,
            &output,
            offset,
            bytes.len() as u64,
            Some(body.into()),
            None,
            Some(HashAlgorithm::Blake3),
            None,
        )
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("stalled"), "{err:#}");
    assert_eq!(started.elapsed(), client::BODY_IDLE_TIMEOUT);
    output.finish().await.unwrap();
}

/// The bytes would not be missed if the next attempt could write them, but
/// neither can the service do anything about it.
#[tokio::test(start_paused = true)]
async fn a_failed_write_of_a_block_ends_the_range() {
    #[derive(Debug, Clone)]
    struct Unasked;
    impl HttpConnector for Unasked {
        fn call(&self, _: HttpRequest) -> HttpConnectorFuture {
            panic!("requested the range again")
        }
    }
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("object");
    std::fs::write(&path, b"original").unwrap();
    let read_only = || Arc::new(std::fs::File::open(&path).unwrap());
    let size = 4 << 20;
    let mut engine = super::buffer_tests::planning_engine(&["--s3-retries", "3"]);
    engine.client = crate::s3::client::throttling_tests::client(Unasked);
    let object = Object {
        key: "object".into(),
        size,
        etag: "fixture".into(),
        version: None,
        metadata: None,
        checksums: Default::default(),
        mtime: 0,
        metageneration: None,
    };
    // Through the page cache, and directly.
    for left in [0, 2 * size] {
        engine.progress.bytes_total.store(left, Relaxed);
        let output = writer::Writer::with_readback(read_only(), size, false)
            .unwrap()
            .with_direct(read_only())
            .with_cache_room(size);
        let body = ByteStream::from(vec![1; size as usize]);
        let error = engine
            .download_fast_range(
                &object,
                &output,
                0,
                size,
                Some(body.into()),
                None,
                None,
                None,
            )
            .await
            .unwrap_err();
        let failed = error.downcast_ref::<std::io::Error>().unwrap();
        assert_eq!(failed.raw_os_error(), Some(libc::EBADF));
    }
}

/// Other ranges finish while this one is under way, before or after its
/// connection breaks. Every block has to end up where the last attempt put it.
#[tokio::test(start_paused = true)]
async fn a_range_moves_to_the_page_cache_between_blocks_and_after_a_retry() {
    const MIB: usize = 1 << 20;
    enum Step {
        Data(bytes::Bytes),
        Fail,
        Others(Arc<crate::progress::Progress>),
    }
    struct Steps(VecDeque<Step>);
    impl http_body::Body for Steps {
        type Data = bytes::Bytes;
        type Error = std::io::Error;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            loop {
                return Poll::Ready(match self.0.pop_front() {
                    Some(Step::Data(data)) => Some(Ok(http_body::Frame::data(data))),
                    Some(Step::Fail) => Some(Err(std::io::Error::from(
                        std::io::ErrorKind::ConnectionReset,
                    ))),
                    Some(Step::Others(progress)) => {
                        progress.add_bytes(10 * MIB as u64);
                        continue;
                    }
                    None => None,
                });
            }
        }
    }
    let bytes: Vec<u8> = (0..4 * MIB).map(|i| (i / 1024 % 251) as u8 + 1).collect();
    let block = |i: usize| {
        Step::Data(bytes::Bytes::copy_from_slice(
            &bytes[i * MIB..(i + 1) * MIB],
        ))
    };
    #[derive(Clone)]
    struct Retried(Arc<Mutex<Option<Steps>>>);
    impl std::fmt::Debug for Retried {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Retried")
        }
    }
    impl HttpConnector for Retried {
        fn call(&self, _: HttpRequest) -> HttpConnectorFuture {
            let body = self.0.lock().unwrap().take().expect("one retry");
            let mut response =
                HttpResponse::new(206.try_into().unwrap(), SdkBody::from_body_1_x(body));
            let headers = response.headers_mut();
            headers.insert("etag", "fixture");
            headers.insert("content-length", "4194304");
            headers.insert("content-range", "bytes 0-4194303/4194304");
            HttpConnectorFuture::ready(Ok(response))
        }
    }
    for broken_after_the_move in [false, true] {
        let dir = crate::test_support::tempdir().unwrap();
        let create = |name| Arc::new(std::fs::File::create_new(dir.path().join(name)).unwrap());
        let size = bytes.len() as u64;
        let output = writer::Writer::with_readback(create("cached"), size, false)
            .unwrap()
            .with_direct(create("direct"))
            .with_cache_room(8 * MIB as u64);
        let mut engine = super::buffer_tests::planning_engine(&["--s3-retries", "1"]);
        engine
            .progress
            .bytes_total
            .store(size + 10 * MIB as u64, Relaxed);
        let others = || Step::Others(engine.progress.clone());
        let (first, retried) = if broken_after_the_move {
            (
                vec![block(0), others(), block(1), Step::Fail],
                vec![block(0), block(1), block(2), block(3)],
            )
        } else {
            (
                vec![block(0), Step::Fail],
                vec![block(0), block(1), others(), block(2), block(3)],
            )
        };
        let connector = Retried(Arc::new(Mutex::new(Some(Steps(retried.into())))));
        engine.client = Client::from_conf(
            aws_sdk_s3::config::Builder::new()
                .behavior_version_latest()
                .region(aws_sdk_s3::config::Region::new("us-east-1"))
                .credentials_provider(aws_sdk_s3::config::Credentials::new(
                    "test", "test", None, None, "fixture",
                ))
                .http_client(http_client_fn(move |_, _| {
                    SharedHttpConnector::new(connector.clone())
                }))
                .build(),
        );
        let object = Object {
            key: "object".into(),
            size,
            etag: "fixture".into(),
            version: None,
            metadata: None,
            checksums: Default::default(),
            mtime: 0,
            metageneration: None,
        };
        let first = Steps(first.into());
        let hash = engine
            .download_fast_range(
                &object,
                &output,
                0,
                size,
                Some(ByteStream::new(SdkBody::from_body_1_x(first)).into()),
                None,
                Some(HashAlgorithm::Blake3),
                None,
            )
            .await
            .unwrap();
        output.finish().await.unwrap();
        assert_eq!(
            hash,
            Digest::hash_bytes(HashAlgorithm::Blake3, &bytes).value
        );
        let read = |name| std::fs::read(dir.path().join(name)).unwrap();
        let (direct, cached) = (read("direct"), read("cached"));
        let moved = if broken_after_the_move { MIB } else { 2 * MIB };
        assert!(direct == bytes[..moved]);
        if broken_after_the_move {
            assert!(cached == bytes);
        } else {
            assert!(cached[..moved].iter().all(|&b| b == 0) && cached[moved..] == bytes[moved..]);
        }
    }
}

#[tokio::test]
async fn response_read_errors_are_distinct_from_file_and_request_errors() {
    use aws_smithy_runtime_api::client::result::{ConnectorError, SdkError};
    use std::io::{Error, ErrorKind};
    let classify = |error: anyhow::Error| failure_details(&error).unwrap();
    // Read through the same adapter as the direct writer. It wraps the
    // SDK byte stream error inside an io::Error.
    let mut body = ByteStream::new(SdkBody::taken()).into_async_read();
    let error = body.read(&mut [0]).await.unwrap_err();
    assert_eq!(classify(error.into()), ("transport", "yes", None));
    assert_eq!(
        classify(Error::from(ErrorKind::PermissionDenied).into()),
        ("io", "unknown", Some("permission_denied"))
    );
    let reset = ConnectorError::io(Box::new(Error::from(ErrorKind::ConnectionReset)));
    let denied =
        crate::s3::retry::Permanent::connector(anyhow::anyhow!("storage authorization expired"));
    for (failure, retry) in [(reset, "unknown"), (denied, "no")] {
        let error = client::get_error(SdkError::dispatch_failure(failure));
        assert_eq!(classify(error), ("transport", retry, None));
    }
    let source = crate::s3::file_body::ReadFailure(Error::from(ErrorKind::PermissionDenied));
    let failure = SdkError::dispatch_failure(ConnectorError::io(Box::new(source)));
    assert_eq!(
        classify(client::put_error(failure)),
        ("io", "unknown", Some("permission_denied"))
    );
    let error = client::put_error(SdkError::construction_failure("invalid request"));
    assert_eq!(classify(error), ("usage", "no", Some("invalid_input")));
}

/// A range waits before it is requested again, but not once the copy is
/// cancelled.
#[tokio::test(start_paused = true)]
async fn cancellation_ends_the_wait_before_a_range_is_requested_again() {
    #[derive(Debug, Clone)]
    struct Busy;
    impl HttpConnector for Busy {
        fn call(&self, _: HttpRequest) -> HttpConnectorFuture {
            let mut response = HttpResponse::new(503.try_into().unwrap(), SdkBody::empty());
            response.headers_mut().insert("retry-after", "20");
            HttpConnectorFuture::ready(Ok(response))
        }
    }
    let object = Object {
        key: "object".into(),
        size: SIZE as u64,
        etag: "fixture".into(),
        version: None,
        metadata: None,
        checksums: Default::default(),
        mtime: 0,
        metageneration: None,
    };
    let dir = crate::test_support::tempdir().unwrap();
    let file = Arc::new(std::fs::File::create_new(dir.path().join("object")).unwrap());
    file.set_len(SIZE as u64).unwrap();
    let output = writer::Writer::with_readback(file, SIZE as u64, false).unwrap();
    let mut engine = super::buffer_tests::planning_engine(&["--s3-retries", "3"]);
    engine.client = crate::s3::client::throttling_tests::client(Busy);
    let range =
        engine.download_fast_range(&object, &output, 0, SIZE as u64, None, None, None, None);
    tokio::pin!(range);
    let waited = tokio::time::timeout(Duration::from_secs(10), &mut range).await;
    assert!(waited.is_err());
    let cancelled = Instant::now();
    engine
        .cancelled
        .store(true, std::sync::atomic::Ordering::Relaxed);
    engine.cancel_wake.notify_waiters();
    assert!(range.await.is_err());
    assert_eq!(cancelled.elapsed(), Duration::ZERO);
}

/// A GET that fails in a way no resend can fix, such as an expired storage
/// authorization, ends at once; a reset connection is still retried.
#[tokio::test(start_paused = true)]
async fn permanent_get_failures_are_not_retried() {
    use aws_smithy_runtime_api::client::result::ConnectorError;
    #[derive(Debug, Clone)]
    struct Failing {
        permanent: bool,
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }
    impl HttpConnector for Failing {
        fn call(&self, _: HttpRequest) -> HttpConnectorFuture {
            let first = self
                .calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                == 0;
            HttpConnectorFuture::ready(if self.permanent {
                Err(crate::s3::retry::Permanent::connector(anyhow::anyhow!(
                    "storage authorization expired"
                )))
            } else if first {
                Err(ConnectorError::io(Box::new(std::io::Error::from(
                    std::io::ErrorKind::ConnectionReset,
                ))))
            } else {
                let mut response =
                    HttpResponse::new(206.try_into().unwrap(), SdkBody::from(data()));
                let headers = response.headers_mut();
                headers.insert("etag", "fixture");
                headers.insert("content-length", SIZE.to_string());
                headers.insert("content-range", "bytes 0-65535/65536");
                Ok(response)
            })
        }
    }
    let object = Object {
        key: "object".into(),
        size: SIZE as u64,
        etag: "fixture".into(),
        version: None,
        metadata: None,
        checksums: Default::default(),
        mtime: 0,
        metageneration: None,
    };
    for permanent in [true, false] {
        let dir = crate::test_support::tempdir().unwrap();
        let file = Arc::new(std::fs::File::create_new(dir.path().join("object")).unwrap());
        file.set_len(SIZE as u64).unwrap();
        let output = writer::Writer::with_readback(file, SIZE as u64, false).unwrap();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let connector = Failing {
            permanent,
            calls: calls.clone(),
        };
        let mut engine = super::buffer_tests::planning_engine(&["--s3-retries", "3"]);
        engine.client = Client::from_conf(
            aws_sdk_s3::config::Builder::new()
                .behavior_version_latest()
                .region(aws_sdk_s3::config::Region::new("us-east-1"))
                .credentials_provider(aws_sdk_s3::config::Credentials::new(
                    "test", "test", None, None, "fixture",
                ))
                .http_client(http_client_fn(move |_, _| {
                    SharedHttpConnector::new(connector.clone())
                }))
                .build(),
        );
        let started = Instant::now();
        let result = engine
            .download_fast_range(&object, &output, 0, SIZE as u64, None, None, None, None)
            .await;
        let calls = calls.load(std::sync::atomic::Ordering::Relaxed);
        if permanent {
            let message = format!("{:#}", result.unwrap_err());
            assert!(
                message.contains("storage authorization expired"),
                "{message}"
            );
            assert_eq!((calls, started.elapsed()), (1, Duration::ZERO), "{message}");
        } else {
            result.unwrap();
            assert_eq!(calls, 2);
            assert!(started.elapsed() >= Duration::from_millis(100));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn get_small_and_remote_hash_verify_etag_without_if_match_and_retry_stalls() {
    #[derive(Debug, Clone)]
    struct PinnedResponses {
        mode: &'static str,
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }
    impl HttpConnector for PinnedResponses {
        fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
            assert_eq!(request.headers().get("if-match"), None);
            let call = self
                .calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let mode = self.mode;
            HttpConnectorFuture::ready(Ok({
                if mode == "access-denied" {
                    let body = SdkBody::from(
                        "<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>",
                    );
                    return HttpConnectorFuture::ready(Ok(HttpResponse::new(
                        403.try_into().unwrap(),
                        body,
                    )));
                }
                let payload = b"target-bytes".to_vec();
                let body = if mode == "stall" && call == 0 {
                    let mut stalled = Body::slow(&payload, true);
                    stalled.ready = Box::pin(tokio::time::sleep(Duration::from_secs(120)));
                    SdkBody::from_body_1_x(stalled)
                } else {
                    SdkBody::from(payload.clone())
                };
                let mut response = HttpResponse::new(200.try_into().unwrap(), body);
                response.headers_mut().insert(
                    "etag",
                    if mode == "etag-mismatch" {
                        "\"other\""
                    } else {
                        "\"expected\""
                    },
                );
                if mode == "version-mismatch" {
                    response.headers_mut().insert("x-amz-version-id", "v2");
                }
                response
                    .headers_mut()
                    .insert("content-length", payload.len().to_string());
                response
            }))
        }
    }

    let payload = b"target-bytes";

    for mode in [
        "etag-mismatch",
        "version-mismatch",
        "access-denied",
        "stall",
    ] {
        let object = Object {
            key: "object".into(),
            size: payload.len() as u64,
            etag: "\"expected\"".into(),
            version: (mode == "version-mismatch").then(|| "v1".into()),
            metadata: None,
            checksums: Default::default(),
            mtime: 0,
            metageneration: None,
        };
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let connector = PinnedResponses {
            mode,
            calls: calls.clone(),
        };
        let mut engine = super::buffer_tests::planning_engine(&["--s3-retries", "2"]);
        engine.client = Client::from_conf(
            aws_sdk_s3::config::Builder::new()
                .behavior_version_latest()
                .region(aws_sdk_s3::config::Region::new("us-east-1"))
                .credentials_provider(aws_sdk_s3::config::Credentials::new(
                    "test", "test", None, None, "fixture",
                ))
                .retry_config(aws_sdk_s3::config::retry::RetryConfig::disabled())
                .http_client(http_client_fn(move |_, _| {
                    SharedHttpConnector::new(connector.clone())
                }))
                .build(),
        );

        let engine = Arc::new(engine);
        let small = engine.get_small(&object, None, None).await;
        if mode == "stall" {
            assert_eq!(small.unwrap(), payload);
            assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 2);
        } else {
            let err = format!("{:#}", small.unwrap_err());
            if mode == "access-denied" {
                assert!(err.contains("AccessDenied"), "lost service error: {err}");
            }
            assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 1);
        }

        calls.store(0, std::sync::atomic::Ordering::Relaxed);
        let hashed = engine.remote_hash_as(&object, HashAlgorithm::Blake3).await;
        if mode == "stall" {
            assert_eq!(
                hashed.unwrap(),
                Digest::hash_bytes(HashAlgorithm::Blake3, payload).value
            );
            assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 2);
        } else {
            let err = format!("{:#}", hashed.unwrap_err());
            if mode == "access-denied" {
                assert!(err.contains("AccessDenied"), "lost service error: {err}");
            }
            assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 1);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_compared_download_holds_its_request_slot_while_paced() {
    let dir = crate::test_support::tempdir().unwrap();
    let root = Arc::new(Root::open(dir.path()).unwrap());
    let path = RelativePath::new(b"destination").unwrap();
    let mut engine = super::buffer_tests::planning_engine(&["--performance-tuning=s3-requests=1"]);
    engine.bandwidth = Some(crate::bwlimit::BandwidthLimit::new(1));
    let engine = Arc::new(engine);
    let metadata = Metadata {
        kind: crate::s3::client::ObjectKind::File,
        mode: 0o644,
        uid: unsafe { libc::geteuid() },
        gid: unsafe { libc::getegid() },
        mtime: 10,
        nsec: 0,
        hash: None,
        hash_algorithm: HashAlgorithm::Blake3,
    };
    let object = Object {
        key: "object".into(),
        size: 12,
        etag: "selected".into(),
        version: None,
        metadata: None,
        checksums: Default::default(),
        mtime: metadata.mtime,
        metageneration: None,
    };
    let body = ComparedBody {
        bytes: b"target-bytes".to_vec(),
        _space: engine.comparison_space(object.size, true).unwrap(),
    };
    let mut permit = engine.tuning.requests.acquire().await;
    permit.completed(object.size);
    let copy = engine.download_single(
        &object,
        &root,
        &path,
        (&metadata, None, Default::default()),
        (None, None),
        SingleBody::Compared(body, permit),
    );
    tokio::pin!(copy);
    assert!(futures_util::poll!(&mut copy).is_pending());
    let limit = engine.bandwidth.as_ref().unwrap();
    assert_eq!(limit.reservations.load(Relaxed), 1);
    let next = engine.tuning.requests.acquire();
    tokio::pin!(next);
    assert!(futures_util::poll!(&mut next).is_pending());
    assert!(!dir.path().join("destination").exists());
    tokio::time::advance(Duration::from_secs(15)).await;
    assert_eq!(copy.await.unwrap(), Some(object.size));
    assert!(futures_util::poll!(&mut next).is_ready());
    assert_eq!(limit.reservations.load(Relaxed), 1);
    assert_eq!(
        std::fs::read(dir.path().join("destination")).unwrap(),
        b"target-bytes"
    );
}

/// Serves `object` or ranges of it. The first request for the range at `slow` gets
/// 128 KiB a second and all others 100 times that. The second request for it
/// breaks off.
#[derive(Debug, Clone)]
struct SlowRange {
    object: bytes::Bytes,
    slow: usize,
    requests: Arc<Mutex<Vec<usize>>>,
}
impl HttpConnector for SlowRange {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let range = request.headers().get("range").map(str::to_owned);
        let (start, last) = match &range {
            Some(range) => {
                let range = range.strip_prefix("bytes=").unwrap();
                let (start, last) = range.split_once('-').unwrap();
                (start.parse().unwrap(), last.parse().unwrap())
            }
            None => (0, self.object.len() - 1),
        };
        self.requests.lock().unwrap().push(start);
        let of_slow = |start: &&usize| (self.slow..self.slow + (4 << 20)).contains(*start);
        let requests = self.requests.lock().unwrap();
        let earlier = requests.iter().filter(of_slow).count() - usize::from(of_slow(&&start));
        let mut bytes = self.object.slice(start..=last);
        if of_slow(&&start) && earlier == 1 {
            bytes.truncate(bytes.len() / 2);
        }
        let slow = of_slow(&&start) && earlier == 0;
        let delay = Duration::from_millis(if slow { 500 } else { 5 });
        let chunks = (0..bytes.len()).step_by(64 << 10);
        let chunks = chunks.map(|at| bytes.slice(at..bytes.len().min(at + (64 << 10))));
        let body = Body {
            chunks: chunks.collect(),
            delay,
            ready: Box::pin(tokio::time::sleep(delay)),
            dropped: None,
        };
        let status = if range.is_some() { 206 } else { 200 };
        let body = SdkBody::from_body_1_x(body);
        let mut response = HttpResponse::new(status.try_into().unwrap(), body);
        let headers = response.headers_mut();
        headers.insert("etag", "\"fixture-v1\"");
        headers.insert("content-length", (last + 1 - start).to_string());
        if range.is_some() {
            let total = self.object.len();
            headers.insert("content-range", format!("bytes {start}-{last}/{total}"));
        }
        HttpConnectorFuture::ready(Ok(response))
    }
}

/// One range gets hardly any of the path. Others take over what is behind it, so the
/// copy does not wait half a minute for it. Once the answer to one of them has broken
/// off, it goes on from there.
#[tokio::test(start_paused = true)]
async fn others_take_over_from_a_range_that_crawls() {
    const PART: usize = 4 << 20;
    // From 256 MiB on, ranges are written directly where the filesystem can.
    for size in [12 * PART, 64 * PART] {
        let dir = crate::test_support::tempdir().unwrap();
        let path = dir.path().join("object");
        let file = Arc::new(
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)
                .unwrap(),
        );
        file.set_len(size as u64).unwrap();
        let output = writer::Writer::with_readback(file.clone(), size as u64, false).unwrap();
        let direct = output.direct();
        let bytes = bytes::Bytes::from(data_sized(size));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let connector = SlowRange {
            object: bytes.clone(),
            slow: 5 * PART,
            requests: requests.clone(),
        };
        let mut engine = super::buffer_tests::planning_engine(&["--s3-retries", "1"]);
        engine.client = crate::s3::client::throttling_tests::client(connector);
        engine.tuning.observe_control(Duration::from_millis(20));
        engine.tuning.configure(12, 64, false);
        let progress = engine.progress.clone();
        progress.bytes_total.store(12 * PART as u64, Relaxed);
        let left = progress.clone();
        engine
            .tuning
            .follow_requests(move || (left.bytes_left(), left.files_left()));
        let object = Object {
            key: "object".into(),
            size: size as u64,
            etag: "\"fixture-v1\"".into(),
            version: None,
            metadata: None,
            checksums: Default::default(),
            mtime: 0,
            metageneration: None,
        };
        let started = Instant::now();
        let ranges = (0..12).map(|i| {
            let hash = Some(HashAlgorithm::Blake3);
            engine.download_fast_range(
                &object,
                &output,
                (i * PART) as u64,
                PART as u64,
                None,
                None,
                hash,
                None,
            )
        });
        let hashes = futures_util::future::try_join_all(ranges).await.unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
        output.finish().await.unwrap();
        let written = std::fs::read(&path).unwrap();
        for (i, hash) in hashes.into_iter().enumerate() {
            let part = i * PART..(i + 1) * PART;
            assert!(written[part.clone()] == bytes[part.clone()], "{i}");
            let expected = Digest::hash_bytes(HashAlgorithm::Blake3, &bytes[part]);
            assert_eq!(hash, expected.value, "{i}");
        }
        let requests = requests.lock().unwrap();
        let slow: Vec<_> = requests
            .iter()
            .filter(|start| (5 * PART..6 * PART).contains(*start))
            .collect();
        // Nothing may have come when the first one took over, and direct writes wait for a
        // whole megabyte.
        let again = slow[1..].iter().filter(|start| ***start == 5 * PART);
        assert!(again.count() <= 1 + usize::from(direct), "{requests:?}");
        assert!((14..24).contains(&requests.len()), "{requests:?}");
        assert_eq!(engine.progress.bytes_left(), 0);
    }
}

/// A comparison reads the ranges of a large object side by side. If enough of
/// them show that one is slow, that goes on over another connection, and starts
/// over once this breaks off. The hash still is that of the whole object, and
/// nothing counts as copied.
#[tokio::test(start_paused = true)]
async fn a_comparison_hashes_the_ranges_of_a_large_object() {
    const PART: usize = 8 << 20;
    for (parts, etag, options) in [
        (10, "\"fixture-v1\"", ["--s3-retries=2"].as_slice()),
        (5, "\"fixture-v1\"", &["--s3-retries=2"]),
        (5, "\"other\"", &["--performance-tuning=s3-requests=2"]),
    ] {
        let bytes = bytes::Bytes::from(data_sized(parts * PART + 123));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let connector = SlowRange {
            object: bytes.clone(),
            slow: 2 * PART,
            requests: requests.clone(),
        };
        let mut engine = super::buffer_tests::planning_engine(options);
        engine.client = crate::s3::client::throttling_tests::client(connector);
        engine.tuning.observe_control(Duration::from_millis(20));
        engine.tuning.configure(12, 64, false);
        // Requests of the copy would go again at once if they were slow.
        engine.tuning.follow_requests(|| (0, 0));
        let progress = engine.progress.clone();
        progress.bytes_total.store(bytes.len() as u64, Relaxed);
        let object = Object {
            key: "object".into(),
            size: bytes.len() as u64,
            etag: etag.into(),
            version: None,
            metadata: None,
            checksums: Default::default(),
            mtime: 0,
            metageneration: None,
        };
        let hash = Arc::new(engine)
            .remote_hash_as(&object, HashAlgorithm::Blake3)
            .await;
        let requests = requests.lock().unwrap();
        let of_slow = requests.iter().copied().filter(|start| start / PART == 2);
        let of_slow: Vec<_> = of_slow.collect();
        if etag == "\"other\"" {
            // The range that failed says why, and no more are asked for.
            let error = format!("{:#}", hash.unwrap_err());
            assert!(error.contains("ETag differs"), "{error}");
            assert!(requests.len() <= 2, "{requests:?}");
        } else {
            let expected = Digest::hash_bytes(HashAlgorithm::Blake3, &bytes);
            assert_eq!(hash.unwrap(), expected.value);
            let again = if parts == 10 { 2 } else { 0 };
            assert_eq!(requests.len(), parts + 1 + again, "{requests:?}");
            assert_eq!(of_slow.len(), 1 + again, "{requests:?}");
            assert_eq!([of_slow[0], of_slow[again]], [2 * PART; 2]);
            assert!(again == 0 || of_slow[1] > 2 * PART, "{requests:?}");
        }
        assert_eq!(progress.bytes_left(), bytes.len() as u64);
    }
}

/// What a comparison downloads counts towards a bandwidth limit, with one
/// request as with several.
#[test]
fn a_comparison_keeps_to_a_bandwidth_limit() {
    const MIB: usize = 1 << 20;
    for (size, requested) in [(6 * MIB, 1), (20 * MIB, 3)] {
        let bytes = bytes::Bytes::from(data_sized(size));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let connector = SlowRange {
            object: bytes.clone(),
            slow: size,
            requests: requests.clone(),
        };
        let mut engine = super::buffer_tests::planning_engine(&[]);
        engine.client = crate::s3::client::throttling_tests::client(connector);
        engine.bandwidth = Some(crate::bwlimit::BandwidthLimit::new(MIB as u64));
        let object = Object {
            key: "object".into(),
            size: size as u64,
            etag: "\"fixture-v1\"".into(),
            version: None,
            metadata: None,
            checksums: Default::default(),
            mtime: 0,
            metageneration: None,
        };
        // The limit goes by the real clock, so each virtual one has to start
        // with it.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        let took = runtime.block_on(async {
            let started = Instant::now();
            let engine = Arc::new(engine);
            let hash = engine.remote_hash_as(&object, HashAlgorithm::Blake3);
            hash.await.unwrap();
            started.elapsed().as_secs_f64()
        });
        assert_eq!(requests.lock().unwrap().len(), requested);
        let usual = (size / MIB) as f64;
        assert!(
            (usual - 0.5..usual + 0.5).contains(&took),
            "{usual}: {took}"
        );
    }
}

/// A download of four bytes with the retries of a copy.
async fn get(copy: &crate::s3::stall::tests::Copy, retries: u32) -> Result<String> {
    let mut engine = super::buffer_tests::planning_engine(&[]);
    engine.client = copy.client.clone();
    engine.options.retries = retries;
    let object = Object {
        key: "key".into(),
        size: 4,
        etag: "\"x\"".into(),
        version: None,
        metadata: None,
        checksums: Default::default(),
        mtime: 0,
        metageneration: None,
    };
    let engine = Arc::new(engine);
    engine.remote_hash_as(&object, HashAlgorithm::Blake3).await
}

async fn stands_still(reply: crate::s3::stall::tests::Reply, at: u64, error: &str) {
    let copy = crate::s3::stall::tests::Copy::new(move |_, _| reply);
    tokio::select! {
        result = get(&copy, 100) => panic!("{result:?}"),
        () = copy.said.until(at + 5) => {}
    }
    let (second, message) = copy.said.once();
    assert!((at - 1..=at + 2).contains(&second), "{second} {message}");
    let end = format!("1 failed and is being tried again. Last error: {error}");
    assert!(message.ends_with(&end), "{message}");
}

/// The headers of an answer are not what a download is for.
#[tokio::test(start_paused = true)]
async fn a_download_that_breaks_after_its_headers_stands_still() {
    let reply = crate::s3::stall::tests::Reply::Breaks;
    stands_still(reply, 10, "a connection was lost").await;
}

/// It takes a minute until syq gives the first attempt up.
#[tokio::test(start_paused = true)]
async fn a_download_that_hangs_after_its_headers_stands_still() {
    let reply = crate::s3::stall::tests::Reply::Silent;
    stands_still(reply, 70, "there was no connection or no answer in time").await;
}

#[tokio::test(start_paused = true)]
async fn a_download_without_an_answer_stands_still() {
    let reply = crate::s3::stall::tests::Reply::Never;
    stands_still(reply, 70, "there was no connection or no answer in time").await;
}

#[tokio::test(start_paused = true)]
async fn a_download_that_went_again_leaves_nothing_behind() {
    use crate::s3::stall::tests::{Copy, Reply};
    let copy = Copy::new(|request, at| match (request.method(), at) {
        ("GET", 0) => Reply::Breaks,
        ("GET", _) => Reply::After(1),
        _ => Reply::After(50),
    });
    get(&copy, 10).await.unwrap();
    // This one needs long for its answer.
    assert!(copy.head().await);
    assert_eq!(copy.said.all(), []);
}
