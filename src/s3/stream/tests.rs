use super::*;
use crate::{
    cli::Args,
    descriptor_copy::{controls::Controls, report::Report},
};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{Seek, SeekFrom, Write},
    sync::{atomic::AtomicUsize, Mutex},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

mod late;

#[derive(Default)]
struct Store {
    objects: BTreeMap<String, Vec<u8>>,
    parts: BTreeMap<(String, usize), Vec<u8>>,
    aborted: usize,
}
async fn serve(
    mut socket: tokio::net::TcpStream,
    store: Arc<Mutex<Store>>,
    active: Arc<AtomicUsize>,
    maximum: Arc<AtomicUsize>,
) {
    let mut headers = Vec::new();
    while !headers.ends_with(b"\r\n\r\n") {
        headers.push(socket.read_u8().await.unwrap());
        assert!(headers.len() < 65536);
    }
    let headers = String::from_utf8(headers).unwrap();
    let mut lines = headers.lines();
    let request: Vec<_> = lines.next().unwrap().split_whitespace().collect();
    let method = request[0];
    let uri = url::Url::parse(&format!("http://fixture{}", request[1])).unwrap();
    let key = uri.path().to_owned();
    let fields: BTreeMap<_, _> = lines
        .filter_map(|s| s.split_once(':'))
        .map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    let length = fields
        .get("content-length")
        .map_or(0, |v| v.parse::<usize>().unwrap());
    let mut body = vec![0; length];
    socket.read_exact(&mut body).await.unwrap();
    // Metadata requests share the same ceiling as payload requests.
    let count = active.fetch_add(1, Relaxed) + 1;
    maximum.fetch_max(count, Relaxed);
    tokio::time::sleep(Duration::from_millis(5)).await;
    let (status, body, extra) = {
        let mut store = store.lock().unwrap();
        let query: BTreeMap<_, _> = uri.query_pairs().collect();
        match method {
            "POST" if query.contains_key("uploads") => (200, b"<InitiateMultipartUploadResult><UploadId>fixture</UploadId></InitiateMultipartUploadResult>".to_vec(), String::new()),
            // As Google Cloud Storage does.
            "PUT" if fields.contains_key("x-goog-copy-source") => {
                assert_eq!(fields["x-goog-copy-source-generation"], "7");
                let source = percent_encoding::percent_decode_str(&fields["x-goog-copy-source"]);
                let source = source.decode_utf8().unwrap();
                let copied = store.objects[&format!("/{source}")].clone();
                store.objects.insert(key.clone(), copied);
                (200, b"<CopyObjectResult><ETag>\"fixture\"</ETag></CopyObjectResult>".to_vec(), String::new())
            }
            "PUT" if key.ends_with("/bad") => (500, b"<Error><Code>InternalError</Code></Error>".to_vec(), String::new()),
            "PUT" => {
                if let Some(number) = query.get("partNumber") {
                    store.parts.insert((key.clone(), number.parse().unwrap()), body);
                } else { store.objects.insert(key.clone(), body); }
                (200, Vec::new(), "ETag: \"fixture\"\r\n".into())
            }
            "POST" => {
                let bytes: Vec<u8> = store.parts.iter().filter(|((k,_),_)| k == &key).flat_map(|(_,v)| v.clone()).collect();
                store.objects.insert(key.clone(), bytes);
                store.parts.retain(|(k,_),_| k != &key);
                (200, b"<CompleteMultipartUploadResult><ETag>\"fixture\"</ETag></CompleteMultipartUploadResult>".to_vec(), "x-goog-generation: 7\r\n".into())
            }
            "DELETE" if query.contains_key("versionId") => {
                store.objects.remove(&key).unwrap();
                (204, Vec::new(), String::new())
            }
            "DELETE" => {
                store.parts.retain(|(k,_),_| k != &key);
                store.aborted += 1;
                (204, Vec::new(), String::new())
            }
            "HEAD" if !store.objects.contains_key(&key) => (404, Vec::new(), String::new()),
            "HEAD" => {
                let size = store.objects[&key].len();
                (200, Vec::new(), format!("Content-Length: {size}\r\nETag: \"fixture\"\r\n"))
            }
            "GET" => {
                let bytes = &store.objects[&key];
                let (start,end) = fields["range"].strip_prefix("bytes=").unwrap().split_once('-').unwrap();
                let (start,end) = (start.parse::<usize>().unwrap(), end.parse::<usize>().unwrap());
                (206, bytes[start..=end].to_vec(), format!("Content-Range: bytes {start}-{end}/{}\r\nETag: \"fixture\"\r\n", bytes.len()))
            }
            other => panic!("unexpected {other} {uri}"),
        }
    };
    active.fetch_sub(1, Relaxed);
    let length = if method == "HEAD" {
        String::new()
    } else {
        format!("Content-Length: {}\r\n", body.len())
    };
    socket
        .write_all(
            format!("HTTP/1.1 {status} Fixture\r\nConnection: close\r\n{extra}{length}\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    socket.write_all(&body).await.unwrap();
}
fn arguments(upload: bool) -> Args {
    let argv = if upload {
        vec![
            "cp",
            "--quiet",
            "--src-fd",
            "0",
            "--to",
            "s3://fixture",
            "--as",
            "object",
        ]
    } else {
        vec![
            "cp",
            "--quiet",
            "object",
            "--from",
            "s3://fixture",
            "--as-fd",
            "1",
        ]
    };
    Args::parse_args(&argv.into_iter().map(Into::into).collect::<Vec<_>>()).unwrap()
}
fn input(bytes: &[u8]) -> File {
    let mut f = tempfile::tempfile().unwrap();
    f.write_all(bytes).unwrap();
    f.seek(SeekFrom::Start(0)).unwrap();
    f
}
async fn copy(
    session: &Session,
    key: &str,
    file: File,
    upload: bool,
    commit: Option<File>,
) -> Result<()> {
    let args = arguments(upload);
    let controls = Controls::new(&args, Report::start(&args)?);
    copy_with(&controls, session, key, file, upload, commit).await
}
async fn copy_with(
    controls: &Controls,
    session: &Session,
    key: &str,
    file: File,
    upload: bool,
    commit: Option<File>,
) -> Result<()> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let descriptor = Descriptor::owned(file, upload, cancelled.clone())?;
    let commit = commit
        .map(|f| Descriptor::owned(f, true, cancelled.clone()))
        .transpose()?;
    let mut options = session.options.clone();
    options.route = if upload {
        super::super::Route::Upload
    } else {
        super::super::Route::Download
    };
    let plan = Plan {
        session,
        options,
        controls,
        key: key.into(),
        target: key.into(),
        placement: Default::default(),
        source_meta: None,
    };
    execute(
        &plan,
        upload.then_some(Source::Descriptor(0)),
        Some(descriptor),
        commit,
        cancelled,
        None,
        None,
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_multipart_does_not_hold_the_signer_for_a_sibling() {
    use crate::s3::authorization::{Authorization, Signer, Unsigned};
    use std::os::unix::net::UnixStream;
    let args = arguments(true);
    let controls = Controls::new(&args, Report::start(&args).unwrap());
    let mut options = args.storage.options.clone().unwrap();
    options.part_size = 4096;
    options.automatic_part_size = false;
    options.retries = 0;
    let http = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut signer = Signer::fixture(authorization_request(
        &args,
        &options,
        "object",
        crate::cli::Existence::Any,
    ));
    signer.configuration.endpoint = format!("http://{}", http.local_addr().unwrap());
    let (client, mut server) = UnixStream::pair().unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let authorization = Arc::new(Authorization::new(
        options.bucket.clone(),
        signer.configuration.clone(),
        client,
    ));
    let signed = std::thread::spawn(move || {
        crate::destination::storage::serve_signing(&mut server, &signer, || false)
    });
    let store = Arc::new(Mutex::new(Store::default()));
    let saved = store.clone();
    let service = tokio::spawn(async move {
        let (mut socket, _) = http.accept().await.unwrap();
        let mut headers = Vec::new();
        while !headers.ends_with(b"\r\n\r\n") {
            headers.push(socket.read_u8().await.unwrap());
            assert!(headers.len() < 65536);
        }
        assert!(headers.starts_with(b"POST /fixture/object/big?"));
        socket
            .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        drop(socket);
        serve(
            http.accept().await.unwrap().0,
            saved,
            Arc::default(),
            Arc::default(),
        )
        .await;
    });
    let session = Session::connect(
        options.clone(),
        &controls,
        2,
        2,
        usize::MAX,
        Some(authorization.clone()),
    )
    .await
    .unwrap();
    let plan = |key: &str| Plan {
        session: &session,
        options: options.clone(),
        controls: &controls,
        key: key.into(),
        target: key.into(),
        placement: Default::default(),
        source_meta: None,
    };
    let big = plan("object/big");
    let small = plan("object/small");
    let first = session.prepare(&big, None, true).await.unwrap();
    let second = session.prepare(&small, None, true).await.unwrap();
    authorization.finish().await.unwrap();
    for (plan, prepared, data) in [(&big, first, &[1; 4096][..]), (&small, second, &b"ok"[..])] {
        let cancelled = Arc::new(AtomicBool::new(false));
        let source = Descriptor::owned(input(data), true, cancelled.clone()).unwrap();
        let result = execute(plan, None, Some(source), None, cancelled, None, prepared).await;
        if plan.key.ends_with("/big") {
            let error = result.unwrap_err();
            assert!(
                format!("{error:#}").contains("prepare multipart stream upload"),
                "{error:#}"
            );
        } else {
            result.unwrap();
        }
    }
    assert!(authorization
        .authorize(vec![Unsigned::new("PUT", "object/extra")])
        .is_err());
    signed.join().unwrap().unwrap();
    service.await.unwrap();
    assert_eq!(
        store.lock().unwrap().objects["/fixture/object/small"],
        b"ok"
    );
}

/// On Google Cloud Storage, a large object that must be new needs signatures after it is
/// complete. The signer stays until then, and no longer.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_object_on_google_keeps_the_signer_until_it_is_complete() {
    use crate::s3::authorization::{Authorization, Request, Signer, Unsigned};
    use std::os::unix::net::UnixStream;
    let http = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", http.local_addr().unwrap());
    let known = format!("{endpoint}=storage.googleapis.com");
    std::env::set_var("SYQ_TEST_S3_KNOWN_AS", known);
    let store = Arc::new(Mutex::new(Store::default()));
    let saved = store.clone();
    tokio::spawn(async move {
        loop {
            let socket = http.accept().await.unwrap().0;
            let serve = serve(socket, saved.clone(), Arc::default(), Arc::default());
            tokio::spawn(serve);
        }
    });
    let args = arguments(true);
    let mut options = args.storage.options.clone().unwrap();
    options.endpoint = Some(endpoint.clone());
    options.part_size = 4096;
    options.automatic_part_size = false;
    options.retries = 0;
    for size in [2, 10_000] {
        // A stream of a mapping tells its size only when it runs.
        for (known, pipeline) in [(true, false), (false, false), (false, true)] {
            let case = format!("{size} {known} {pipeline}");
            let controls = Controls::new(&args, Report::start(&args).unwrap());
            let request = Request {
                endpoint: Some(endpoint.clone()),
                conditional: true,
                ..authorization_request(&args, &options, "object", crate::cli::Existence::Any)
            };
            let mut signer = Signer::fixture(request);
            signer.configuration.endpoint = endpoint.clone();
            let (client, mut server) = UnixStream::pair().unwrap();
            server
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let authorization = Arc::new(Authorization::new(
                options.bucket.clone(),
                signer.configuration.clone(),
                client,
            ));
            let signed = std::thread::spawn(move || {
                crate::destination::storage::serve_signing(&mut server, &signer, || false)
            });
            let session = Session::connect(
                options.clone(),
                &controls,
                1,
                1,
                usize::MAX,
                Some(authorization.clone()),
            )
            .await
            .unwrap();
            // As --into-new has found that nothing is there.
            session.container_is_new.store(true, Relaxed);
            let plan = Plan {
                session: &session,
                options: session.options.clone(),
                controls: &controls,
                key: "object/new".into(),
                target: "object/new".into(),
                placement: Default::default(),
                source_meta: None,
            };
            let length = known.then_some(size as u64);
            let prepared = session.prepare(&plan, length, pipeline).await.unwrap();
            authorization.finish().await.unwrap();
            // Without the signer, it is better not complete.
            let signed_so_far = authorization.signed_so_far();
            let mut completes = signed_so_far.iter().filter(|r| r.method == "POST");
            assert!(completes.all(|r| r.query.contains_key("uploads")), "{case}");
            let more = Unsigned::new("HEAD", "object/more");
            // Only what is sent at once has all its signatures now.
            let waits = !known || size > 4096;
            assert_eq!(authorization.authorize(vec![more]).is_ok(), waits, "{case}");
            let data: Vec<u8> = (0..size).map(|i| i as u8).collect();
            let cancelled = Arc::new(AtomicBool::new(false));
            let source = Descriptor::owned(input(&data), true, cancelled.clone()).unwrap();
            let result = execute(&plan, None, Some(source), None, cancelled, None, prepared);
            result.await.unwrap();
            let last = Unsigned::new("HEAD", "object/last");
            assert!(authorization.authorize(vec![last]).is_err(), "{case}");
            assert_eq!(signed.join().unwrap().unwrap(), None, "{case}");
            let mut store = store.lock().unwrap();
            let objects = std::mem::take(&mut store.objects);
            let expected = BTreeMap::from([("/fixture/object/new".to_owned(), data)]);
            assert!(objects == expected, "{case} {:?}", objects.keys());
            assert!(store.parts.is_empty(), "{case}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn entries_share_s3_admission_and_failed_producer_does_not_cancel_client() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let store = Arc::new(Mutex::new(Store::default()));
    let maximum = Arc::new(AtomicUsize::new(0));
    let server = {
        let (store, maximum) = (store.clone(), maximum.clone());
        tokio::spawn(async move {
            let active = Arc::new(AtomicUsize::new(0));
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    socket = listener.accept() => {
                        tasks.spawn(serve(socket.unwrap().0, store.clone(), active.clone(), maximum.clone()));
                    }
                    task = tasks.join_next(), if !tasks.is_empty() => { task.unwrap().unwrap(); }
                }
            }
        })
    };
    let client = Client::from_conf(
        aws_sdk_s3::config::Builder::new()
            .behavior_version_latest()
            .region(aws_sdk_s3::config::Region::new("us-east-1"))
            .credentials_provider(aws_sdk_s3::config::Credentials::new(
                "fixture", "fixture", None, None, "fixture",
            ))
            .endpoint_url(&endpoint)
            .force_path_style(true)
            .retry_config(aws_sdk_s3::config::retry::RetryConfig::disabled())
            .request_checksum_calculation(
                aws_sdk_s3::config::RequestChecksumCalculation::WhenRequired,
            )
            .build(),
    );
    let mut args = Args::parse_args(
        &[
            "cp",
            "--quiet",
            "--src-fd",
            "0",
            "--to",
            "s3://fixture",
            "--as",
            "object",
            "--performance-tuning=s3-requests=8",
        ]
        .into_iter()
        .map(Into::into)
        .collect::<Vec<_>>(),
    )
    .unwrap();
    // The CLI rejects duplicate control keys today; exercise the shared
    // executor when tuning and an enclosing session ceiling are both present.
    args.transfer.resource_limits = Some(crate::advanced::ResourceLimits {
        s3_requests: Some(1),
        ..Default::default()
    });
    let controls = Controls::new(&args, Report::start(&args).unwrap());
    let mut options = args.storage.options.unwrap();
    options.endpoint = Some(endpoint);
    options.part_size = 8; // The independent fixture accepts tiny multipart parts.
    (options.concurrency, options.automatic_concurrency) = (2, false);
    options.automatic_part_size = false;
    // Uploads retry in syq's own loop; fail the 500 fixture key at once.
    options.retries = 0;
    let session = Session {
        source_version: SourceVersion::new(&options, false),
        container_is_new: AtomicBool::new(false),
        authorization: None,
        client,
        options: options.clone(),
        interrupt: tokio::sync::watch::Sender::new(false),
        cancellation: Arc::default(),
        window: Arc::new(Window::new(
            &options,
            3,
            usize::MAX,
            controls.s3_requests,
            controls.s3_request_limit,
        )),
        objects: tokio::sync::Semaphore::new(3).into(),
        bandwidth: None,
        content_md5: Default::default(),
    };
    let free = session.window.free();
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::try_join!(
            copy(&session, "a", input(b"abcdefghijklmnopqrstuvw"), true, None),
            copy(
                &session,
                "b",
                input(b"123456789012345678901234567890"),
                true,
                None
            ),
            copy(&session, "c", input(b"short"), true, None),
        )
        .unwrap();
        let outputs = [tempfile::tempfile().unwrap(), tempfile::tempfile().unwrap()];
        tokio::try_join!(
            copy(&session, "a", outputs[0].try_clone().unwrap(), false, None),
            copy(&session, "b", outputs[1].try_clone().unwrap(), false, None),
        )
        .unwrap();
        use std::os::unix::fs::FileExt;
        let mut got = [0; 23];
        outputs[0].read_exact_at(&mut got, 0).unwrap();
        assert_eq!(&got, b"abcdefghijklmnopqrstuvw");
        let (failed, healthy) = tokio::join!(
            copy(
                &session,
                "a",
                input(b"uncommitted partial archive"),
                true,
                Some(input(b""))
            ),
            copy(
                &session,
                "next",
                input(b"another completed archive"),
                true,
                None
            ),
        );
        assert!(format!("{:#}", failed.unwrap_err()).contains("commit"));
        healthy.unwrap();
        assert!(copy(
            &session,
            "bad",
            input(b"failed transport archive"),
            true,
            None
        )
        .await
        .is_err());
        copy(&session, "last", input(b"still usable"), true, None)
            .await
            .unwrap();
    })
    .await
    .expect("S3 part admission must not deadlock");
    let state = store.lock().unwrap();
    assert_eq!(state.objects["/fixture/a"], b"abcdefghijklmnopqrstuvw");
    assert_eq!(state.objects["/fixture/last"], b"still usable");
    assert!(state.parts.is_empty());
    assert_eq!(state.aborted, 2);
    assert_eq!(maximum.load(Relaxed), 1);
    assert_eq!(session.window.free(), free);
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn accept_existing_retries_stalled_comparison_body() {
    use aws_smithy_runtime_api::client::{
        http::{http_client_fn, HttpConnector, HttpConnectorFuture, SharedHttpConnector},
        orchestrator::{HttpRequest, HttpResponse},
    };
    use aws_smithy_types::body::SdkBody;
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct StallingBody {
        first: Option<bytes::Bytes>,
        sleep: Pin<Box<tokio::time::Sleep>>,
    }
    impl http_body::Body for StallingBody {
        type Data = bytes::Bytes;
        type Error = aws_smithy_types::body::Error;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            if let Some(chunk) = self.first.take() {
                return Poll::Ready(Some(Ok(http_body::Frame::data(chunk))));
            }
            match self.sleep.as_mut().poll(cx) {
                Poll::Ready(()) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            }
        }
    }

    #[derive(Debug, Clone)]
    struct MockComparison {
        calls: Arc<AtomicUsize>,
        second_etag: &'static str,
    }
    impl HttpConnector for MockComparison {
        fn call(&self, _request: HttpRequest) -> HttpConnectorFuture {
            let call = self.calls.fetch_add(1, Relaxed);
            let second_etag = self.second_etag;
            HttpConnectorFuture::ready(Ok({
                let payload = b"same-payload";
                let (body, etag) = if call == 0 {
                    (
                        SdkBody::from_body_1_x(StallingBody {
                            first: Some(bytes::Bytes::from_static(b"same")),
                            sleep: Box::pin(tokio::time::sleep(Duration::from_secs(120))),
                        }),
                        "\"existing\"",
                    )
                } else {
                    (SdkBody::from(&payload[..]), second_etag)
                };
                let mut response = HttpResponse::new(200.try_into().unwrap(), body);
                response.headers_mut().insert("etag", etag);
                response
                    .headers_mut()
                    .insert("content-length", payload.len().to_string());
                response
            }))
        }
    }

    let payload = b"same-payload";
    let digest =
        crate::hashing::Digest::hash_bytes(crate::hashing::HashAlgorithm::Blake3, payload).value;
    let args = Args::parse_args(
        &[
            "cp",
            "--quiet",
            "--src-fd",
            "0",
            "--to",
            "s3://fixture",
            "--as",
            "object",
            "--if-exists=error-if-different",
            "--s3-retries",
            "2",
        ]
        .into_iter()
        .map(Into::into)
        .collect::<Vec<_>>(),
    )
    .unwrap();
    let controls = Controls::new(&args, Report::start(&args).unwrap());
    let options = args.storage.options.unwrap();

    for (second_etag, expect_ok) in [("\"existing\"", true), ("\"replaced\"", false)] {
        let calls = Arc::new(AtomicUsize::new(0));
        let connector = MockComparison {
            calls: calls.clone(),
            second_etag,
        };
        let client = Client::from_conf(
            aws_sdk_s3::config::Builder::new()
                .behavior_version_latest()
                .region(aws_sdk_s3::config::Region::new("us-east-1"))
                .credentials_provider(aws_sdk_s3::config::Credentials::new(
                    "fixture", "fixture", None, None, "fixture",
                ))
                .retry_config(aws_sdk_s3::config::retry::RetryConfig::disabled())
                .http_client(http_client_fn(move |_, _| {
                    SharedHttpConnector::new(connector.clone())
                }))
                .build(),
        );
        let session = Session {
            source_version: SourceVersion::new(&options, false),
            container_is_new: AtomicBool::new(false),
            authorization: None,
            client: client.clone(),
            options: options.clone(),
            interrupt: tokio::sync::watch::Sender::new(false),
            cancellation: Arc::default(),
            window: Arc::new(Window::new(&options, 1, 1, None, None)),
            objects: tokio::sync::Semaphore::new(2).into(),
            bandwidth: None,
            content_md5: Default::default(),
        };
        let plan = Plan {
            session: &session,
            controls: &controls,
            options: options.clone(),
            placement: crate::descriptor_copy::StreamPlacement::default(),
            key: "object".into(),
            target: "object".into(),
            source_meta: None,
        };
        let mut metadata_update = None;
        let result = accept_existing(
            &client,
            &plan,
            &[(Some(digest.clone()), payload.len() as u64)],
            None,
            &mut metadata_update,
        )
        .await;
        assert_eq!(calls.load(Relaxed), 2);
        if expect_ok {
            result.unwrap();
        } else {
            assert!(
                format!("{:#}", result.unwrap_err()).contains("changed during comparison"),
                "expected changed-ETag rejection"
            );
        }
    }
}

/// What requests to a `Service` have done.
#[derive(Debug, Default)]
struct Seen {
    asked: AtomicUsize,
    active: AtomicUsize,
    most: AtomicUsize,
    refused: AtomicUsize,
    parts: Mutex<BTreeMap<usize, Vec<u8>>>,
}
/// A service that takes `each` for a request, or if they share a path, for each
/// one after the other.
#[derive(Clone, Debug)]
struct Service {
    object: Arc<Vec<u8>>,
    each: Duration,
    path: Option<Arc<tokio::sync::Mutex<()>>>,
    /// It refuses more requests at once.
    accepts: usize,
    seen: Arc<Seen>,
}
impl aws_smithy_runtime_api::client::http::HttpConnector for Service {
    fn call(
        &self,
        request: aws_smithy_runtime_api::client::orchestrator::HttpRequest,
    ) -> aws_smithy_runtime_api::client::http::HttpConnectorFuture {
        use aws_smithy_runtime_api::client::{
            http::HttpConnectorFuture, orchestrator::HttpResponse,
        };
        use aws_smithy_types::body::SdkBody;
        let service = self.clone();
        HttpConnectorFuture::new(async move {
            let reply = |body: Vec<u8>, headers: &[(&'static str, String)]| {
                let mut reply = HttpResponse::new(200.try_into().unwrap(), SdkBody::from(body));
                for (name, value) in headers {
                    reply.headers_mut().insert(*name, value.clone());
                }
                Ok(reply)
            };
            let etag = ("etag", "\"fixture\"".to_owned());
            let uri = url::Url::parse(request.uri()).unwrap();
            let query: BTreeMap<_, _> = uri.query_pairs().into_owned().collect();
            let part = query.get("partNumber").map(|n| n.parse().unwrap());
            match request.method() {
                "HEAD" => {
                    let length = service.object.len().to_string();
                    return reply(Vec::new(), &[etag, ("content-length", length)]);
                }
                "POST" if query.contains_key("uploads") => {
                    return reply(b"<InitiateMultipartUploadResult><UploadId>id</UploadId></InitiateMultipartUploadResult>".to_vec(), &[]);
                }
                "POST" => {
                    return reply(b"<CompleteMultipartUploadResult><ETag>\"fixture\"</ETag></CompleteMultipartUploadResult>".to_vec(), &[]);
                }
                _ => {}
            }
            let seen = &service.seen;
            seen.asked.fetch_add(1, Relaxed);
            let active = seen.active.fetch_add(1, Relaxed) + 1;
            if active > service.accepts {
                tokio::time::sleep(Duration::from_millis(1)).await;
                seen.active.fetch_sub(1, Relaxed);
                seen.refused.fetch_add(1, Relaxed);
                // As the interceptor of a real client does.
                super::super::tuning::attempted(Some(503), Duration::ZERO);
                let body = SdkBody::from("<Error><Code>SlowDown</Code></Error>");
                return Ok(HttpResponse::new(503.try_into().unwrap(), body));
            }
            seen.most.fetch_max(active, Relaxed);
            {
                let _turn = match &service.path {
                    Some(path) => Some(path.lock().await),
                    None => None,
                };
                tokio::time::sleep(service.each).await;
            }
            seen.active.fetch_sub(1, Relaxed);
            super::super::tuning::attempted(Some(200), Duration::ZERO);
            if let Some(number) = part {
                let body = request.body().bytes().unwrap().to_vec();
                seen.parts.lock().unwrap().insert(number, body);
                return reply(Vec::new(), &[etag]);
            }
            let range = request.headers().get("range").unwrap();
            let (start, end) = range["bytes=".len()..].split_once('-').unwrap();
            let (start, end): (usize, usize) = (start.parse().unwrap(), end.parse().unwrap());
            let body = service.object[start..=end].to_vec();
            let range = format!("bytes {start}-{end}/{}", service.object.len());
            let length = body.len().to_string();
            reply(
                body,
                &[etag, ("content-range", range), ("content-length", length)],
            )
        })
    }
}
fn service(parts: usize, part: usize, each: Duration, path: bool) -> (Service, Session) {
    let object: Vec<u8> = (0..parts * part - 5).map(|i| (i / 977) as u8).collect();
    let service = Service {
        object: Arc::new(object),
        each,
        path: path.then(Arc::default),
        accepts: usize::MAX,
        seen: Arc::default(),
    };
    let session = session(&service, part);
    (service, session)
}
fn session(service: &Service, part: usize) -> Session {
    let client = super::super::upload_send::tests::client(
        service.clone(),
        aws_sdk_s3::config::Credentials::new("a", "b", None, None, "fixture"),
    );
    let mut options = arguments(false).storage.options.unwrap();
    (options.part_size, options.automatic_part_size) = (part as u64, false);
    Session {
        source_version: SourceVersion::new(&options, false),
        container_is_new: AtomicBool::new(false),
        authorization: None,
        client,
        window: Arc::new(Window::new(&options, 1, 1, None, None)),
        options,
        interrupt: tokio::sync::watch::Sender::new(false),
        cancellation: Arc::default(),
        objects: tokio::sync::Semaphore::new(1).into(),
        bandwidth: None,
        content_md5: Default::default(),
    }
}

#[tokio::test]
async fn multipart_releases_the_input_before_waiting_for_commit() {
    use std::os::fd::OwnedFd;
    let (store, session) = service(3, 4096, Duration::ZERO, false);
    let (mut producer, input) = tokio::net::UnixStream::pair().unwrap();
    let (commit, mut acknowledge) = std::io::pipe().unwrap();
    let transfer = copy(
        &session,
        "object",
        File::from(OwnedFd::from(input.into_std().unwrap())),
        true,
        Some(File::from(OwnedFd::from(commit))),
    );
    let finish = async move {
        producer.write_all(&store.object).await.unwrap();
        producer.shutdown().await.unwrap();
        // Wait for syq to close its end before allowing it to publish.
        assert_eq!(producer.read(&mut [0]).await.unwrap(), 0);
        acknowledge.write_all(b"C").unwrap();
        drop(acknowledge);
    };
    let (copied, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(transfer, finish)
    })
    .await
    .expect("syq held the payload open while waiting for commit");
    copied.unwrap();
    assert_eq!(store.seen.parts.lock().unwrap().len(), 3);
}

#[tokio::test(start_paused = true)]
async fn fixed_callbacks_wait_for_part_space_before_sending_start() {
    use crate::descriptor_broker::receive_message;
    for upload in [true, false] {
        let (store, session) = service(2, 128 * 1024, Duration::from_secs(3), false);
        let args = arguments(upload);
        let controls = Controls::new(&args, Report::start(&args).unwrap());
        let (payload, peer) =
            crate::stream_mapping::Payload::fixed_for_test(controls.progress.clone());
        peer.set_nonblocking(true).unwrap();
        let prepared = (!upload).then(|| {
            Prepared::Download(Box::new(
                HeadObjectOutput::builder()
                    .content_length(store.object.len() as i64)
                    .e_tag("\"fixture\"")
                    .build(),
            ))
        });
        // Other callbacks own all the memory. Starting a new one now
        // would let it take a lock they need before it can move data.
        let held = session
            .window
            .enter()
            .room(session.window.free())
            .await
            .unwrap();
        let transfer = session.callback(
            "object".into(),
            upload,
            controls.into(),
            payload.into(),
            Arc::default(),
            prepared,
        );
        tokio::pin!(transfer);
        assert!(futures_util::poll!(&mut transfer).is_pending());
        assert_eq!(
            receive_message(&peer, 1).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        drop(held);
        assert!(futures_util::poll!(&mut transfer).is_pending());
        let (marker, pipes) = receive_message(&peer, 1).unwrap();
        assert_eq!(marker, b"S");
        assert_eq!(pipes.len(), 2);
        session.interrupt();
        drop(pipes);
        drop(peer);
        assert!(transfer.await.is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn pending_streams_follow_request_capacity_and_stop_together() {
    let (_, session) = service(5, 4096, Duration::from_secs(3), false);
    for requests in [32, 512, 16] {
        session.window.requests.configure(requests, 4096, false);
        assert_eq!(session.queued(), 2 * requests);
    }

    // Both streams are waiting for room. Interrupting the copy must
    // wake both without waiting for a timer or returning the permit.
    let _hold = session.objects.acquire().await.unwrap();
    let mut both = std::pin::pin!(async {
        tokio::join!(
            copy(&session, "a", input(b""), false, None),
            copy(&session, "b", input(b"upload"), true, None),
        )
    });
    tokio::select! {
        biased;
        _ = &mut both => panic!("a stream started without an object permit"),
        _ = std::future::ready(()) => (),
    }
    let now = tokio::time::Instant::now();
    session.interrupt();
    let (a, b) = both.await;
    for result in [a, b] {
        assert_eq!(result.unwrap_err().to_string(), "stream cancelled");
    }
    assert_eq!(now.elapsed(), Duration::ZERO);
}

/// Where each connection is slow, a stream uses many. On a path that one part
/// after the other fills, it goes back to about as many as it started with.
#[tokio::test(start_paused = true)]
async fn a_stream_uses_as_many_requests_as_pay() {
    use std::io::Read;
    const PART: usize = 4096;
    for upload in [false, true] {
        for path in [false, true] {
            let each = Duration::from_millis(if path { 10 } else { 200 });
            let (service, session) = service(1500, PART, each, path);
            let mut file = input(if upload { &service.object } else { b"" });
            let other = file.try_clone().unwrap();
            copy(&session, "object", other, upload, None).await.unwrap();
            let most = service.seen.most.load(Relaxed);
            let limit = session.window.requests.limit();
            if path {
                assert!(most <= 16, "{most} at once, {upload}");
                assert!(limit <= 9, "{limit} at the end, {upload}");
            } else {
                assert!(most > 48, "{most} at once, {upload}");
            }
            let mut got = Vec::new();
            if upload {
                let parts = std::mem::take(&mut *service.seen.parts.lock().unwrap());
                assert!(parts.keys().copied().eq(1..=1500));
                let (last, all) = (&parts[&1500], parts.values().rev().skip(1));
                assert!(last.len() < PART && all.into_iter().all(|part| part.len() == PART));
                got = parts.into_values().flatten().collect();
            } else {
                file.seek(SeekFrom::Start(0)).unwrap();
                file.read_to_end(&mut got).unwrap();
            }
            assert!(got == *service.object, "{upload} {path}");
        }
    }
}

/// A service that refuses some of the requests gets fewer, and all the parts.
#[tokio::test(start_paused = true)]
async fn a_stream_makes_do_with_the_requests_that_are_accepted() {
    use std::io::Read;
    for upload in [false, true] {
        let (service, _) = service(1500, 4096, Duration::from_millis(200), false);
        let service = Service {
            accepts: 12,
            ..service
        };
        let session = session(&service, 4096);
        let mut file = input(if upload { &service.object } else { b"" });
        let other = file.try_clone().unwrap();
        copy(&session, "object", other, upload, None).await.unwrap();
        let refused = service.seen.refused.load(Relaxed);
        assert!((1..300).contains(&refused), "{refused} refused, {upload}");
        let mut got = Vec::new();
        if upload {
            let parts = std::mem::take(&mut *service.seen.parts.lock().unwrap());
            got = parts.into_values().flatten().collect();
        } else {
            file.seek(SeekFrom::Start(0)).unwrap();
            file.read_to_end(&mut got).unwrap();
        }
        assert!(got == *service.object, "{upload}");
    }
}

/// Objects of many sizes go through the same few buffers.
#[tokio::test(start_paused = true)]
async fn small_downloads_of_any_size_reuse_buffers() {
    let (_, first) = service(1, 4096, Duration::from_millis(1), false);
    for size in 1..50 {
        let (service, mut session) = service(1, size * 1000, Duration::from_millis(1), false);
        (
            session.options.part_size,
            session.options.automatic_part_size,
        ) = (16 << 20, true);
        session.window = first.window.clone();
        let output = tempfile::tempfile().unwrap();
        let other = output.try_clone().unwrap();
        copy(&session, "object", other, false, None).await.unwrap();
        assert_eq!(
            output.metadata().unwrap().len(),
            service.object.len() as u64
        );
        assert_eq!(first.window.left(), 1);
    }
}

/// The client of a stream tells the request limit that a service refuses.
#[tokio::test]
async fn a_refusal_lowers_the_request_limit() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(socket.read_u8().await.unwrap());
            }
            let reply = b"HTTP/1.1 503 Slow Down\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
            socket.write_all(reply).await.unwrap();
        }
    });
    let args = arguments(false);
    let controls = Controls::new(&args, Report::start(&args).unwrap());
    let mut options = args.storage.options.unwrap();
    options.endpoint = Some(endpoint);
    options.region = Some("us-east-1".into());
    options.retries = 0;
    // Nothing from the environment, as for any prefix but `s3`.
    options.prefix = "fixture".into();
    options.credentials = Some(super::super::prefix::Credentials {
        access_key_id: "fixture".into(),
        secret_access_key: "fixture".into(),
        session_token: None,
    });
    let session = Session::connect(options, &controls, 1, 1, usize::MAX, None)
        .await
        .unwrap();
    assert_eq!(session.window.requests.limit(), 8);
    let output = tempfile::tempfile().unwrap();
    let copied = copy(&session, "object", output, false, None).await;
    assert!(copied.is_err());
    let limit = session.window.requests.limit();
    assert!(limit < 8, "{limit} after a refusal");
    server.abort();
}

/// Parts that a reader leaves waiting take memory, so few more are asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reader_that_stalls_stops_a_stream_from_asking_for_more() {
    use std::{io::Read, os::fd::OwnedFd};
    // One part is more than the pipe holds, even after it was enlarged.
    let (service, session) = service(24, 2 << 20, Duration::from_millis(5), false);
    let (mut reader, writer) = std::io::pipe().unwrap();
    let writer = File::from(OwnedFd::from(writer));
    let read = async {
        // It asks for ten if they come in order, and else for as many as a slow
        // one may hold up.
        while service.seen.asked.load(Relaxed) < 10 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let asked = service.seen.asked.load(Relaxed);
        let got = tokio::task::spawn_blocking(move || {
            let mut got = Vec::new();
            reader.read_to_end(&mut got).unwrap();
            got
        });
        (asked, got.await.unwrap())
    };
    let copied = copy(&session, "object", writer, false, None);
    let (copied, (asked, got)) = tokio::join!(copied, read);
    copied.unwrap();
    assert!(got == *service.object);
    assert!((10..=16).contains(&asked), "{asked} asked for");
}

/// Not once for the answer that has broken off and again for the wait after it.
#[tokio::test(start_paused = true)]
async fn a_failed_download_counts_once() {
    use crate::s3::stall::tests::{most_again, Copy, Reply};
    // No data comes. Syq waits a minute for some each time.
    let broken = Copy::new(|_, _| Reply::Silent);
    let (_, mut session) = service(1, 4096, Duration::ZERO, false);
    session.client = broken.client.clone();
    let output = tempfile::tempfile().unwrap();
    let copied = copy(&session, "object", output, false, None);
    assert_eq!(most_again(200, copied).await, 1);

    let args = arguments(true);
    let controls = Controls::new(&args, Report::start(&args).unwrap());
    let plan = Plan {
        session: &session,
        controls: &controls,
        options: session.options.clone(),
        placement: Default::default(),
        key: "object".into(),
        target: "object".into(),
        source_meta: None,
    };
    let parts = [(Some(String::new()), 4)];
    let mut update = None;
    let compared = accept_existing(&session.client, &plan, &parts, None, &mut update);
    assert_eq!(most_again(200, compared).await, 1);
}
