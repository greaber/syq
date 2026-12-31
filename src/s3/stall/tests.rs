use super::*;
use crate::s3::{
    cancel::{Cancellation, Sleep},
    client::{
        long_response_timeouts, request_timeouts, upload_config, without_sdk_retries, Headers,
        Throttling,
    },
};
use aws_sdk_s3::{
    config::{
        retry::RetryConfig, Credentials, Region, RequestChecksumCalculation, SharedAsyncSleep,
    },
    primitives::ByteStream,
    Client,
};
use aws_smithy_runtime_api::client::http::{
    http_client_fn, HttpConnector, HttpConnectorFuture, SharedHttpConnector,
};

const RETRIES: u32 = 99;

/// What the service does with a request that arrives so many seconds after the start.
#[derive(Clone, Copy, Debug)]
enum Reply {
    Status(u16),
    /// The connection fails with this error of the system.
    Error(i32),
    /// It takes the body, and answers after so many seconds with 200.
    After(u64),
    /// No answer comes, as if there were no connection.
    Never,
    /// It answers, and the connection breaks before the end of the body.
    Broken,
}
type Script = Arc<dyn Fn(&HttpRequest, u64) -> Reply + Send + Sync>;

#[derive(Clone)]
struct Service {
    start: Instant,
    script: Script,
}
impl std::fmt::Debug for Service {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("service")
    }
}
impl HttpConnector for Service {
    fn call(&self, mut request: HttpRequest) -> HttpConnectorFuture {
        let reply = (self.script)(&request, self.start.elapsed().as_secs());
        HttpConnectorFuture::new(async move {
            let ok = |status: u16, body| HttpResponse::new(status.try_into().unwrap(), body);
            match reply {
                Reply::Error(code) => Err(ConnectorError::io(
                    io::Error::from_raw_os_error(code).into(),
                )),
                Reply::Status(status) => Ok(ok(status, SdkBody::empty())),
                Reply::Never => std::future::pending().await,
                Reply::Broken => Ok(ok(200, SdkBody::from_body_1_x(Breaks))),
                Reply::After(seconds) => {
                    let body = request.body_mut();
                    while std::future::poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx))
                        .await
                        .is_some()
                    {}
                    tokio::time::sleep(Duration::from_secs(seconds)).await;
                    Ok(ok(200, SdkBody::empty()))
                }
            }
        })
    }
}
struct Breaks;
impl Body for Breaks {
    type Data = Bytes;
    type Error = io::Error;
    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        Poll::Ready(Some(Err(io::ErrorKind::ConnectionReset.into())))
    }
}
/// Gives a byte whenever so many seconds have passed.
struct Slow {
    every: u64,
    left: u32,
    next: Pin<Box<tokio::time::Sleep>>,
}
impl Slow {
    fn body(every: u64, left: u32) -> ByteStream {
        let next = Box::pin(tokio::time::sleep(Duration::from_secs(every)));
        ByteStream::from_body_1_x(Self { every, left, next })
    }
}
impl Body for Slow {
    type Data = Bytes;
    type Error = io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        if self.left == 0 {
            return Poll::Ready(None);
        }
        std::task::ready!(std::future::Future::poll(self.next.as_mut(), cx));
        self.left -= 1;
        self.next = Box::pin(tokio::time::sleep(Duration::from_secs(self.every)));
        Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"x")))))
    }
    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.left.into())
    }
}

/// A copy, and what it has said with the second at which it did.
struct Copy {
    client: Client,
    said: Arc<Mutex<Vec<(u64, String)>>>,
    start: Instant,
    watch: Arc<Watch>,
}
impl Copy {
    fn new(script: impl Fn(&HttpRequest, u64) -> Reply + Send + Sync + 'static) -> Self {
        Self::with(HashMap::new, script)
    }
    fn with(
        sockets: impl Fn() -> Sockets + Send + Sync + 'static,
        script: impl Fn(&HttpRequest, u64) -> Reply + Send + Sync + 'static,
    ) -> Self {
        let start = Instant::now();
        let said = Arc::<Mutex<Vec<_>>>::default();
        let record = said.clone();
        let tell = move |message| {
            let at = start.elapsed().as_secs();
            record.lock().unwrap().push((at, message));
        };
        let watch = Watch::with(tell, sockets, RETRIES);
        let script = Arc::new(script);
        let service = Service { start, script };
        let transport = http_client_fn(move |_, _| SharedHttpConnector::new(service.clone()));
        let cancellation = Arc::<Cancellation>::default();
        let mut headers = Headers::default();
        headers.stall = Some(watch.clone());
        let config = aws_sdk_s3::config::Builder::new()
            .behavior_version_latest()
            .region(Region::new("us-east-1"))
            .credentials_provider(Credentials::new("test", "test", None, None, "fixture"))
            .retry_config(RetryConfig::standard().with_max_attempts(RETRIES + 1))
            .retry_partition(crate::s3::retry::partition())
            .retry_classifier(Throttling)
            .timeout_config(request_timeouts())
            .request_checksum_calculation(RequestChecksumCalculation::WhenRequired)
            .sleep_impl(SharedAsyncSleep::new(Sleep(cancellation.clone())))
            .interceptor(headers)
            .http_client(crate::s3::cancel::client(transport, cancellation));
        Self {
            client: Client::from_conf(config.build()),
            said,
            start,
            watch,
        }
    }
    async fn head(&self, key: &str) -> bool {
        let head = self.client.head_object().bucket("bucket").key(key);
        head.send().await.is_ok()
    }
    async fn upload(&self, key: &str, body: ByteStream) -> bool {
        let put = self
            .client
            .put_object()
            .bucket("bucket")
            .key(key)
            .body(body);
        let put = put.customize().config_override(upload_config());
        put.send().await.is_ok()
    }
    async fn copy_inside(&self) -> bool {
        let copy = self.client.copy_object().bucket("bucket").key("key");
        let copy = copy.copy_source("bucket/source").customize();
        let copy = copy.config_override(long_response_timeouts());
        copy.send().await.is_ok()
    }
    /// Until so many seconds after the start.
    async fn until(&self, second: u64) {
        tokio::time::sleep_until(self.start + Duration::from_secs(second)).await;
    }
    fn said(&self) -> Vec<(u64, String)> {
        self.said.lock().unwrap().clone()
    }
}
fn refused(_: &HttpRequest, _: u64) -> Reply {
    Reply::Error(libc::ECONNREFUSED)
}

#[tokio::test(start_paused = true)]
async fn a_stalled_copy_says_so_once_and_again_after_it_has_recovered() {
    // It fails for half a minute, twice.
    let copy = Copy::new(|_, at| match at {
        2..30 | 62..90 => Reply::Error(libc::EADDRNOTAVAIL),
        _ => Reply::Status(200),
    });
    for begins in [2, 62] {
        copy.until(begins).await;
        let heads = (0..32).map(|key| copy.head(["a", "b"][key % 2]));
        // Two keys, so that requests for the same one count once.
        assert!(futures_util::future::join_all(heads)
            .await
            .iter()
            .all(|ok| *ok));
        copy.until(begins + 60).await;
    }
    let said = copy.said();
    let text = "s: 2 requests failed and are being tried again. Last error: this machine has no free network port for another connection";
    assert_eq!(said.len(), 2, "{said:?}");
    for ((at, message), began) in said.iter().zip([2, 62]) {
        assert!((began + 9..=began + 12).contains(at), "{said:?}");
        assert!(message.starts_with("no progress for 1"), "{message}");
        assert!(message.ends_with(text), "{message}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_copy_that_goes_on_says_nothing_about_requests_that_fail() {
    let copy = Copy::new(|request, at| match request.uri().contains("bad") {
        true => refused(request, at),
        false => Reply::Status(404),
    });
    let others = async {
        for second in 0..60 {
            copy.until(second).await;
            assert!(!copy.head("good").await);
        }
    };
    tokio::select! {
        _ = copy.head("bad") => panic!("it still has retries"),
        () = others => {}
    }
    assert!(copy.said().is_empty(), "{:?}", copy.said());
}

#[tokio::test(start_paused = true)]
async fn quiet_work_is_no_stall() {
    // A copy inside the service takes minutes. A few failures beside it are no reason
    // to say anything soon.
    let copy = Copy::new(|request, at| match request.method() {
        "PUT" => Reply::After(300),
        _ if at < 40 => refused(request, at),
        _ => Reply::Status(200),
    });
    let (copied, found) = tokio::join!(copy.copy_inside(), copy.head("key"));
    assert!(copied && found);
    assert_eq!(copy.said(), []);

    // An upload waits for its source, such as a slow disk or a bandwidth limit.
    let copy = Copy::new(|_, _| Reply::After(1));
    assert!(copy.upload("key", Slow::body(200, 3)).await);
    assert_eq!(copy.said(), []);

    // The transport waits for a connection, which it says itself.
    let copy = Copy::new(|_, _| Reply::Never);
    tokio::select! {
        _ = copy.upload("key", ByteStream::from_static(b"data")) => panic!("no answer comes"),
        () = copy.until(85) => {}
    }
    assert_eq!(copy.said(), []);

    // Nothing is under way for some minutes.
    let copy = Copy::new(|_, _| Reply::Status(200));
    copy.until(400).await;
    assert!(copy.head("key").await);
    assert_eq!(copy.said(), []);
}

/// The connection has taken the whole body, and sends it for minutes.
#[tokio::test(start_paused = true)]
async fn an_upload_that_still_moves_is_no_stall() {
    let start = Instant::now();
    let sockets = move || HashMap::from([((7, 7), start.elapsed().as_secs().min(200))]);
    let copy = Copy::with(sockets, |request, at| match request.method() {
        "PUT" => Reply::After(400),
        // One failure does not mean that the others stand still.
        _ if at < 5 => refused(request, at),
        _ => Reply::Status(200),
    });
    let upload = copy.upload("key", ByteStream::from_static(b"data"));
    let (stored, found) = tokio::join!(upload, copy.head("key"));
    assert!(stored && found);
    // Until then it moved.
    let said = copy.said();
    assert_eq!(said.len(), 1, "{said:?}");
    let (at, message) = &said[0];
    assert!((260..=262).contains(at), "{said:?}");
    let text = ": the service has not answered 1 upload, and nothing more reaches it.";
    assert!(message.contains(text), "{message}");
}

/// Bytes that are sent in vain are no progress.
#[tokio::test(start_paused = true)]
async fn a_service_that_takes_all_and_fails_is_a_stall() {
    let start = Instant::now();
    let sockets = move || HashMap::from([((7, 7), start.elapsed().as_secs())]);
    let copy = Copy::with(sockets, |_, _| Reply::Status(500));
    let upload = async {
        loop {
            assert!(!copy.upload("key", ByteStream::from_static(b"data")).await);
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    };
    tokio::select! {
        () = upload => {}
        () = copy.until(60) => {}
    }
    let said = copy.said();
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].0 <= 12, "{said:?}");
    let text = "1 request failed and is being tried again. Last error: the service answered with an error (HTTP 500)";
    assert!(said[0].1.ends_with(text), "{said:?}");
}

#[tokio::test(start_paused = true)]
async fn requests_that_time_out_count_from_when_they_were_sent() {
    let copy = Copy::new(|_, _| Reply::Never);
    tokio::select! {
        _ = copy.head("key") => panic!("it still has retries"),
        () = copy.until(100) => {}
    }
    let said = copy.said();
    assert_eq!(said.len(), 1, "{said:?}");
    assert!((60..=62).contains(&said[0].0), "{said:?}");
    assert!(said[0].1.starts_with("no progress for 6"), "{said:?}");
    assert!(said[0].1.contains(TIMED_OUT), "{said:?}");
}

#[tokio::test(start_paused = true)]
async fn a_download_that_breaks_off_waits_as_well() {
    let copy = Copy::new(|_, at| match at {
        0..5 => Reply::Broken,
        _ => Reply::Never,
    });
    let get = async |range: &str| {
        let get = copy.client.get_object().bucket("bucket").key("key");
        let get = get.range(range).send().await.unwrap();
        get.body.collect().await
    };
    assert!(get("bytes=0-99").await.is_err());
    assert!(get("bytes=100-199").await.is_err());
    assert_eq!(copy.watch.shared.failing.load(Relaxed), 2);
    assert_eq!(copy.watch.sum(|counters| &counters.short), 0);
    copy.until(12).await;
    let said = copy.said();
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].1.contains("2 requests failed"), "{said:?}");
    assert!(said[0].1.ends_with(LOST), "{said:?}");
    // The rest of a range is the same request. If it is given up, it waits no more.
    copy.until(20).await;
    tokio::select! {
        _ = get("bytes=50-99") => panic!("no answer comes"),
        () = copy.until(25) => {}
    }
    assert_eq!(copy.watch.shared.failing.load(Relaxed), 1);
    copy.until(70).await;
    assert_eq!(copy.watch.shared.failing.load(Relaxed), 0);
}

#[tokio::test(start_paused = true)]
async fn a_copy_says_so_only_so_often() {
    // It goes on for a moment every 40 seconds.
    let copy = Copy::new(|request, at| match at % 40 {
        0 | 1 => Reply::Status(200),
        _ => refused(request, at),
    });
    let gone = async {
        loop {
            let head = copy.client.head_object().bucket("bucket").key("key");
            let _ = head
                .customize()
                .config_override(without_sdk_retries())
                .send()
                .await;
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    };
    tokio::select! {
        () = gone => {}
        () = copy.until(1200) => {}
    }
    let said = copy.said();
    assert_eq!(said.len(), MOST_NOTICES as usize, "{said:?}");
    let ends = |message: &str| message.ends_with(". Syq won't report this again");
    let last: Vec<_> = said.iter().map(|(_, message)| ends(message)).collect();
    assert_eq!(last, [false, false, false, false, true], "{said:?}");
}

/// The copy goes on without it then, and may be busy with something else.
#[tokio::test(start_paused = true)]
async fn a_request_without_retries_left_holds_nothing_up() {
    let watch = Watch::with(|_| (), HashMap::new, 1);
    let fails = || {
        let error = io::Error::from_raw_os_error(libc::ECONNRESET);
        let failure = Failure::new(None, &ConnectorError::io(error.into()));
        watch.shared.fails(7, failure);
        watch.shared.failing.load(Relaxed)
    };
    assert_eq!([fails(), fails(), fails()], [1, 0, 1]);
}

#[tokio::test]
async fn a_quiet_copy_needs_no_watch() {
    assert!(Watch::start(true, 1).is_none());
    assert!(Watch::start(false, 1).is_some());
}

#[tokio::test(start_paused = true)]
async fn the_watch_ends_with_its_copy() {
    let copy = Copy::new(refused);
    let watch = Arc::downgrade(&copy.watch);
    drop(copy);
    assert!(watch.upgrade().is_none());
}

#[test]
fn errors_have_a_class_without_details_and_words_for_the_user() {
    let connector = |error: BoxError| Failure::new(None, &ConnectorError::io(error));
    let system = |code| connector(io::Error::from_raw_os_error(code).into());
    for (code, class) in [
        (libc::EADDRNOTAVAIL, "no_local_port"),
        (libc::ECONNREFUSED, "connection_refused"),
        (libc::ECONNRESET, "connection_lost"),
        (libc::ENETUNREACH, "unreachable"),
        (libc::ETIMEDOUT, "timeout"),
        (libc::EMFILE, "open_files"),
    ] {
        let failure = system(code);
        assert_eq!((failure.class, failure.os_error), (class, Some(code)));
        assert!(failure.passes);
        assert!(!failure.words.contains("os error"), "{failure:?}");
    }
    let dns = connector(ResolveDnsError::new(io::Error::other("host.example")).into());
    assert_eq!(dns.class, "name_lookup");
    assert!(!dns.words.contains("host.example"));
    let tls = rustls::Error::HandshakeNotComplete;
    let tls = connector(io::Error::new(io::ErrorKind::InvalidData, tls).into());
    assert_eq!(tls.class, "tls");
    let timeout = Failure::new(None, &ConnectorError::timeout("late".into()));
    assert_eq!(timeout.class, "timeout");
    let unknown = connector("something at https://host.example/key".into());
    assert_eq!(unknown.class, "other");

    // These are not sent again.
    let permanent = retry::Permanent::connector("the source changed");
    assert!(!Failure::new(None, &permanent).passes);
    let cut = ConnectorError::user("the request goes again".into());
    assert!(!Failure::new(None, &cut).passes);
    let missing = connector(CredentialsError::not_loaded("none").into());
    assert!(!missing.passes);
    let late = connector(CredentialsError::provider_timed_out(Duration::from_secs(5)).into());
    assert_eq!((late.class, late.passes), ("credentials", true));
}

/// The sockets of this process, as the system sees them.
#[test]
fn the_system_tells_what_a_connection_moves() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    let descriptor = std::os::fd::AsRawFd::as_raw_fd(&client);
    let before = crate::conn::moved_by_each_socket();
    client.write_all(&[7; 1000]).unwrap();
    server.read_exact(&mut [0; 1000]).unwrap();
    let after = crate::conn::moved_by_each_socket();
    let mut ids = before.keys();
    let id = *ids.find(|(fd, _)| *fd == descriptor).expect("it is open");
    assert!(after[&id] >= before[&id] + 1000, "{before:?} {after:?}");
}
