//! The state is that of the process, and each test has a process of its own.
use super::*;
use crate::s3::{
    client::{long_response_timeouts, request_timeouts, throttling_tests, upload_config},
    tuning::Budget,
};
use aws_sdk_s3::{primitives::ByteStream, Client};
use aws_smithy_runtime_api::box_error::BoxError;
use aws_smithy_runtime_api::client::{
    http::{http_client_fn, HttpClient, HttpConnector, HttpConnectorFuture, SharedHttpConnector},
    orchestrator::{HttpRequest, HttpResponse},
};
use aws_smithy_types::body::SdkBody;
use bytes::Bytes;
use futures_util::future::join_all;
use http_body::{Body, Frame};
use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

/// What the service does with a request that arrives so many seconds after the start.
#[derive(Clone, Copy, Debug)]
pub(in crate::s3) enum Reply {
    Status(u16),
    /// The connection fails with this error of the system.
    Error(i32),
    /// It answers with 200 after so many seconds, or never.
    After(u64),
    Never,
    /// It answers with 200 at once, and the connection breaks before any data, or none ever
    /// comes.
    Breaks,
    Silent,
    /// It answers with 200 at once, and says for so many seconds that it is at work.
    Works(u64),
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
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let reply = (self.script)(&request, self.start.elapsed().as_secs());
        let ranged = request.headers().get("range").is_some();
        HttpConnectorFuture::new(async move {
            let answer = |status: u16, body| {
                let mut answer = HttpResponse::new(status.try_into().unwrap(), body);
                answer.headers_mut().insert("etag", "\"x\"");
                Ok(answer)
            };
            let data = |body| {
                let mut answer = answer(if ranged { 206 } else { 200 }, body)?;
                answer.headers_mut().insert("content-length", "4");
                if ranged {
                    let headers = answer.headers_mut();
                    headers.insert("content-range", "bytes 0-3/4");
                }
                Ok(answer)
            };
            match reply {
                Reply::Error(code) => {
                    let error = io::Error::from_raw_os_error(code);
                    Err(ConnectorError::io(error.into()))
                }
                Reply::Status(status) => answer(status, SdkBody::empty()),
                Reply::After(seconds) => {
                    tokio::time::sleep(Duration::from_secs(seconds)).await;
                    data(SdkBody::from("data"))
                }
                Reply::Never => std::future::pending().await,
                Reply::Breaks => data(SdkBody::from_body_1_x(NoData { breaks: true })),
                Reply::Works(seconds) => {
                    let start = Instant::now();
                    let body = futures_util::stream::unfold(false, move |done| async move {
                        if done {
                            return None;
                        }
                        tokio::time::sleep(OFTEN).await;
                        let done = start.elapsed().as_secs() >= seconds;
                        let end = "<CompleteMultipartUploadResult/>";
                        let piece = Bytes::from(if done { end } else { " " });
                        Some((Ok::<_, io::Error>(Frame::data(piece)), done))
                    });
                    let body = http_body_util::StreamBody::new(futures_util::StreamExt::fuse(body));
                    answer(200, SdkBody::from_body_1_x(body))
                }
                Reply::Silent => data(SdkBody::from_body_1_x(NoData { breaks: false })),
            }
        })
    }
}
struct NoData {
    breaks: bool,
}
impl Body for NoData {
    type Data = Bytes;
    type Error = io::Error;
    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        match self.breaks {
            true => Poll::Ready(Some(Err(io::ErrorKind::ConnectionReset.into()))),
            false => Poll::Pending,
        }
    }
}

/// What a copy has said, with the second at which it did.
#[derive(Clone)]
pub(in crate::s3) struct Said {
    start: Instant,
    said: Arc<Mutex<Vec<(u64, String)>>>,
}
impl Said {
    pub fn listen() -> Self {
        let said = Self {
            start: Instant::now(),
            said: Arc::default(),
        };
        let this = said.clone();
        tokio::spawn(look(move |message| {
            let at = this.start.elapsed().as_secs();
            this.said.lock().unwrap().push((at, message));
        }));
        said
    }
    pub fn all(&self) -> Vec<(u64, String)> {
        self.said.lock().unwrap().clone()
    }
    /// The only thing it has said.
    pub fn once(&self) -> (u64, String) {
        let said = self.all();
        assert_eq!(said.len(), 1, "{said:?}");
        said[0].clone()
    }
    /// Until so many seconds after the start.
    pub async fn until(&self, second: u64) {
        tokio::time::sleep_until(self.start + Duration::from_secs(second)).await;
    }
}

pub(in crate::s3) struct Copy {
    pub client: Client,
    pub said: Said,
}
impl Copy {
    pub fn new(script: impl Fn(&HttpRequest, u64) -> Reply + Send + Sync + 'static) -> Self {
        let said = Said::listen();
        let client = throttling_tests::client(Service {
            start: said.start,
            script: Arc::new(script),
        });
        let config = client.config().to_builder();
        let retries = aws_sdk_s3::config::retry::RetryConfig::standard();
        let config = config
            .timeout_config(request_timeouts())
            .retry_config(retries.with_max_attempts(100))
            .build();
        let client = Client::from_conf(config);
        Self { client, said }
    }
    pub async fn head(&self) -> bool {
        let head = self.client.head_object().bucket("bucket").key("key");
        head.send().await.is_ok()
    }
}
fn refuses(_: &HttpRequest, _: u64) -> Reply {
    Reply::Error(libc::ECONNREFUSED)
}

#[tokio::test(start_paused = true)]
async fn a_copy_that_stands_still_says_so_once_and_again_after_it_went_on() {
    // It fails for a quarter of a minute, twice.
    let copy = Copy::new(|_, at| match at {
        0..15 | 100..115 => Reply::Error(libc::EADDRNOTAVAIL),
        _ => Reply::Status(200),
    });
    for begins in [0, 100] {
        copy.said.until(begins).await;
        assert_eq!(join_all((0..32).map(|_| copy.head())).await, [true; 32]);
    }
    copy.said.until(200).await;
    let said = copy.said.all();
    assert_eq!(said.len(), 2, "{said:?}");
    for ((at, message), began) in said.iter().zip([0, 100]) {
        assert!((began + 9..=began + 12).contains(at), "{said:?}");
        assert!(message.starts_with("no S3 request has succeeded for 10 s: "));
        let end = " failed and are being tried again. Last error: there was no local port to spare for another connection";
        assert!(message.ends_with(end), "{message}");
    }
    let stalled = stalled().as_secs();
    assert!((20..70).contains(&stalled), "{stalled}");
}

/// Requests may take long, and copies inside the service even more.
#[tokio::test(start_paused = true)]
async fn a_short_failure_after_a_quiet_minute_is_no_stall() {
    // Only once, since the pauses between more failures can add up to a stall.
    let failed = AtomicBool::new(false);
    let copy = Copy::new(move |request, _| match request.method() {
        "PUT" => Reply::After(100),
        _ if !failed.swap(true, Relaxed) => Reply::Error(libc::ECONNRESET),
        _ => Reply::Status(200),
    });
    let put = copy.client.put_object().bucket("bucket").key("key");
    let put = put.body(ByteStream::from_static(b"data")).customize();
    let put = put.config_override(upload_config()).send();
    let head = async {
        copy.said.until(70).await;
        assert!(copy.head().await);
    };
    let (put, ()) = tokio::join!(put, head);
    assert!(put.is_ok());
    assert_eq!(copy.said.all(), []);
}

/// It takes as long to send the next request as the user's limit asks for.
#[tokio::test(start_paused = true)]
async fn a_bandwidth_limit_after_a_refusal_is_no_stall() {
    let copy = Copy::new(|_, at| match at {
        0 => Reply::Status(503),
        _ => Reply::Status(200),
    });
    let slot = Arc::new(Budget::new(None, None)).acquire().await;
    let once = || {
        let once = aws_sdk_s3::config::Builder::new()
            .retry_config(aws_sdk_s3::config::retry::RetryConfig::disabled());
        let head = copy.client.head_object().bucket("bucket").key("key");
        slot.run(head.customize().config_override(once).send())
    };
    assert!(once().await.is_err());
    slot.back_off(Duration::from_secs(2)).await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(once().await.is_ok());
    assert_eq!(copy.said.all(), []);
}

/// Another machine takes so many seconds to sign each request.
#[derive(Debug)]
struct Signs {
    inner: SharedHttpConnector,
    seconds: u64,
}
impl HttpConnector for Signs {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let (inner, seconds) = (self.inner.clone(), self.seconds);
        HttpConnectorFuture::new(async move {
            tokio::time::sleep(Duration::from_secs(seconds)).await;
            inner.call(request).await
        })
    }
}
fn signed(client: &Client, seconds: u64) -> Client {
    let transport = client.config().http_client().unwrap();
    let transport = http_client_fn(move |settings, components| {
        let inner = transport.http_connector(settings, components);
        SharedHttpConnector::new(Signs { inner, seconds })
    });
    let config = client.config().to_builder().http_client(transport);
    Client::from_conf(config.build())
}

/// The user may have to approve that first.
#[tokio::test(start_paused = true)]
async fn a_request_that_waits_for_its_signature_is_no_stall() {
    let mut copy = Copy::new(|_, at| match at {
        0..40 => Reply::Error(libc::ECONNRESET),
        _ => Reply::Status(200),
    });
    copy.client = signed(&copy.client, 30);
    assert!(copy.head().await);
    assert_eq!(copy.said.all(), []);
}

#[tokio::test(start_paused = true)]
async fn requests_that_wait_for_signatures_do_not_hide_others_that_fail() {
    let copy = Copy::new(refuses);
    let signs = signed(&copy.client, 60);
    let others = join_all((0..20).map(|_| async {
        let head = signs.head_object().bucket("bucket").key("key");
        head.send().await
    }));
    tokio::select! {
        _ = others => panic!("they still wait"),
        _ = copy.head() => panic!("it still has retries"),
        () = copy.said.until(15) => {}
    }
    let (_, message) = copy.said.once();
    assert!(message.contains(": 1 failed and is being"), "{message}");
}

/// The transport says that there is none, but not that nothing gets through at all.
#[tokio::test(start_paused = true)]
async fn a_copy_that_only_waits_for_local_ports_stands_still() {
    let said = Said::listen();
    let ports: Vec<_> = (0..12).map(|_| waits_for_port()).collect();
    said.until(60).await;
    let (at, message) = said.once();
    assert!((9..=12).contains(&at), "{at}");
    assert_eq!(
        message,
        "no S3 request has succeeded for 10 s: 12 wait for a local port"
    );
    assert!((58..=61).contains(&stalled().as_secs()), "{:?}", stalled());
    // Others go on.
    progress();
    drop(ports);
    let _one = waits_for_port();
    said.until(75).await;
    let message = &said.all()[1].1;
    assert!(
        message.ends_with("10 s: 1 waits for a local port"),
        "{message}"
    );
}

/// It does not count while it looks for a port, which can be just when the watch looks.
#[tokio::test(start_paused = true)]
async fn one_request_that_looks_for_a_port_again_and_again_stands_still() {
    let said = Said::listen();
    let request = async {
        loop {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let waits = waits_for_port();
            tokio::time::sleep(Duration::from_millis(100)).await;
            drop(waits);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::select! {
        () = request => {}
        () = said.until(15) => {}
    }
    let (_, message) = said.once();
    assert!(message.ends_with(": 1 waits for a local port"), "{message}");
}

/// One service can refuse requests while there is no port for the other.
#[tokio::test(start_paused = true)]
async fn a_wait_for_a_local_port_does_not_hide_requests_that_fail() {
    let copy = Copy::new(|_, _| Reply::Status(503));
    let _waits = waits_for_port();
    tokio::select! {
        _ = copy.head() => panic!("it still has retries"),
        () = copy.said.until(15) => {}
    }
    let (_, message) = copy.said.once();
    let end = "1 failed and is being tried again. Last error: the service refuses requests for now (HTTP 503)";
    assert!(message.ends_with(end), "{message}");
}

/// The end of a multipart upload can take minutes. The service says so meanwhile.
#[tokio::test(start_paused = true)]
async fn a_request_that_the_service_works_on_is_no_stall() {
    let copy = Copy::new(|_, at| match at {
        0 => Reply::Status(503),
        _ => Reply::Works(60),
    });
    let complete = copy.client.complete_multipart_upload().bucket("bucket");
    let complete = complete.key("key").upload_id("id").customize();
    let complete = complete.config_override(long_response_timeouts());
    complete.send().await.unwrap();
    assert!(copy.said.start.elapsed() > Duration::from_secs(60));
    assert_eq!(copy.said.all(), []);
}

/// How many requests at most counted at once as sent again, during `work` of so many seconds.
pub(in crate::s3) async fn most_again<T>(seconds: u64, work: impl Future<Output = T>) -> usize {
    let most = std::cell::Cell::new(0);
    let looks = async {
        for _ in 0..seconds * 100 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            most.set(most.get().max(AGAIN.load(Relaxed)));
        }
    };
    tokio::select! {
        _ = work => panic!("it still has retries"),
        () = looks => {}
    }
    most.get()
}

#[tokio::test(start_paused = true)]
async fn requests_that_fail_while_others_succeed_are_no_stall() {
    let copy = Copy::new(|request, at| match request.method() {
        "PUT" => refuses(request, at),
        _ => Reply::Status(404),
    });
    let others = async {
        for second in 0..60 {
            copy.said.until(second).await;
            copy.head().await;
        }
    };
    let failing = async {
        let slot = Arc::new(Budget::new(None, None)).acquire().await;
        loop {
            slot.back_off(Duration::from_secs(5)).await;
        }
    };
    tokio::select! {
        () = failing => {}
        () = others => {}
    }
    assert_eq!(copy.said.all(), []);
}

fn waiting(again: usize, uploads: usize) -> Waiting {
    Waiting {
        again,
        uploads,
        ..Default::default()
    }
}

#[test]
fn a_pause_of_the_process_starts_the_time_again() {
    let mut now = Instant::now();
    let mut look = Look::new(now);
    let mut after = |seconds, again, uploads| {
        now += Duration::from_secs(seconds);
        look.at(now, false, waiting(again, uploads))
    };
    assert_eq!(after(1, 1, 0), None);
    assert_eq!(after(11, 1, 1), None);
    assert_eq!(after(90, 1, 1), None);
    for _ in 0..9 {
        assert_eq!(after(1, 1, 1), None);
    }
    assert!(after(1, 1, 1).is_some());
    // The user knows.
    assert_eq!(after(1, 1, 1), None);
    assert_eq!(stalled(), Duration::from_secs(11));
}

/// Without the time for which only uploads have no answer: they may still be on their way.
#[test]
fn each_moment_of_a_stall_counts_once() {
    let mut now = Instant::now();
    let mut look = Look::new(now);
    let mut looks = |seconds: u64, progress, again, uploads| {
        for _ in 0..seconds {
            now += Duration::from_secs(1);
            look.at(now, progress, waiting(again, uploads));
        }
    };
    looks(30, false, 0, 1);
    looks(20, false, 1, 1);
    // One of them has begun to arrive, and breaks off again.
    looks(1, false, 0, 1);
    looks(9, false, 1, 1);
    looks(1, false, 0, 1);
    looks(70, false, 0, 1);
    looks(12, false, 2, 0);
    looks(5, true, 2, 0);
    looks(10, false, 2, 0);
    assert_eq!(stalled(), Duration::from_secs(20 + 12 + 10));
}

pub(in crate::s3) fn is_watched() -> bool {
    WATCHED.load(Relaxed)
}

/// Only copies to or from object storage measure it.
#[test]
fn results_and_statistics_tell_of_stalls() {
    assert_eq!((stalled_ms(), stalled_line()), (None, None));
    WATCHED.store(true, Relaxed);
    assert_eq!((stalled_ms(), stalled_line()), (Some(0), None));
    STALLED_MS.store(40_600, Relaxed);
    assert_eq!(stalled_ms(), Some(40_600));
    assert_eq!(stalled_line().unwrap(), "stalled: 41 s");
}

#[test]
fn a_copy_says_so_only_so_often() {
    let mut now = Instant::now();
    let mut look = Look::new(now);
    let mut said = Vec::new();
    for second in 0..600 {
        now += Duration::from_secs(1);
        said.extend(look.at(now, second % 40 == 0, waiting(1, 0)));
    }
    let last: Vec<_> = said.iter().map(|m| m.ends_with(" again")).collect();
    assert_eq!(last.len(), MOST_NOTICES as usize, "{said:?}");
    assert!(
        said[4].ends_with(". Syq won't report this again"),
        "{said:?}"
    );
}

#[test]
fn errors_have_fixed_words_without_names() {
    let connector = |error: BoxError| Failure::new(None, &ConnectorError::io(error));
    for (code, class) in [
        (libc::EADDRNOTAVAIL, "no_local_port"),
        (libc::ECONNREFUSED, "connection_refused"),
        (libc::ECONNRESET, "connection_lost"),
        (libc::ENETUNREACH, "unreachable"),
        (libc::ETIMEDOUT, "timeout"),
        (libc::EMFILE, "open_files"),
        (libc::EPROTO, "other"),
    ] {
        let failure = connector(io::Error::from_raw_os_error(code).into());
        assert_eq!((failure.class, failure.os_error), (class, Some(code)));
        assert_eq!(failure.to_string().contains("os error"), class == "other");
    }
    // It has another error for IPv6.
    #[cfg(target_os = "macos")]
    {
        let failure = connector(io::Error::from_raw_os_error(libc::EAGAIN).into());
        assert_eq!(failure.class, "no_local_port");
    }
    let named = || "https://host.example/bucket/key";
    let tls = rustls::Error::General(named().into());
    let tls = io::Error::new(io::ErrorKind::InvalidData, tls);
    for (error, class) in [
        (
            ResolveDnsError::new(io::Error::other(named())).into(),
            "name_lookup",
        ),
        (tls.into(), "tls"),
        (named().into(), "other"),
    ] {
        let failure = connector(error);
        assert_eq!(failure.class, class);
        assert!(!failure.to_string().contains("host.example"), "{failure}");
    }
    // The system's error is deeper down.
    let timeout = io::Error::from_raw_os_error(libc::ETIMEDOUT);
    let timeout = Failure::new(None, &ConnectorError::timeout(timeout.into()));
    assert_eq!(
        (timeout.class, timeout.os_error),
        ("timeout", Some(libc::ETIMEDOUT))
    );
    let cut = ConnectorError::user(GivenUp("the request goes again").into());
    assert_eq!(Failure::new(None, &cut), Failure::GIVEN_UP);
    let timeout = Failure::new(None, &ConnectorError::timeout(named().into()));
    assert_eq!(timeout, Failure::TIMEOUT);
    let status = |status| Failure::new(Some(status), &io::Error::other(named())).to_string();
    assert_eq!(
        status(503),
        "the service refuses requests for now (HTTP 503)"
    );
    assert_eq!(status(500), "the service answered with an error (HTTP 500)");
    assert_eq!(status(200), "the service began to answer and then failed");
}

#[tokio::test]
async fn errors_of_http2_are_lost_connections() {
    // The first stream is reset, and then the connection goes away or breaks.
    for goes_away in [true, false] {
        let (near, far) = tokio::io::duplex(1 << 16);
        let service = async move {
            let mut far = h2::server::handshake(far).await.unwrap();
            let (_, mut reply) = far.accept().await.unwrap().unwrap();
            reply.send_reset(h2::Reason::INTERNAL_ERROR);
            let (_request, _reply) = far.accept().await.unwrap().unwrap();
            if goes_away {
                far.abrupt_shutdown(h2::Reason::ENHANCE_YOUR_CALM);
                let _ = std::future::poll_fn(|cx| far.poll_closed(cx)).await;
            }
        };
        let client = async {
            let (mut send, connection) = h2::client::handshake(near).await.unwrap();
            tokio::spawn(connection);
            for _ in 0..2 {
                send = send.ready().await.unwrap();
                let request = http::Request::get("https://host.example/").body(());
                let (answer, _) = send.send_request(request.unwrap(), true).unwrap();
                let error = answer.await.unwrap_err();
                let text = error.to_string();
                let failure = Failure::new(None, &ConnectorError::io(error.into()));
                assert_eq!(failure.class, "connection_lost", "{goes_away} {text}");
            }
        };
        tokio::join!(service, client);
    }
}

fn request(method: &str, query: &str, headers: &[(&str, &str)]) -> HttpRequest {
    let mut request = http::Request::builder()
        .method(method)
        .uri(format!("http://service/key{query}"));
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    request.body(SdkBody::empty()).unwrap().try_into().unwrap()
}

/// How many requests are in flight that are no uploads.
#[cfg(target_os = "linux")]
pub(in crate::s3) fn others() -> usize {
    OTHERS.load(Relaxed)
}

#[test]
fn only_contents_of_objects_and_parts_are_uploads() {
    let signed = "?x-id=UploadPart&partNumber=1&uploadId=a&X-Amz-Signature=b";
    for query in ["", "?x-id=PutObject", signed] {
        assert!(is_upload(&request("PUT", query, &[])), "{query}");
        for name in ["x-amz-copy-source", "x-goog-copy-source"] {
            assert!(!is_upload(&request("PUT", query, &[(name, "other")])));
        }
    }
    for query in ["?tagging", "?acl=", "?x-id=PutObjectTagging&tagging"] {
        assert!(!is_upload(&request("PUT", query, &[])), "{query}");
    }
    assert!(!is_upload(&request("POST", "?uploadId=a", &[])));
    // What the user stores with an object can have any name.
    let named = [("x-amz-meta-copy-source", "other")];
    assert!(is_upload(&request("PUT", "", &named)));
}

/// Uploads on connections of their own. The service confirms everything at once.
#[cfg(target_os = "linux")]
mod uploads {
    use super::*;
    use crate::s3::{cancel::Cancellation, client::Socket};
    use std::{io::Write, net::TcpStream};

    struct Sent {
        in_flight: InFlight,
        ends: [TcpStream; 2],
    }
    fn send(tries: Option<&Tries>) -> Sent {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let one = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let in_flight = in_flight(&mut request("PUT", "", &[]), tries.cloned()).unwrap();
        let sent = Sent {
            in_flight,
            ends: [one, listener.accept().unwrap().0],
        };
        let socket = Socket::on(&sent.ends[0]);
        sent.upload().goes_by(Line::Known(socket), false);
        sent
    }
    fn whole(tries: Option<&Tries>) -> Sent {
        let sent = send(tries);
        sent.upload().is_whole();
        sent
    }
    impl Sent {
        fn upload(&self) -> &UploadInFlight {
            match &self.in_flight {
                InFlight::Upload(upload) => upload,
                InFlight::Other { .. } => panic!("it is no upload"),
            }
        }
        /// More than the system can send while nobody reads it.
        fn is_stuck(&mut self) {
            self.ends[0].set_nonblocking(true).unwrap();
            while self.ends[0].write(&[0; 1 << 20]).is_ok() {}
        }
    }

    #[tokio::test(start_paused = true)]
    async fn that_only_wait_for_their_answers_are_a_stall() {
        let said = Said::listen();
        let tries = Tries::default();
        let (one, other) = (whole(Some(&tries)), whole(None));
        said.until(5).await;
        // What a second try sends changes nothing for the first one.
        let second = send(Some(&tries));
        said.until(8).await;
        second.upload().is_whole();
        said.until(24).await;
        let (at, message) = said.once();
        assert!((10..=12).contains(&at), "{at}");
        let end = " s: all data of 2 uploads was sent and confirmed, but there is no answer yet";
        assert!(message.ends_with(end), "{message}");
        assert!((22..=25).contains(&stalled().as_secs()), "{:?}", stalled());
        // An answer comes, and then others wait as long.
        progress();
        drop((one, second));
        said.until(33).await;
        assert!((22..=25).contains(&stalled().as_secs()), "{:?}", stalled());
        said.until(38).await;
        let said = said.all();
        assert!(said[1].1.contains(" all data of 1 upload was "), "{said:?}");
        drop(other);
    }

    #[tokio::test(start_paused = true)]
    async fn that_wait_are_counted_once_they_have_for_long() {
        const LONG: Duration = Duration::from_millis(60);
        let (_waiting, sending, mut stuck) = (whole(None), send(None), whole(None));
        stuck.is_stuck();
        assert_eq!(uploads_waiting(LONG), 0);
        tokio::time::advance(LONG).await;
        assert_eq!(uploads_waiting(LONG), 1);
        // The next one only waits since it was first seen to be there.
        sending.upload().is_whole();
        assert_eq!(uploads_waiting(LONG), 1);
        tokio::time::advance(LONG / 2).await;
        assert_eq!(uploads_waiting(LONG), 1);
        assert_eq!(uploads_waiting(LONG / 2), 2);
        drop(sending);
        assert_eq!(uploads_waiting(LONG / 2), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn beside_something_else_are_no_stall() {
        let said = Said::listen();
        let waiting = whole(None);
        // One that has not been taken whole, and one that is still on its way.
        let begun = send(None);
        said.until(20).await;
        drop(begun);
        let mut stuck = whole(None);
        stuck.is_stuck();
        said.until(40).await;
        drop(stuck);
        // Another request, and an answer that still arrives.
        let other = in_flight(&mut request("POST", "?uploadId=a", &[]), None);
        said.until(60).await;
        drop(other);
        let answer = whole(None).in_flight.answered(true);
        said.until(80).await;
        drop(answer);
        // Others that succeed, or are sent.
        for second in 81..100 {
            drop(whole(None));
            progress();
            said.until(second).await;
        }
        for second in [108, 116] {
            let another = whole(None);
            said.until(second).await;
            drop(another);
        }
        drop(waiting);
        assert_eq!(said.all(), []);
        assert_eq!(stalled(), Duration::ZERO);
    }

    /// The service says for a while that it is at work on something else.
    #[tokio::test(start_paused = true)]
    async fn beside_an_answer_that_trickles_in_are_no_stall() {
        let copy = Copy::new(|_, _| Reply::Works(15));
        let waiting = whole(None);
        let complete = copy.client.complete_multipart_upload().bucket("bucket");
        let complete = complete.key("key").upload_id("id").customize();
        let complete = complete.config_override(long_response_timeouts());
        complete.send().await.unwrap();
        assert!(copy.said.start.elapsed() >= Duration::from_secs(15));
        // It counts from the end of that.
        copy.said.until(24).await;
        assert_eq!(copy.said.all(), []);
        copy.said.until(28).await;
        copy.said.once();
        drop(waiting);
    }

    /// The first try got stuck, and its connection keeps what it still has to send.
    #[tokio::test(start_paused = true)]
    async fn wait_once_one_of_their_tries_does() {
        let said = Said::listen();
        let tries = Tries::default();
        let mut first = send(Some(&tries));
        first.is_stuck();
        said.until(5).await;
        let second = whole(Some(&tries));
        said.until(10).await;
        // That the connection has taken the rest as well changes nothing.
        first.upload().is_whole();
        said.until(20).await;
        let (at, message) = said.once();
        assert!((15..=17).contains(&at), "{at}");
        assert!(message.contains(" all data of 1 upload was "), "{message}");
        assert!((13..=15).contains(&stalled().as_secs()), "{:?}", stalled());
        drop((first, second));
    }

    /// The second one goes on waiting for the same.
    #[tokio::test(start_paused = true)]
    async fn wait_since_the_first_try_did() {
        let said = Said::listen();
        let tries = Tries::default();
        let first = whole(Some(&tries));
        said.until(6).await;
        let second = whole(Some(&tries));
        said.until(8).await;
        drop(first);
        said.until(15).await;
        let (at, _) = said.once();
        assert!((10..=12).contains(&at), "{at}");
        assert!((13..=15).contains(&stalled().as_secs()), "{:?}", stalled());
        drop(second);
    }

    /// Whatever keeps the rest of it.
    #[tokio::test(start_paused = true)]
    async fn are_not_hidden_by_an_answer_that_has_ended() {
        for reply in [Reply::Breaks, Reply::Silent, Reply::Works(100)] {
            let cancellation = Arc::<Cancellation>::default();
            let service = Service {
                start: Instant::now(),
                script: Arc::new(move |_, _| reply),
            };
            let client = throttling_tests::cancellable(service, cancellation.clone());
            let get = client.get_object().bucket("bucket").key("key");
            let mut answer = get.send().await.unwrap();
            assert_eq!(OTHERS.load(Relaxed), 1);
            if let Reply::Works(_) = reply {
                cancellation.cancel();
            }
            while let Some(Ok(_)) = answer.body.next().await {}
            assert_eq!(OTHERS.load(Relaxed), 0, "{reply:?}");
            drop(answer);
        }
    }
}

/// A failure and a wait for an answer at the same time are one stall.
#[test]
fn stalls_of_both_kinds_count_once() {
    let mut now = Instant::now();
    let (start, mut look) = (now, Look::new(now));
    let mut looks = |seconds: u64, again, unanswered| {
        for _ in 0..seconds {
            now += Duration::from_secs(1);
            let waiting = Waiting {
                again,
                unanswered: (unanswered > 0).then_some((unanswered, start)),
                ..Default::default()
            };
            look.at(now, false, waiting);
        }
    };
    looks(12, 1, 0);
    looks(8, 1, 1);
    looks(20, 0, 1);
    assert_eq!(stalled(), Duration::from_secs(40));
    // Each for too short.
    looks(5, 0, 0);
    looks(9, 1, 0);
    looks(9, 0, 1);
    assert_eq!(stalled(), Duration::from_secs(40));
}
