use super::*;
use aws_smithy_runtime_api::client::runtime_components::RuntimeComponentsBuilder;
use futures_util::StreamExt as _;
use rustls::{pki_types::PrivatePkcs8KeyDer, ServerConfig, ServerConnection, StreamOwned};
use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::{Arc, Condvar, Mutex},
    thread,
    time::Duration,
};

/// Read a request without a body, unless the client is gone.
pub(super) fn request(connection: &mut impl Read) -> Option<String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        if connection.read(&mut byte).ok()? == 0 {
            return None;
        }
        head.push(byte[0]);
    }
    Some(String::from_utf8(head).unwrap())
}

fn connector(client: &SharedHttpClient) -> SharedHttpConnector {
    let settings = HttpConnectorSettings::builder().build();
    let components = RuntimeComponentsBuilder::for_tests().build().unwrap();
    client.http_connector(&settings, &components)
}

pub(super) async fn get(
    client: &SharedHttpClient,
    url: &str,
) -> Result<HttpResponse, ConnectorError> {
    let request = http::Request::get(url).body(SdkBody::empty()).unwrap();
    let request = HttpRequest::try_from(request).unwrap();
    connector(client).call(request).await
}

/// A service at 127.0.0.1, and a client that trusts it.
pub(in crate::s3) fn certified() -> (ServerConfig, rustls::ClientConfig) {
    let certified = rcgen::generate_simple_self_signed(["127.0.0.1".to_owned()]).unwrap();
    let certificate = certified.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()).into();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.clone()], key)
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate).unwrap();
    let trust = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (config, trust)
}

/// A service can accept a connection and then not answer its handshake. Another one beside it
/// takes its place. All that wait get only one in a second, as a slow path may be why.
#[tokio::test]
async fn a_handshake_without_an_answer_gets_another_connection() {
    const WAITING: usize = 3;
    let (config, trust) = certified();
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let to = format!("https://{}/", listener.local_addr().unwrap());
    let to: http::Uri = to.parse().unwrap();
    let accept = || async { listener.accept().await.unwrap().0 };
    let connect = Connect::new(Arc::default(), Some(trust), false);
    let mut connected: futures_util::stream::FuturesUnordered<_> = (0..WAITING)
        .map(|_| tokio::spawn(connect.clone().call(to.clone())))
        .collect();
    let mut silent = Vec::new();
    for _ in 0..WAITING {
        silent.push(accept().await);
    }
    for _ in 1..WAITING {
        let another = accept().await;
        let now = Instant::now();
        let (served, stream) = tokio::join!(tls.accept(another), connected.next());
        served.unwrap();
        stream.unwrap().unwrap().unwrap();
        let more = tokio::time::timeout(LATE / 2, listener.accept()).await;
        assert!(more.is_err() || now.elapsed() >= LATE);
    }
    // The service does answer the last one, if late.
    let served = silent.into_iter().map(|silent| tls.accept(silent));
    let served = futures_util::future::join_all(served).await;
    assert_eq!(served.iter().filter(|served| served.is_ok()).count(), 1);
    connected.next().await.unwrap().unwrap().unwrap();
}

/// A service cannot have stored an upload before all of it was sent.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_succeeds_only_once_all_of_it_was_sent() {
    // Far more than the sockets between them can hold.
    const LARGE: usize = 128 << 20;
    for (size, reads, whole) in [(3 << 20, 3 << 20, true), (LARGE, 64 << 10, false)] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/bucket/object", listener.local_addr().unwrap());
        let answered = Arc::new((Mutex::new(false), Condvar::new()));
        let done = answered.clone();
        let server = thread::spawn(move || {
            let (mut connection, _) = listener.accept().unwrap();
            request(&mut connection).unwrap();
            connection.read_exact(&mut vec![0; reads]).unwrap();
            let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
            connection.write_all(reply).unwrap();
            // Closing it now could overtake the answer.
            let (done, changed) = &*done;
            drop(changed.wait_while(done.lock().unwrap(), |done| !*done));
            if whole {
                return;
            }
            // The client closes the connection instead of sending the rest.
            let rest = std::io::copy(&mut connection, &mut std::io::sink());
            assert!(rest.unwrap_or(0) < (size - reads) as u64);
        });
        // It does not know how long it is, as one whose rate is limited.
        let piece = bytes::Bytes::from(vec![0; 1 << 20]);
        let pieces = (0..size >> 20).map(move |_| {
            let piece = http_body::Frame::data(piece.clone());
            Ok::<_, std::io::Error>(piece)
        });
        let body = http_body_util::StreamBody::new(futures_util::stream::iter(pieces));
        let upload = http::Request::put(url)
            .header("content-length", size)
            .body(SdkBody::from_body_1_x(body))
            .unwrap();
        let client = http_client();
        let sent = connector(&client).call(HttpRequest::try_from(upload).unwrap());
        let sent = sent.await;
        *answered.0.lock().unwrap() = true;
        answered.1.notify_all();
        server.join().unwrap();
        match sent {
            Ok(_) => assert!(whole, "{size}"),
            Err(error) => {
                assert!(!whole, "{error:?}");
                assert!(crate::s3::retry::marked_permanent(&error), "{error:?}");
            }
        }
    }
}

/// What a service does with an upload, in a clock that jumps whenever all wait.
#[derive(Clone, Copy, Debug)]
enum Serves {
    /// It answers so many seconds after it has all.
    Answers(u64),
    /// It reads the first bytes and no more.
    Stuck,
    /// It reads a little every 50 seconds, until the rest fits in the buffers.
    Slow,
    /// It says for so many seconds that it is at work.
    Works(u64),
    /// It tells the upload to go on, before it has any of it or once it has all, and no more.
    SaysGo { before: bool },
}
impl Serves {
    /// The clock stands still once the upload has `begun`.
    async fn serve(
        self,
        connection: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
        size: usize,
        begun: impl FnOnce(),
    ) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let sleep = |seconds| tokio::time::sleep(Duration::from_secs(seconds));
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(connection.read_u8().await.unwrap());
        }
        begun();
        let go_ahead = b"HTTP/1.1 100 Continue\r\n\r\n";
        if matches!(self, Self::SaysGo { before: true }) {
            connection.write_all(go_ahead).await.unwrap();
        }
        let (mut left, mut piece) = (size, vec![0; PIECE]);
        while left > 0 {
            let most = left.min(PIECE);
            left -= connection.read_exact(&mut piece[..most]).await.unwrap();
            match self {
                Self::Answers(_) | Self::Works(_) | Self::SaysGo { .. } => {}
                Self::Stuck => std::future::pending().await,
                Self::Slow => {
                    // What the system does in real time takes none in this clock.
                    thread::sleep(Duration::from_millis(50));
                    if left > 8 * PIECE {
                        sleep(50).await;
                    }
                }
            }
        }
        // The system can take a moment to confirm the last of it.
        thread::sleep(Duration::from_millis(50));
        match self {
            Self::Answers(seconds) => sleep(seconds).await,
            Self::Works(seconds) => {
                for _ in 0..seconds / 20 {
                    sleep(20).await;
                    let works = b"HTTP/1.1 102 Processing\r\n\r\n";
                    connection.write_all(works).await.unwrap();
                }
            }
            Self::SaysGo { before } => {
                if !before {
                    connection.write_all(go_ahead).await.unwrap();
                }
                sleep(3600).await;
            }
            Self::Stuck | Self::Slow => {}
        }
        let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        connection.write_all(answer).await.unwrap();
    }
}
/// What a service reads at once, and about what it takes before that.
const PIECE: usize = 64 << 10;

/// Whether the system still has the end at `port` of a connection to `service`, in whatever state.
/// Only Linux tells. The same port can lead elsewhere as well.
fn is_held(port: SocketAddr, service: SocketAddr) -> bool {
    let ends = [port, service].map(|end| {
        let std::net::IpAddr::V4(ip) = end.ip() else {
            panic!("{end}");
        };
        format!("{:08X}:{:04X}", u32::from_ne_bytes(ip.octets()), end.port())
    });
    let all = std::fs::read_to_string("/proc/net/tcp").unwrap_or_default();
    all.contains(&ends.join(" "))
}

/// How an upload went.
struct Went {
    sent: Result<HttpResponse, ConnectorError>,
    seconds: u64,
    /// How many bytes the service could read after that, and whether it heard of a reset.
    after: usize,
    reset: bool,
    /// Whether the system keeps the port of the connection.
    holds_port: bool,
}
/// Send `body` as what `query` says, over TLS or not. Then let go of the connection. A usual
/// answer takes the service so many seconds, if there was any.
async fn put(
    query: &str,
    (size, body): (usize, SdkBody),
    service: Serves,
    (tls, usual): (bool, Option<u64>),
) -> Went {
    use tokio::io::AsyncReadExt as _;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    // Otherwise, all of the upload may fit in the buffers.
    let small = socket2::SockRef::from(&listener);
    small.set_recv_buffer_size(PIECE).unwrap();
    if cfg!(target_os = "linux") {
        small.set_tcp_mss(1460).unwrap();
    }
    let (mut config, trust) = certified();
    config.alpn_protocols = Vec::new();
    let scheme = if tls { "https" } else { "http" };
    let service_address = listener.local_addr().unwrap();
    let url = format!("{scheme}://{service_address}/b/k{query}");
    let over = Arc::new(tokio::sync::Notify::new());
    let is_over = over.clone();
    let server = tokio::spawn(async move {
        let (connection, client) = listener.accept().await.unwrap();
        let mut connection: Box<dyn Wire> = if tls {
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
            Box::new(acceptor.accept(connection).await.unwrap())
        } else {
            Box::new(connection)
        };
        tokio::select! {
            () = async {
                // Until here, the clock could jump over the time that connecting may take.
                service.serve(&mut connection, size, tokio::time::pause).await;
                std::future::pending().await
            } => {}
            () = is_over.notified() => {}
        }
        let (mut after, mut piece) = (0, vec![0; PIECE]);
        loop {
            // If a service has no room for more, macOS often does not tell it of a reset.
            let wait = Duration::from_secs(if cfg!(target_os = "linux") { 60 } else { 1 });
            let hears = tokio::time::timeout(wait, connection.read(&mut piece));
            match hears.await {
                Ok(Ok(0)) | Err(_) => return (after, false, client),
                Ok(Ok(read)) => after += read,
                Ok(Err(error)) => {
                    let reset = error.kind() == std::io::ErrorKind::ConnectionReset;
                    return (after, reset, client);
                }
            }
        }
    });
    let mut upload = http::Request::put(url).header("content-length", size);
    if matches!(service, Serves::SaysGo { .. }) {
        upload = upload.header("expect", "100-continue");
    }
    if query.contains("copies") {
        upload = upload.header("x-amz-copy-source", "b/other");
    }
    let upload = HttpRequest::try_from(upload.body(body).unwrap()).unwrap();
    let client = transport(Default::default(), Some(trust), false);
    if let Some(usual) = usual {
        client.answers.add(size as u64, Duration::from_secs(usual));
    }
    let client = SharedHttpClient::new(client);
    let began = Instant::now();
    let sent = connector(&client).call(upload).await;
    let seconds = began.elapsed().as_secs();
    if sent.is_err() {
        // The end of the connection takes time in which the clock would jump.
        tokio::time::resume();
    }
    drop(client);
    over.notify_one();
    let (after, reset, port) = server.await.unwrap();
    if sent.is_ok() {
        tokio::time::resume();
    }
    // It lets go of the port right after the reset, which may be seen before that.
    let mut looks = 0;
    while sent.is_err() && is_held(port, service_address) && looks < 100 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        looks += 1;
    }
    let holds_port = is_held(port, service_address);
    Went {
        sent,
        seconds,
        after,
        reset,
        holds_port,
    }
}
trait Wire: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Wire for T {}
const PART: &str = "?partNumber=1&uploadId=u";
fn zeros(size: usize) -> (usize, SdkBody) {
    (size, SdkBody::from(vec![0; size]))
}

/// A part comes again if the service has it and does not answer for long, and if nothing moves for
/// 5 minutes. What the service does not have by then, it never gets.
#[tokio::test]
async fn a_part_ends_once_nothing_moves_for_it() {
    let silent = Serves::Answers(3600);
    for tls in [false, true] {
        for (size, service, usual, doubled, limit) in [
            (2 << 20, silent, Some(1), 0, 30),
            (1000, silent, Some(1), 0, 30),
            (1000, silent, Some(1), 2, 120),
            (1000, silent, Some(20), 0, 80),
            // It looks every 5 seconds.
            (1000, silent, Some(299), 0, 1200),
            (1000, silent, None, 0, 1200),
            // That is no answer.
            (2 << 20, Serves::SaysGo { before: true }, Some(1), 0, 30),
            (2 << 20, Serves::SaysGo { before: false }, Some(1), 0, 30),
            (4 << 20, Serves::Stuck, Some(1), 0, 300),
        ] {
            let case = format!("{tls} {size} {service:?} {usual:?} {doubled}");
            let sends = put(PART, zeros(size), service, (tls, usual));
            let went = upload_try((doubled, false), Next::Retries, sends).await;
            let error = went.sent.unwrap_err();
            assert!(error.is_timeout(), "{error:?}");
            let text = format!("{:?}", anyhow::Error::from(error));
            let says = match service {
                Serves::Stuck => "no data of the upload moved for 300 s".to_owned(),
                _ => format!("but there was no answer for {limit} s"),
            };
            assert!(text.contains(&says), "{case} {text}");
            // The clock can jump while the system is at work.
            let took = limit..limit + 30;
            assert!(took.contains(&went.seconds), "{case} {}", went.seconds);
            let hears = cfg!(target_os = "linux") || !matches!(service, Serves::Stuck);
            assert!(went.reset || !hears, "{case}");
            assert!(went.after <= size / 2, "{case} {}", went.after);
            assert!(!went.holds_port, "{case}");
        }
    }
}

#[test]
fn a_part_has_as_long_as_is_usual_there_and_longer_each_time() {
    const MIB: u64 = 1 << 20;
    let answers = Answers::default();
    let add = |times, length, took| {
        for _ in 0..times {
            answers.add(length, Duration::from_secs(took));
        }
    };
    let limits = |length| {
        let tries = [0, 1, 2, 3, 4, 40, u32::MAX].map(Doubled);
        tries.map(|doubled| answers.limit(length, doubled).as_secs())
    };
    // Nobody knows yet what is usual. Much shorter ones do not tell.
    assert_eq!(limits(8 * MIB), [1200; 7]);
    add(3, 3 * MIB, 1);
    assert_eq!(limits(8 * MIB), [1200; 7]);
    assert_eq!(limits(6 * MIB), [30, 60, 120, 240, 300, 300, 1200]);
    add(1, 8 * MIB, 1);
    assert_eq!(limits(8 * MIB), [30, 60, 120, 240, 300, 300, 1200]);
    // A few slow ones are not usual.
    add(2, 8 * MIB, 50);
    assert_eq!(limits(MIB)[0], 30);
    add(30, 8 * MIB, 20);
    assert_eq!(limits(8 * MIB), [80, 160, 300, 300, 300, 300, 1200]);
    add(32, 8 * MIB, 100);
    assert_eq!(limits(8 * MIB), [400, 400, 400, 400, 400, 400, 1200]);
    add(32, 8 * MIB, 500);
    assert_eq!(limits(8 * MIB), [1200; 7]);
    // Many of another size change nothing, and the most alike tell what is usual.
    add(40, 4096, 1);
    assert_eq!(limits(8 * MIB), [1200; 7]);
    assert_eq!(limits(4096)[0], 30);
    // The last try has as long as any.
    let doubled = |failed, last| {
        let part = upload_try((failed, last), Next::Retries, async { Doubled::current() });
        futures_util::FutureExt::now_or_never(part).unwrap()
    };
    assert_eq!(doubled(3, false), Some(Doubled(3)));
    assert_eq!(doubled(0, true), Some(Doubled(u32::MAX)));
}

/// What is known of a size counts, however much there is of those next to it. They only help if
/// there is little, and larger ones first.
#[test]
fn what_is_usual_for_a_size_is_not_that_of_its_neighbors() {
    const KIB: u64 = 1 << 10;
    let answers = Answers::default();
    let add = |times, length, ms| {
        for _ in 0..times {
            answers.add(length, Duration::from_millis(ms));
        }
    };
    let usual = |length| answers.usual(length).map(|usual| usual.as_millis());
    add(40, 64 * KIB, 100);
    assert_eq!(usual(128 * KIB), Some(100));
    assert_eq!(usual(129 * KIB), None);
    add(40, 128 * KIB, 600);
    assert_eq!(usual(128 * KIB), Some(600));
    assert_eq!(usual(100 * KIB), Some(100));
    assert_eq!(usual(256 * KIB), Some(600));
    assert_eq!(usual(32 * KIB), Some(100));
    add(5, 32 * KIB, 20);
    assert_eq!(usual(32 * KIB), Some(20));
}

/// Parts that a proxy takes at once and sends on slowly, so that they all wait for each other.
struct Sent {
    parts: usize,
    length: usize,
    /// How often each of them has failed before.
    failed: u32,
    /// The answers come after so many seconds, except for the last ones, which get none.
    answered_after: u64,
    unanswered: usize,
    /// So many of them end after so many seconds.
    end: (usize, u64),
}
/// Another try has to start over, so a part has the time that it needs as far as anybody knows.
#[tokio::test]
async fn parts_behind_a_slow_proxy_have_the_time_they_need() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/b/k{PART}", listener.local_addr().unwrap());
    let (all, mut requests) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let (mut connection, _) = listener.accept().await.unwrap();
            let all = all.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                while let Ok(byte) = connection.read_u8().await {
                    head.push(byte);
                    if !head.ends_with(b"\r\n\r\n") {
                        continue;
                    }
                    let length = String::from_utf8_lossy(&head).to_ascii_lowercase();
                    let length = length.split("content-length: ").nth(1).unwrap();
                    let length = length.lines().next().unwrap().parse().unwrap();
                    head.clear();
                    connection.read_exact(&mut vec![0; length]).await.unwrap();
                    let (answer, when) = tokio::sync::oneshot::channel::<()>();
                    all.send(answer).unwrap();
                    if when.await.is_ok() {
                        let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
                        let _ = connection.write_all(answer).await;
                    }
                }
            });
        }
    });
    let send = |client: SharedHttpClient, length, failed| {
        let upload = http::Request::put(&url).header("content-length", length);
        let upload = upload.body(SdkBody::from(vec![0; length])).unwrap();
        let upload = HttpRequest::try_from(upload).unwrap();
        upload_try((failed, false), Next::Retries, async move {
            connector(&client).call(upload).await
        })
    };
    let usual = |answered_after, unanswered, end| Sent {
        parts: 8,
        length: 1000,
        failed: 0,
        answered_after,
        unanswered,
        end,
    };
    for rounds in [
        // Nobody knows at first how long it takes, and then it takes long, and one is lost.
        vec![
            usual(1000, 0, (0, 0)),
            usual(50, 0, (0, 0)),
            usual(50, 0, (0, 0)),
            usual(50, 0, (0, 0)),
            usual(50, 0, (0, 0)),
            usual(50, 1, (1, 200)),
        ],
        // A short one is answered first.
        vec![
            Sent {
                parts: 1,
                length: 499,
                ..usual(1, 0, (0, 0))
            },
            usual(200, 0, (0, 0)),
        ],
        // The proxy is quick at first. After the ones that end too early, it is clear that it is
        // not any more.
        vec![
            usual(1, 0, (0, 0)),
            usual(110, 0, (8, 30)),
            usual(110, 0, (0, 0)),
            Sent {
                failed: 1,
                ..usual(230, 0, (0, 0))
            },
        ],
    ] {
        let client = http_client();
        for Sent {
            parts,
            length,
            failed,
            answered_after,
            unanswered,
            end: (ends, after),
        } in rounds
        {
            let began = Instant::now();
            let sent = futures_util::future::join_all((0..parts).map(|_| async {
                let sent = send(client.clone(), length, failed).await;
                (sent, began.elapsed().as_secs())
            }));
            let proxy = async {
                let mut answers = Vec::new();
                while answers.len() < parts {
                    answers.push(requests.recv().await.unwrap());
                }
                // The system can take a moment to confirm the last of them.
                tokio::time::sleep(Duration::from_millis(50)).await;
                tokio::time::pause();
                tokio::time::sleep(Duration::from_secs(answered_after)).await;
                let unanswered = answers.split_off(parts - unanswered);
                answers
                    .into_iter()
                    .for_each(|answer| answer.send(()).unwrap());
                unanswered
            };
            let (went, unanswered) = tokio::join!(sent, proxy);
            tokio::time::resume();
            drop(unanswered);
            let ended: Vec<_> = went.iter().filter(|(sent, _)| sent.is_err()).collect();
            assert_eq!(ended.len(), ends, "{answered_after} {ended:?}");
            for (_, took) in ended {
                assert!((after..after + 30).contains(took), "{after} {took}");
            }
        }
        // The client still works after that.
        let (sent, ()) = tokio::join!(send(client, 1000, 0), async {
            requests.recv().await.unwrap().send(()).unwrap();
        });
        sent.unwrap();
    }
}

/// Also if syq itself has nothing more to send for now.
#[tokio::test]
async fn a_part_that_got_stuck_ends_whatever_its_source_does() {
    // The system takes all of this, and more of it than the service.
    let some = http_body::Frame::data(bytes::Bytes::from(vec![0; 650_000]));
    let some = futures_util::stream::iter([Ok::<_, std::io::Error>(some)]);
    let some = futures_util::StreamExt::chain(some, futures_util::stream::pending());
    let some = SdkBody::from_body_1_x(http_body_util::StreamBody::new(some));
    let went = put(PART, (4 << 20, some), Serves::Stuck, (false, Some(1))).await;
    let text = format!("{:?}", anyhow::Error::from(went.sent.unwrap_err()));
    assert!(
        text.contains("no data of the upload moved for 300 s"),
        "{text}"
    );
}

/// It can take any time as long as something moves, or as syq has nothing to send. Other
/// requests have no such limit, and no connection with an answer ends with a reset.
#[tokio::test]
async fn what_moves_goes_on() {
    // As the file gives it, it takes longer than that.
    let waits = futures_util::stream::iter(0..4);
    let waits = futures_util::StreamExt::then(waits, |_| async {
        tokio::time::sleep(Duration::from_secs(400)).await;
        let piece = bytes::Bytes::from(vec![0; 1 << 20]);
        Ok::<_, std::io::Error>(http_body::Frame::data(piece))
    });
    let waits = http_body_util::StreamBody::new(waits);
    let waits = (4 << 20, SdkBody::from_body_1_x(waits));
    for (query, body, service, least) in [
        (PART, zeros(2 << 20), Serves::Answers(25), 25),
        (PART, zeros(2 << 20), Serves::Works(300), 300),
        (PART, zeros(2 << 20), Serves::Slow, 1000),
        (PART, waits, Serves::Answers(1), 1600),
        ("", zeros(2 << 20), Serves::Answers(3600), 3600),
        (
            "?partNumber=1&uploadId=u&copies",
            zeros(0),
            Serves::Answers(300),
            300,
        ),
    ] {
        let sends = put(query, body, service, (false, Some(1)));
        let went = upload_try((0, false), Next::Retries, sends).await;
        assert!(went.sent.is_ok(), "{query} {service:?} {:?}", went.sent);
        assert!(
            went.seconds >= least,
            "{query} {service:?} {}",
            went.seconds
        );
        assert!(!went.reset, "{query} {service:?}");
    }
}

/// A small upload can come in pieces as well, as with a limited rate. The service has it once it
/// has the last one.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_upload_is_there_once_its_last_piece_is() {
    use crate::s3::stall::{in_flight, InFlight};
    use tokio::io::AsyncReadExt as _;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = http_client();
    for (pieces, says_length) in [(1, true), (2, true), (2, false)] {
        let (more, rest) = tokio::sync::mpsc::unbounded_channel();
        let piece = || http_body::Frame::data(bytes::Bytes::from(vec![0; 1000]));
        let body = if pieces == 1 {
            SdkBody::from(vec![0; 1000])
        } else {
            more.send(piece()).unwrap();
            let rest = futures_util::stream::unfold(rest, |mut rest| async {
                Some((Ok::<_, std::io::Error>(rest.recv().await?), rest))
            });
            let rest = futures_util::StreamExt::fuse(rest);
            SdkBody::from_body_1_x(http_body_util::StreamBody::new(rest))
        };
        let url = format!("http://{}/b/k", listener.local_addr().unwrap());
        let mut upload = http::Request::put(url);
        if says_length {
            upload = upload.header("content-length", 1000 * pieces);
        }
        let mut upload = HttpRequest::try_from(upload.body(body).unwrap()).unwrap();
        let counted = in_flight(&mut upload, None);
        let InFlight::Upload(state) = &counted else {
            panic!("it is no upload");
        };
        let sends = tokio::spawn(connector(&client).call(upload));
        let (mut connection, _) = listener.accept().await.unwrap();
        // The head is shorter than that.
        connection.read_exact(&mut vec![0; 1000]).await.unwrap();
        if pieces > 1 {
            // Everything that was sent is confirmed.
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(state.is_there().is_none(), "{says_length}");
            more.send(piece()).unwrap();
            drop(more);
        }
        while state.is_there().is_none() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        sends.abort();
    }
}

/// Many services offer HTTP/2 and prefer it. A request must get a connection of
/// its own all the same, and leave it to a later one.
#[tokio::test(flavor = "multi_thread")]
async fn each_request_in_flight_has_a_connection_of_its_own() {
    const REQUESTS: usize = 3;
    const LATER: usize = 5;
    let (config, trust) = certified();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("https://{}/bucket/object", listener.local_addr().unwrap());
    // The protocol of each connection on which a request arrived.
    let arrived = Arc::new((Mutex::new(Vec::new()), Condvar::new()));
    let (seen, config) = (arrived.clone(), Arc::new(config));
    thread::spawn(move || {
        for socket in listener.incoming() {
            let (config, seen) = (config.clone(), seen.clone());
            thread::spawn(move || {
                let session = ServerConnection::new(config).unwrap();
                let mut connection = StreamOwned::new(session, socket.unwrap());
                let mut first = true;
                while request(&mut connection).is_some() {
                    if std::mem::take(&mut first) {
                        let (protocols, more) = &*seen;
                        let protocol = connection.conn.alpn_protocol().map(<[u8]>::to_vec);
                        let mut protocols = protocols.lock().unwrap();
                        protocols.push(protocol);
                        more.notify_all();
                        // None of the first is answered before all are there.
                        let missing = |seen: &mut Vec<_>| seen.len() < REQUESTS;
                        let limit = Duration::from_secs(20);
                        drop(more.wait_timeout_while(protocols, limit, missing));
                    }
                    let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndata";
                    connection.write_all(answer).unwrap();
                }
            });
        }
    });

    let client = with_trust(trust);
    let fetch = || async {
        let response = get(&client, &url).await.unwrap();
        let body = aws_smithy_types::byte_stream::ByteStream::new(response.into_body());
        assert_eq!(body.collect().await.unwrap().to_vec(), b"data");
    };
    let seen = || arrived.0.lock().unwrap().clone();
    futures_util::future::join_all((0..REQUESTS).map(|_| fetch())).await;
    assert_eq!(seen(), vec![Some(b"http/1.1".to_vec()); REQUESTS]);
    // A connection may still be on its way back when the next request starts.
    for _ in 0..LATER {
        fetch().await;
    }
    assert!(seen().len() < REQUESTS + LATER, "{}", seen().len());
}

/// The SDK gives a connection up if it may be at fault for an error.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_that_is_given_up_is_not_used_again() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let connections = Arc::new(Mutex::new(Vec::new()));
    let used = connections.clone();
    thread::spawn(move || {
        for (number, socket) in listener.incoming().enumerate() {
            let (mut socket, used) = (socket.unwrap(), used.clone());
            thread::spawn(move || {
                while request(&mut socket).is_some() {
                    used.lock().unwrap().push(number);
                    let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
                    socket.write_all(answer).unwrap();
                }
            });
        }
    });
    let connector = connector(&http_client());
    // Which connection a request took, which is then given up or not.
    let send = |give_up: bool| {
        let request = http::Request::head(&url).body(SdkBody::empty()).unwrap();
        let mut request = HttpRequest::try_from(request).unwrap();
        let capture = CaptureSmithyConnection::new();
        request.add_extension(capture.clone());
        let (connector, connections) = (&connector, &connections);
        async move {
            connector.call(request).await.unwrap();
            if give_up {
                capture.get().unwrap().poison();
            }
            *connections.lock().unwrap().last().unwrap()
        }
    };
    // A connection may still be on its way back when the next request starts.
    let mut taken = vec![send(false).await];
    while !taken.windows(2).any(|pair| pair[0] == pair[1]) {
        assert!(taken.len() < 100, "none was used again: {taken:?}");
        taken.push(send(false).await);
    }
    let bad = send(true).await;
    for _ in 0..10 {
        assert_ne!(send(false).await, bad);
    }
}

/// Whether the SDK and syq try a request again depends on the kind of error.
#[tokio::test(start_paused = true)]
async fn errors_are_told_apart() {
    // Pre-warm TLS before pausing-clock requests so `spawn_blocking` cannot
    // race with virtual time auto-advance before the TCP/TLS handshake runs.
    let client = http_client_for(Default::default(), Some(crate::tls::client_config()), false);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();

    // The service accepts connections, but does not answer the TLS handshake.
    let error = get(&client, &format!("https://{address}/")).await;
    let error = error.unwrap_err();
    assert!(error.is_timeout(), "{error:?}");
    let text = format!("{:?}", anyhow::Error::from(error));
    assert!(text.contains("no connection within"), "{text}");

    let (_held, address) = super::tcp::closed_port().await;
    let error = get(&client, &format!("http://{address}/")).await;
    let error = error.unwrap_err();
    assert!(error.is_io(), "{error:?}");
}

/// A service may close a connection just as a request takes it.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_that_closes_without_an_answer_may_be_replaced() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    thread::spawn(move || {
        for socket in listener.incoming() {
            request(&mut socket.unwrap());
        }
    });
    let error = get(&http_client(), &url).await.unwrap_err();
    assert_eq!(
        error.as_other(),
        Some(ErrorKind::TransientError),
        "{error:?}"
    );
}

/// Where memory is short, the kernel keeps little of an upload that it cannot
/// send yet. Connections are otherwise left as they are.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn connections_keep_little_unsent_only_where_memory_is_short() {
    use std::os::fd::AsRawFd;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let uri: http::Uri = format!("http://{}", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let mut kept = Vec::new();
    for short_of_memory in [false, true] {
        let mut connect = Connect::new(Default::default(), None, short_of_memory);
        let MaybeHttpsStream::Http(stream) = connect.call(uri.clone()).await.unwrap() else {
            panic!("a plain address got TLS");
        };
        let (mut unsent, mut length): (libc::c_int, libc::socklen_t) = (0, 4);
        let status = unsafe {
            libc::getsockopt(
                stream.inner().as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_NOTSENT_LOWAT,
                std::ptr::from_mut(&mut unsent).cast(),
                &mut length,
            )
        };
        assert_eq!(status, 0);
        kept.push(unsent);
    }
    assert_eq!(kept[1], 1 << 20);
    assert_ne!(kept[0], kept[1]);
}

/// While nothing is sent, the system asks the other end for signs of life.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn connections_ask_for_signs_of_life() {
    use std::os::fd::AsRawFd;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let uri = format!("http://{}", listener.local_addr().unwrap());
    let connection = Connect::new(Default::default(), None, false)
        .call(uri.parse().unwrap())
        .await;
    let MaybeHttpsStream::Http(stream) = connection.unwrap() else {
        panic!("a plain address got TLS");
    };
    let option = |level, name| {
        let socket = stream.inner().as_raw_fd();
        let (mut value, mut length): (libc::c_int, libc::socklen_t) = (0, 4);
        let to = std::ptr::from_mut(&mut value).cast();
        let status = unsafe { libc::getsockopt(socket, level, name, to, &mut length) };
        assert_eq!(status, 0);
        value
    };
    assert_ne!(option(libc::SOL_SOCKET, libc::SO_KEEPALIVE), 0);
    #[cfg(target_os = "linux")]
    let after = libc::TCP_KEEPIDLE;
    #[cfg(target_os = "macos")]
    let after = libc::TCP_KEEPALIVE;
    let options = [after, libc::TCP_KEEPINTVL, libc::TCP_KEEPCNT];
    let options = options.map(|name| option(libc::IPPROTO_TCP, name));
    assert_eq!(options, [30, 30, 30]);
}

/// Linux holds the port of a connection for a minute if this end closes it first.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn the_service_closes_a_connection_first() {
    let held = |port: u16| {
        let all = std::fs::read_to_string("/proc/net/tcp").unwrap();
        let here = format!("0100007F:{port:04X} ");
        all.lines().any(|line| {
            let mut fields = line.split_whitespace().skip(1);
            let this = fields.next().is_some_and(|from| here.trim() == from);
            this && fields.nth(1) == Some("06")
        })
    };
    for http2 in [false, true] {
        let closed_first = async || {
            let (config, trust) = certified();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("https://{}/", listener.local_addr().unwrap());
            let service = tokio::task::spawn_blocking(move || {
                let (socket, client) = listener.accept().unwrap();
                let session = ServerConnection::new(Arc::new(config)).unwrap();
                let mut connection = StreamOwned::new(session, socket);
                if !http2 {
                    request(&mut connection).unwrap();
                    let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
                    connection.write_all(answer).unwrap();
                }
                // This fails if the connection ends without a goodbye.
                std::io::copy(&mut connection, &mut std::io::sink()).unwrap();
                client.port()
            });
            if http2 {
                let Connect { tcp, https, .. } = Connect::new(Arc::default(), Some(trust), false);
                let ends = tcp::Ends(tcp.end.clone());
                let stream = connect_to(url.parse().unwrap(), tcp, https, Some(Config::default()));
                let stream = stream.await.unwrap();
                assert!(uses_http2(&stream));
                let socket = multiplex::Socket::start(stream).await.unwrap();
                let_close((ends, socket)).await;
            } else {
                let client = with_trust(trust);
                get(&client, &url).await.unwrap();
                let_close(client).await;
            }
            let port = service.await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            !held(port)
        };
        let mut attempts = 0;
        // On a busy machine, the service may take longer than syq waits for it.
        while !closed_first().await {
            attempts += 1;
            assert!(attempts < 10, "HTTP/2: {http2}");
        }
    }
}

#[tokio::test]
async fn the_end_comes_once_nobody_has_the_client_any_more() {
    let connect = Connect::new(Arc::default(), None, false);
    let end = connect.tcp.end.clone();
    let client = over(connect);
    let other = client.clone();
    let mut comes = Box::pin(end.comes());
    drop(client);
    assert!(futures_util::poll!(&mut comes).is_pending());
    drop(other);
    assert!(futures_util::poll!(&mut comes).is_ready());
}

/// A request can take the connection of another while its own is still being opened. That one
/// can get stuck, and would keep the pool with all the others.
#[tokio::test]
async fn a_connection_that_is_still_being_opened_holds_up_no_goodbye() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    async fn read(connection: &mut (impl tokio::io::AsyncRead + Unpin)) {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(connection.read_u8().await.unwrap());
        }
    }
    let (config, trust) = certified();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}/", listener.local_addr().unwrap());
    let client = with_trust(trust);
    let (asked, first_asked) = tokio::sync::oneshot::channel::<()>();
    let service = tokio::spawn(async move {
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let first = listener.accept().await.unwrap().0;
        let mut first = acceptor.accept(first).await.unwrap();
        read(&mut first).await;
        asked.send(()).unwrap();
        let _stuck = listener.accept().await.unwrap().0;
        for again in [true, false] {
            let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
            first.write_all(answer).await.unwrap();
            first.flush().await.unwrap();
            if again {
                read(&mut first).await;
            }
        }
        // This fails if the connection ends without a goodbye.
        first.read(&mut [0]).await.unwrap()
    });
    {
        let mut first = std::pin::pin!(get(&client, &url));
        tokio::select! { _ = &mut first => panic!(), asked = first_asked => asked.unwrap() }
        let (first, second) = tokio::join!(first, get(&client, &url));
        first.unwrap();
        second.unwrap();
    }
    let_close(client).await;
    let goodbye = tokio::time::timeout(CONNECT_TIMEOUT / 3, service).await;
    assert_eq!(goodbye.unwrap().unwrap(), 0);
}

/// Google Cloud Storage refuses a request that starts an upload in parts or
/// copies an object if it leaves its length out.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_that_could_have_a_body_says_that_it_has_none() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/bucket/object", listener.local_addr().unwrap());
    let methods = ["POST", "PUT", "GET"];
    let heads = thread::spawn(move || {
        methods.map(|_| {
            let (mut socket, _) = listener.accept().unwrap();
            let head = request(&mut socket).unwrap();
            let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            socket.write_all(answer).unwrap();
            head.to_ascii_lowercase()
        })
    });
    let client = http_client();
    for method in methods {
        let request = http::Request::builder().method(method).uri(&url);
        let request = request.body(SdkBody::empty()).unwrap();
        let request = HttpRequest::try_from(request).unwrap();
        connector(&client).call(request).await.unwrap();
    }
    let heads = heads.join().unwrap();
    let says = heads.map(|head| head.matches("\r\ncontent-length: 0\r\n").count());
    assert_eq!(says, [1, 1, 0]);
}

/// AWS hears that the contents of a larger upload follow. Others were no faster with that.
#[test]
fn larger_uploads_to_aws_are_announced() {
    const AWS: &str = "https://s3.eu-central-1.amazonaws.com/bucket/object";
    // As the SDK names it unless the user names an endpoint.
    const BUCKET: &str = "https://a.bucket.s3.eu-central-1.amazonaws.com/object";
    let part = format!("{AWS}?partNumber=1&uploadId=x");
    for (method, url, length, announced) in [
        ("PUT", AWS, 2 << 20, true),
        ("PUT", BUCKET, 2 << 20, true),
        ("PUT", &part, 8 << 20, true),
        ("PUT", AWS, (2 << 20) - 1, false),
        ("POST", AWS, 2 << 20, false),
        ("PUT", "https://storage.googleapis.com/b/o", 8 << 20, false),
        ("PUT", "http://127.0.0.1:9000/bucket/object", 8 << 20, false),
    ] {
        let request = http::Request::builder().method(method).uri(url);
        let request = request.header("content-length", length);
        let mut request = request.body(SdkBody::empty()).unwrap();
        announce(&mut request);
        let says = request
            .headers()
            .get("expect")
            .map(|value| value.as_bytes());
        let go_ahead = announced.then_some(&b"100-continue"[..]);
        assert_eq!(says, go_ahead, "{method} {url} {length}");
    }
    // What the user asks for is signed as it is.
    let request = http::Request::put(AWS).header("content-length", 2 << 20);
    let request = request.header("expect", "100-Continue");
    let mut request = request.body(SdkBody::empty()).unwrap();
    announce(&mut request);
    let says: Vec<_> = request.headers().get_all("expect").iter().collect();
    assert_eq!(says, ["100-Continue"]);
}

/// The contents of an upload follow at once, also if the service says that it expects them. That
/// is not its answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_go_ahead_is_no_answer() {
    const SIZE: usize = 3 << 20;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let serve = |mut connection: std::net::TcpStream| {
        while let Some(head) = request(&mut connection) {
            let head = head.to_ascii_lowercase();
            assert!(head.contains("\r\nexpect: 100-continue\r\n"), "{head}");
            // It may say so before or after it has all, or not at all.
            let go_ahead = |connection: &mut std::net::TcpStream, when: &str| {
                if head.starts_with(&format!("put /{when} ")) {
                    connection
                        .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                        .unwrap();
                }
            };
            go_ahead(&mut connection, "before");
            connection.read_exact(&mut vec![0; SIZE]).unwrap();
            go_ahead(&mut connection, "after");
            let answer = b"HTTP/1.1 200 OK\r\nETag: x\r\nContent-Length: 0\r\n\r\n";
            connection.write_all(answer).unwrap();
        }
    };
    // The next upload opens a connection of its own if the last one is not free by then.
    thread::spawn(move || {
        for connection in listener.incoming() {
            thread::spawn(move || serve(connection.unwrap()));
        }
    });
    let client = http_client();
    for when in ["before", "after", "never"] {
        let upload = http::Request::put(format!("http://{address}/{when}"))
            .header("content-length", SIZE)
            .header("expect", "100-continue")
            .body(SdkBody::from(vec![0; SIZE]))
            .unwrap();
        let sent = connector(&client).call(HttpRequest::try_from(upload).unwrap());
        let answer = sent.await.unwrap();
        assert_eq!(answer.status().as_u16(), 200);
        assert_eq!(answer.headers().get("etag"), Some("x"));
    }
}

/// A service that says on `comes` when it has the head of a request. It reads the rest and answers
/// when it may, and says so as well.
struct Asked {
    address: std::net::SocketAddr,
    comes: tokio::sync::mpsc::UnboundedReceiver<()>,
    may: std::sync::mpsc::Sender<()>,
}
impl Asked {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (came, comes) = tokio::sync::mpsc::unbounded_channel();
        let (may, answers) = std::sync::mpsc::channel::<()>();
        let answers = Arc::new(Mutex::new(answers));
        thread::spawn(move || {
            for connection in listener.incoming() {
                let (came, answers) = (came.clone(), answers.clone());
                let mut connection = connection.unwrap();
                thread::spawn(move || {
                    while let Some(head) = request(&mut connection) {
                        came.send(()).unwrap();
                        answers.lock().unwrap().recv().unwrap();
                        let length = head.to_ascii_lowercase();
                        let length = length.split("content-length: ").nth(1).unwrap();
                        let length = length.split('\r').next().unwrap().parse().unwrap();
                        connection.read_exact(&mut vec![0; length]).unwrap();
                        let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
                        connection.write_all(answer).unwrap();
                        came.send(()).unwrap();
                    }
                });
            }
        });
        Self {
            address,
            comes,
            may,
        }
    }
    fn put(&self, size: usize) -> HttpRequest {
        let put = http::Request::put(format!("http://{}/bucket/object", self.address));
        let put = put.header("content-length", size);
        HttpRequest::try_from(put.body(SdkBody::from(vec![0; size])).unwrap()).unwrap()
    }
    async fn came(&mut self) {
        self.comes.recv().await.unwrap();
    }
}
/// Until all of these are at the other end.
async fn are_there(tries: &crate::s3::stall::Tries) {
    while !tries.are_there() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// An attempt at an upload can have its answer, and its connection the next request, before anybody
/// knows that it is over. Then the other attempt does not end that connection, though nobody has
/// looked before what came on it.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_that_goes_on_is_not_cut() {
    use crate::s3::stall;
    let mut service = Asked::start();
    let client = http_client();
    let tries = stall::Tries::default();
    let mut first = service.put(100);
    let in_flight = stall::in_flight(&mut first, Some(tries.clone()));
    let first = tokio::spawn(connector(&client).call(first));
    service.came().await;
    service.may.send(()).unwrap();
    service.came().await;
    first.await.unwrap().unwrap();
    // Until the connection is free.
    tokio::time::sleep(Duration::from_millis(50)).await;
    // More than it takes at once.
    let next = tokio::spawn(connector(&client).call(service.put(32 << 20)));
    service.came().await;
    assert!(!tries.cut());
    drop(in_flight);
    service.may.send(()).unwrap();
    next.await.unwrap().unwrap();
}

/// An attempt is not given up if its answer has come, though nobody has looked at that yet.
#[tokio::test(flavor = "multi_thread")]
async fn an_attempt_is_not_cut_once_its_answer_is_there() {
    use crate::s3::stall;
    let mut service = Asked::start();
    let tries = stall::Tries::default();
    let mut first = service.put(100);
    let _in_flight = stall::in_flight(&mut first, Some(tries.clone()));
    let client = http_client();
    let first = connector(&client).call(first);
    tokio::pin!(first);
    tokio::select! {
        _ = &mut first => panic!("it has no answer"),
        () = service.came() => {}
    }
    are_there(&tries).await;
    service.may.send(()).unwrap();
    service.came().await;
    // It may be on its way from the system to the count of what has come.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!tries.cut());
    assert_eq!(first.await.unwrap().status().as_u16(), 200);
}

/// Plain HTTP S3 requests must not trigger system certificate loading, while
/// HTTPS requests on the same client lazily load system roots, enforce trust,
/// and negotiate HTTP/1.1.
#[tokio::test(flavor = "multi_thread")]
async fn plain_http_does_not_load_tls_roots_and_https_initializes_lazily() {
    use crate::process::CommandExt as _;
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    const CHILD: &str = "SYQ_TEST_LAZY_S3_TLS_CHILD";
    const HTTP_URL: &str = "SYQ_TEST_LAZY_S3_HTTP_URL";
    const HTTPS_TRUSTED_URL: &str = "SYQ_TEST_LAZY_S3_HTTPS_TRUSTED_URL";
    const HTTPS_TRUSTED_DER: &str = "SYQ_TEST_LAZY_S3_HTTPS_TRUSTED_DER";
    const HTTPS_UNTRUSTED_URL: &str = "SYQ_TEST_LAZY_S3_HTTPS_UNTRUSTED_URL";

    if std::env::var_os(CHILD).is_some() {
        let http_url = std::env::var(HTTP_URL).unwrap();
        let trusted_url = std::env::var(HTTPS_TRUSTED_URL).unwrap();
        let trusted_der = STANDARD
            .decode(std::env::var(HTTPS_TRUSTED_DER).unwrap())
            .unwrap();
        let untrusted_url = std::env::var(HTTPS_UNTRUSTED_URL).unwrap();

        assert!(!crate::tls::roots_loaded(), "TLS roots loaded before start");
        let client = http_client();
        let _ = http_client_for(Default::default(), None, true);
        assert!(
            !crate::tls::roots_loaded(),
            "creating S3 HTTP clients must not load TLS roots"
        );

        let response = get(&client, &http_url).await.unwrap();
        let body = aws_smithy_types::byte_stream::ByteStream::new(response.into_body())
            .collect()
            .await
            .unwrap()
            .to_vec();
        assert_eq!(body, b"plain");
        assert!(
            !crate::tls::roots_loaded(),
            "plain HTTP requests must not load TLS roots"
        );

        let mut connect = Connect::new(Default::default(), None, false);
        let plain_uri: http::Uri = http_url.parse().unwrap();
        assert!(matches!(
            connect.call(plain_uri).await.unwrap(),
            MaybeHttpsStream::Http(_)
        ));
        assert!(
            connect.https.get().is_none(),
            "plain HTTP must not initialize the HTTPS connector"
        );
        let unsupported = connect
            .call(http::Uri::from_static("ftp://127.0.0.1/"))
            .await
            .unwrap_err();
        assert!(
            unsupported.to_string().contains("unsupported scheme ftp"),
            "{unsupported}"
        );
        assert!(
            connect.https.get().is_none(),
            "unsupported scheme must not initialize the HTTPS connector"
        );
        let missing = connect
            .call(http::Uri::from_static("/path"))
            .await
            .unwrap_err();
        assert!(missing.to_string().contains("missing scheme"), "{missing}");
        assert!(
            connect.https.get().is_none(),
            "missing scheme must not initialize the HTTPS connector"
        );
        assert!(
            !crate::tls::roots_loaded(),
            "unsupported or missing schemes must not load TLS roots"
        );

        // Explicit trust (`with_trust`) must never
        // load system roots.
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(trusted_der))
            .unwrap();
        let explicit_trust = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let explicit_client = with_trust(explicit_trust);
        let response = get(&explicit_client, &trusted_url).await.unwrap();
        let body = aws_smithy_types::byte_stream::ByteStream::new(response.into_body())
            .collect()
            .await
            .unwrap()
            .to_vec();
        assert_eq!(body, b"secure");
        assert!(
            !crate::tls::roots_loaded(),
            "explicit TLS config must not load system TLS roots"
        );

        // First lazy HTTPS request loads system roots and speaks HTTP/1.1.
        let response = get(&client, &trusted_url).await.unwrap();
        let body = aws_smithy_types::byte_stream::ByteStream::new(response.into_body())
            .collect()
            .await
            .unwrap()
            .to_vec();
        assert_eq!(body, b"secure");
        assert!(
            crate::tls::roots_loaded(),
            "HTTPS request must load system TLS roots"
        );

        // Untrusted certificates are still refused.
        assert!(
            get(&client, &untrusted_url).await.is_err(),
            "untrusted HTTPS certificate must be rejected"
        );
        return;
    }

    let plain_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let http_url = format!("http://{}/plain", plain_listener.local_addr().unwrap());
    thread::spawn(move || {
        for socket in plain_listener.incoming() {
            let mut socket = socket.unwrap();
            thread::spawn(move || {
                while request(&mut socket).is_some() {
                    let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nplain";
                    let _ = socket.write_all(answer);
                }
            });
        }
    });

    let start_https = |body: &'static [u8]| {
        let certified = rcgen::generate_simple_self_signed(["127.0.0.1".to_owned()]).unwrap();
        let pem = certified.cert.pem();
        let certificate = certified.cert.der().clone();
        let der_b64 = STANDARD.encode(certificate.as_ref());
        let key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()).into();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key)
            .unwrap();
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("https://{}/secure", listener.local_addr().unwrap());
        let protocols = Arc::new(Mutex::new(Vec::new()));
        let seen = protocols.clone();
        let config = Arc::new(config);
        thread::spawn(move || {
            for socket in listener.incoming() {
                let (config, seen) = (config.clone(), seen.clone());
                thread::spawn(move || {
                    let session = ServerConnection::new(config).unwrap();
                    let mut connection = StreamOwned::new(session, socket.unwrap());
                    if request(&mut connection).is_some() {
                        seen.lock()
                            .unwrap()
                            .push(connection.conn.alpn_protocol().map(<[u8]>::to_vec));
                        let header =
                            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                        let _ = connection.write_all(header.as_bytes());
                        let _ = connection.write_all(body);
                    }
                });
            }
        });
        (url, pem, der_b64, protocols)
    };

    let (trusted_url, trusted_pem, trusted_der, trusted_protocols) = start_https(b"secure");
    let (untrusted_url, _untrusted_pem, _untrusted_der, untrusted_protocols) =
        start_https(b"wrong");

    let temp = crate::test_support::tempdir().unwrap();
    let ca = temp.path().join("ca.pem");
    std::fs::write(&ca, trusted_pem).unwrap();

    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "s3::client::transport::tests::plain_http_does_not_load_tls_roots_and_https_initializes_lazily",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .env(HTTP_URL, &http_url)
        .env(HTTPS_TRUSTED_URL, &trusted_url)
        .env(HTTPS_TRUSTED_DER, &trusted_der)
        .env(HTTPS_UNTRUSTED_URL, &untrusted_url)
        .env("SSL_CERT_FILE", &ca)
        .env_remove("SSL_CERT_DIR")
        .capture_output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        *trusted_protocols.lock().unwrap(),
        vec![Some(b"http/1.1".to_vec()); 2]
    );
    assert!(
        untrusted_protocols.lock().unwrap().is_empty(),
        "untrusted HTTPS server must not receive a request"
    );
}

/// How many connections there have been, and how many requests there are at once and at the
/// most.
#[derive(Clone, Debug, Default, PartialEq)]
struct Seen {
    connections: usize,
    requests: usize,
    most: usize,
}

/// A service that takes a while to answer each request, and tells what it has seen.
fn slow_service() -> (String, Arc<Mutex<Seen>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let seen = Arc::<Mutex<Seen>>::default();
    let counts = seen.clone();
    thread::spawn(move || {
        for socket in listener.incoming() {
            let (mut socket, counts) = (socket.unwrap(), counts.clone());
            counts.lock().unwrap().connections += 1;
            thread::spawn(move || {
                while request(&mut socket).is_some() {
                    {
                        let seen = &mut *counts.lock().unwrap();
                        seen.requests += 1;
                        seen.most = seen.most.max(seen.requests);
                    }
                    thread::sleep(Duration::from_millis(20));
                    counts.lock().unwrap().requests -= 1;
                    let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
                    socket.write_all(answer).unwrap();
                }
            });
        }
    });
    (url, seen)
}

/// A client on a machine with ports for only so many connections.
fn with_ports(
    room: usize,
    tls: Option<rustls::ClientConfig>,
) -> (SharedHttpClient, Arc<ports::Ports>) {
    let mut connect = Connect::new(Arc::default(), tls, false);
    let ports = Arc::new(ports::Ports::with_room(room));
    connect.tcp.ports = ports.clone();
    (SharedHttpClient::new(over(connect)), ports)
}

/// So many requests at once, which must all be answered.
async fn get_all(client: &SharedHttpClient, url: &str, requests: usize) {
    let all = futures_util::future::join_all((0..requests).map(|_| get(client, url)));
    let all = tokio::time::timeout(Duration::from_secs(20), all).await;
    let all = all.unwrap();
    assert!(all.iter().all(Result::is_ok), "{all:?}");
}

/// More requests than there are ports take turns on the connections that there are. None
/// of them fails, and no connection is lost.
#[tokio::test(flavor = "multi_thread")]
async fn requests_share_the_connections_that_there_are_ports_for() {
    let (url, seen) = slow_service();
    let (client, _) = with_ports(3, None);
    get_all(&client, &url, 200).await;
    seen.lock().unwrap().most = 0;
    get_all(&client, &url, 60).await;
    let all = Seen {
        connections: 3,
        requests: 0,
        most: 3,
    };
    assert_eq!(*seen.lock().unwrap(), all);
}

/// Once ports are free again, requests get connections of their own. That includes the
/// first, as earlier copies can have left no port even for that.
#[tokio::test(flavor = "multi_thread")]
async fn requests_connect_once_there_are_ports() {
    for room in [0, 1] {
        let (url, seen) = slow_service();
        let (client, ports) = with_ports(room, None);
        let more = async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            ports.set_room(100);
        };
        tokio::join!(more, get_all(&client, &url, 100));
        assert!(seen.lock().unwrap().connections > 1);
    }
}

/// The time that a request took that had to wait for a port says nothing about how far away
/// the service is. Nor does that time count for the connection.
#[tokio::test(flavor = "multi_thread")]
async fn a_response_tells_whether_its_request_had_to_wait_for_a_port() {
    let (url, _) = slow_service();
    let ahead = Arc::<Ahead>::default();
    let mut connect = Connect::new(ahead.clone(), None, false);
    let ports = Arc::new(ports::Ports::with_room(0));
    connect.tcp.ports = ports.clone();
    let client = SharedHttpClient::new(over(connect));
    let more = async {
        tokio::time::sleep(Duration::from_millis(400)).await;
        // The next request may come before the connection of this one is free again.
        ports.set_room(2);
    };
    let (response, ()) = tokio::join!(get(&client, &url), more);
    assert!(response.unwrap().extension::<Held>().is_some());
    assert!(ahead.round().unwrap() < Duration::from_millis(300));
    let response = get(&client, &url).await.unwrap();
    assert!(response.extension::<Held>().is_none());
}

/// Some requests have a time limit that is shorter than the wait.
#[tokio::test(start_paused = true)]
async fn a_request_that_ends_without_a_port_has_waited_for_one() {
    for room in [0, 1] {
        let (client, _) = with_ports(room, None);
        let mut request = HttpRequest::empty();
        // Nobody answers there.
        request.set_uri("http://127.0.0.1:8000/").unwrap();
        let waited = Waited::default();
        request.add_extension(waited.clone());
        let answer = connector(&client).call(request);
        let ended = tokio::time::timeout(Duration::from_secs(10), answer).await;
        assert!(room == 1 || ended.is_err());
        assert_eq!(waited.0.load(Relaxed), room == 0);
    }
}

/// The wait for a port has one end for all requests, and later ones do not begin another.
#[tokio::test(start_paused = true)]
async fn requests_do_not_wait_for_a_port_forever() {
    let (client, _) = with_ports(0, None);
    let began = Instant::now();
    let fail = || async {
        let error = get(&client, "http://127.0.0.1:8000/").await.unwrap_err();
        assert!(error.is_io(), "{error:?}");
        began.elapsed()
    };
    let all = futures_util::future::join_all((0..1024).map(|_| fail())).await;
    let ends = |time: &Duration| (ports::LONGEST..=Duration::from_secs(91)).contains(time);
    assert!(all.iter().all(ends), "{:?}", all.iter().max());
    let again = began.elapsed();
    assert!(fail().await - again < Duration::from_secs(1));
}

/// A shortage that nobody has noticed for a while has no part in the next one, nor does a
/// connection that has got a port only after a later one failed.
#[tokio::test(start_paused = true)]
async fn each_shortage_has_a_wait_of_its_own() {
    let to: http::Uri = "http://storage.example/".parse().unwrap();
    let ports = ports::Ports::default();
    let connect = async |patience: bool, after: Duration, port: bool| {
        let capture = capture_connection(&mut http::Request::new(()));
        let patience = patience.then(|| ports::Patience::new(capture, Arc::default(), None));
        let connect = || async {
            tokio::time::sleep(after).await;
            let error = std::io::Error::from(std::io::ErrorKind::AddrNotAvailable);
            port.then_some(()).ok_or(BoxError::from(error))
        };
        let began = Instant::now();
        let connected = ports.connect(&to, true, patience.as_ref(), connect);
        (connected.await.is_ok(), began.elapsed())
    };
    const NOW: Duration = Duration::ZERO;
    let whole = |(ok, took): (bool, Duration)| !ok && took >= ports::LONGEST;
    assert!(whole(connect(true, NOW, false).await));
    assert!(!whole(connect(true, NOW, false).await));
    tokio::time::sleep(Duration::from_secs(100)).await;
    assert!(whole(connect(true, NOW, false).await));

    // Two look at the same time. The first to get a port ends the shortage, and another one
    // begins before the second gets its own.
    let slow = |after| connect(false, Duration::from_millis(after), true);
    let next = async {
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(!connect(false, NOW, false).await.0);
        tokio::time::sleep(Duration::from_millis(250)).await;
        // It has not ended, so only one at a time looks.
        assert!(!connect(false, NOW, false).await.0);
        assert!(!connect(false, NOW, true).await.0);
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    let second = async {
        tokio::time::sleep(Duration::from_millis(110)).await;
        slow(450).await
    };
    let (first, second, ()) = tokio::join!(slow(300), second, next);
    assert!(first.0 && second.0);
}

/// If the name of the service cannot be looked up for a moment, that says nothing about ports,
/// so the wait for one goes on to the same end.
#[tokio::test(start_paused = true)]
async fn a_failed_lookup_does_not_begin_another_wait_for_a_port() {
    let ports = ports::Ports::default();
    let to = "http://storage.example/".parse().unwrap();
    let began = Instant::now();
    let attempts = std::cell::Cell::new(0);
    let connect = || {
        attempts.set(attempts.get() + 1);
        let no_port = std::io::Error::from(std::io::ErrorKind::AddrNotAvailable);
        let error: BoxError = match attempts.get() % 100 {
            0 => ResolveDnsError::new("not now").into(),
            _ => no_port.into(),
        };
        async { Err::<(), _>(error) }
    };
    let capture = || capture_connection(&mut http::Request::new(()));
    loop {
        let patience = ports::Patience::new(capture(), Arc::default(), None);
        let error = ports.connect(&to, true, Some(&patience), connect).await;
        if source::<ResolveDnsError>(&*error.unwrap_err()).is_none() {
            break;
        }
    }
    let end = ports::LONGEST..ports::LONGEST + Duration::from_secs(1);
    assert!(end.contains(&began.elapsed()), "{:?}", began.elapsed());
}

/// Another request gives its connection back while this one, which has found a port in the
/// meantime, goes through TLS. That is not in vain.
#[tokio::test]
async fn a_connection_that_has_got_a_port_is_finished() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    const ANSWER: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    async fn read(connection: &mut (impl tokio::io::AsyncRead + Unpin)) {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(connection.read_u8().await.unwrap());
        }
    }
    let (config, trust) = certified();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}/", listener.local_addr().unwrap());
    let (client, ports) = with_ports(1, Some(trust));
    let (asked, first_asked) = tokio::sync::oneshot::channel::<()>();
    let service = tokio::spawn(async move {
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let first = listener.accept().await.unwrap().0;
        let mut first = acceptor.accept(first).await.unwrap();
        read(&mut first).await;
        asked.send(()).unwrap();
        let second = listener.accept().await.unwrap().0;
        assert_eq!(second.peek(&mut [0]).await.unwrap(), 1);
        // The second request takes the first connection before its own is ready.
        first.write_all(ANSWER).await.unwrap();
        first.flush().await.unwrap();
        read(&mut first).await;
        first.write_all(ANSWER).await.unwrap();
        first.flush().await.unwrap();
        acceptor.accept(second).await.map(drop)
    });
    let requests = async {
        let mut first = std::pin::pin!(get(&client, &url));
        tokio::select! { _ = &mut first => panic!(), asked = first_asked => asked.unwrap() }
        let mut second = std::pin::pin!(get(&client, &url));
        assert!(futures_util::poll!(&mut second).is_pending());
        ports.set_room(1);
        let (first, second) = tokio::join!(first, second);
        first.unwrap();
        second.unwrap();
        service.await.unwrap().unwrap();
    };
    let limit = Duration::from_secs(20);
    tokio::time::timeout(limit, requests).await.unwrap();
}
