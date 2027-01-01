use super::*;
use crate::s3::client::transport::{
    http_client_for,
    tests::{certified, get},
    Ahead, CONNECT_TIMEOUT,
};
use aws_smithy_runtime_api::client::{
    http::{
        HttpClient, HttpConnector, HttpConnectorSettings, SharedHttpClient, SharedHttpConnector,
    },
    orchestrator::HttpRequest,
    runtime_components::RuntimeComponentsBuilder,
};
use aws_smithy_types::byte_stream::ByteStream;
use bytes::Bytes;
use std::time::Duration;
use tokio::{net::TcpListener, sync::Semaphore};
use tokio_rustls::TlsAcceptor;

fn eligible(request: &Request<SdkBody>) -> bool {
    can_share(request, false)
}

fn for_copy(trust: rustls::ClientConfig) -> SharedHttpClient {
    let ahead = Arc::<Ahead>::default();
    ahead.copying();
    http_client_for(ahead, Some(trust), false)
}

/// A peer that identifies the connection in its response headers and
/// holds every body open until the test lets it finish.
struct Peer {
    client: SharedHttpClient,
    ahead: Arc<Ahead>,
    pools: Arc<Pools>,
    url: String,
    bodies: Arc<Semaphore>,
    listener: tokio::task::JoinHandle<()>,
}
impl Drop for Peer {
    fn drop(&mut self) {
        self.listener.abort();
        self.bodies.close();
    }
}

impl Peer {
    async fn start(streams: u32) -> Self {
        Self::delayed(streams, Duration::ZERO).await
    }

    async fn delayed(streams: u32, first: Duration) -> Self {
        Self::serve(streams, first, ports::Ports::default()).await
    }

    async fn serve(streams: u32, first: Duration, ports: ports::Ports) -> Self {
        let (config, trust) = certified();
        let tls = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "https://{}/bucket/one%20two?versionId=x",
            listener.local_addr().unwrap()
        );
        let bodies = Arc::new(Semaphore::new(0));
        let answers = bodies.clone();
        let listener = tokio::spawn(async move {
            for id in 0usize.. {
                let (socket, _) = listener.accept().await.unwrap();
                let (tls, answers) = (tls.clone(), answers.clone());
                tokio::spawn(async move {
                    socket.set_nodelay(true).unwrap();
                    if id == 0 && !first.is_zero() {
                        tokio::time::sleep(first).await;
                    }
                    let stream = tls.accept(socket).await.unwrap();
                    assert_eq!(stream.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
                    let mut connection = h2::server::Builder::new()
                        .max_concurrent_streams(streams)
                        // Force the four-byte test PUT to wait for credit
                        // in the middle of a single body frame.
                        .initial_window_size(2)
                        .handshake(stream)
                        .await
                        .unwrap();
                    while let Some(Ok((request, mut respond))) = connection.accept().await {
                        assert!(matches!(
                            request.uri().path_and_query().unwrap().as_str(),
                            "/bucket/one%20two?versionId=x" | "/bucket?list-type=2"
                        ));
                        let answers = answers.clone();
                        tokio::spawn(async move {
                            let prefix = request.headers().get("range");
                            if let Some(range) = prefix {
                                assert_eq!(request.method(), Method::GET);
                                assert_eq!(range, "bytes=0-16383");
                            }
                            let prefix = prefix.is_some();
                            let mut body = request.into_body();
                            let mut data = Vec::new();
                            while let Some(frame) = body.data().await {
                                let frame = frame.unwrap();
                                body.flow_control().release_capacity(frame.len()).unwrap();
                                data.extend_from_slice(&frame);
                            }
                            let mut response = http::Response::builder().header("socket", id);
                            if prefix {
                                data.extend_from_slice(b"read");
                                response = response
                                    .status(206)
                                    .header("content-length", 4)
                                    .header("content-range", "bytes 0-3/4");
                            }
                            let response = response.body(()).unwrap();
                            let Ok(mut send) = respond.send_response(response, false) else {
                                // The client may have cancelled before headers.
                                return;
                            };
                            if let Ok(permit) = answers.acquire().await {
                                permit.forget();
                                let _ = send.send_data(Bytes::from(data), true);
                            }
                        });
                    }
                });
            }
        });
        let ahead = Arc::<Ahead>::default();
        ahead.copying();
        let mut connect = Connect::new(ahead.clone(), Some(trust), false);
        connect.tcp.ports = Arc::new(ports);
        let transport = super::super::over(connect);
        Self {
            pools: transport.small.clone(),
            client: SharedHttpClient::new(transport),
            ahead,
            url,
            bodies,
            listener,
        }
    }

    fn connector(&self) -> SharedHttpConnector {
        self.client.http_connector(
            &HttpConnectorSettings::builder().build(),
            &RuntimeComponentsBuilder::for_tests().build().unwrap(),
        )
    }

    async fn get(&self) -> HttpResponse {
        tokio::time::timeout(
            Duration::from_secs(5),
            whole_object(4096, get(&self.client, &self.url)),
        )
        .await
        .expect("a request should not queue behind a full connection")
        .unwrap()
    }

    // Admit the first few without polling their HTTP/1.1 connections.
    // The next one negotiates the first HTTP/2 socket.
    async fn start_sharing(&self) -> HttpResponse {
        let connector = self.connector();
        let pending: Vec<_> = (0..INDEPENDENT)
            .map(|_| {
                let request = Request::get(&self.url).body(SdkBody::empty()).unwrap();
                OBJECT_SIZE.sync_scope(4096, || {
                    connector.call(HttpRequest::try_from(request).unwrap())
                })
            })
            .collect();
        let response = self.get().await;
        drop(pending);
        response
    }
}

#[tokio::test]
async fn only_a_read_beside_another_stream_counts_as_shared() {
    let budget = Arc::new(crate::s3::tuning::Budget::new(None, None));
    for (streams, shared) in [(1, false), (2, false), (7, false), (8, true), (100, true)] {
        let peer = Peer::start(streams).await;
        let first = budget.acquire().await;
        let one = first.run(peer.start_sharing()).await;
        assert!(!first.shared_read());
        let two = peer.get().await;
        let next = budget.acquire().await;
        let three = next.run(peer.get()).await;
        assert_eq!(next.shared_read(), shared);
        peer.bodies.add_permits(3);
        for response in [one, two, three] {
            ByteStream::new(response.into_body())
                .collect()
                .await
                .unwrap();
        }
    }
}

#[tokio::test]
async fn shares_several_connections_and_observes_the_peer_limit() {
    for limit in [100, 2] {
        let peer = Peer::start(limit).await;
        let mut responses = vec![peer.start_sharing().await];
        for _ in 1..36 {
            responses.push(peer.get().await);
        }
        let mut used = HashMap::new();
        for response in &responses {
            let socket = response.headers().get("socket").unwrap();
            *used.entry(socket).or_insert(0) += 1;
        }
        assert!(used.values().all(|&count| count <= limit), "{used:?}");
        assert_eq!(used.len(), if limit == 2 { 18 } else { 6 }, "{used:?}");
        // All 36 bodies are still open and should be evenly spread.
        assert_eq!(used.values().min(), used.values().max(), "{used:?}");
        // A body timeout drops the response without reading the rest.
        // Its retry needs another connection. Its siblings still finish.
        let cancelled = responses.pop().unwrap();
        let stalled = cancelled.headers().get("socket").unwrap().to_string();
        drop(cancelled);
        let again = peer.get().await;
        assert_ne!(again.headers().get("socket"), Some(stalled.as_str()));
        responses.push(again);
        peer.bodies.add_permits(37);
        for response in responses {
            ByteStream::new(response.into_body())
                .collect()
                .await
                .unwrap();
        }
    }
}

#[tokio::test]
async fn a_put_uses_the_spare_connection_before_growing_the_pool() {
    let peer = Peer::start(100).await;
    peer.ahead
        .prepare_shared(&peer.url.parse().unwrap(), 5)
        .await;
    let mut held = vec![peer.start_sharing().await];
    for _ in 1..12 {
        held.push(peer.get().await);
    }
    // At twelve requests, ordinary growth has claimed four connections.
    // It would normally wait for the seventeenth to add another.
    let used: std::collections::BTreeSet<_> = held
        .iter()
        .map(|r| r.headers().get("socket").unwrap())
        .collect();
    assert_eq!(used.len(), 4);
    let request = Request::put(&peer.url)
        .header("content-length", 4)
        .body(SdkBody::from("body"))
        .unwrap();
    let reply = whole_object(4, async {
        peer.connector()
            .call(HttpRequest::try_from(request).unwrap())
            .await
            .unwrap()
    })
    .await;
    assert!(!used.contains(reply.headers().get("socket").unwrap()));
    assert!(peer.ahead.shared(&peer.url.parse().unwrap()).is_none());
    peer.bodies.add_permits(13);
    let bytes = ByteStream::new(reply.into_body()).collect().await.unwrap();
    assert_eq!(bytes.to_vec(), b"body");
}

#[tokio::test]
async fn small_puts_share_and_poisoning_retires_only_the_chosen_socket() {
    let peer = Peer::start(100).await;
    let first = peer.start_sharing().await;
    let second = peer.get().await;
    assert_ne!(
        first.headers().get("socket"),
        second.headers().get("socket")
    );
    let send = || {
        let capture = CaptureSmithyConnection::new();
        let request = Request::put(&peer.url)
            .header("content-length", 4)
            .extension(capture.clone())
            .body(SdkBody::from("body"))
            .unwrap();
        let future = OBJECT_SIZE.sync_scope(4, || {
            peer.connector()
                .call(HttpRequest::try_from(request).unwrap())
        });
        (capture, future)
    };
    let (capture, response) = send();
    let response = response.await.unwrap();
    let failed = response.headers().get("socket").unwrap().to_owned();
    assert!(failed == "0" || failed == "1");
    capture.get().unwrap().poison();
    peer.bodies.add_permits(10);
    let bytes = ByteStream::new(response.into_body())
        .collect()
        .await
        .unwrap();
    assert_eq!(bytes.to_vec(), b"body");
    for _ in 0..4 {
        let response = send().1.await.unwrap();
        assert_ne!(response.headers().get("socket"), Some(failed.as_str()));
        ByteStream::new(response.into_body())
            .collect()
            .await
            .unwrap();
    }
}

#[test]
fn http2_uses_the_port_spelling_that_was_signed() {
    for (authority, signed) in [
        ("example.test:443", "example.test"),
        ("[::1]:443", "[::1]"),
        ("example.test:9443", "example.test:9443"),
    ] {
        let mut request = Request::get(format!("https://{authority}/a%20b?key=value"))
            .body(SdkBody::empty())
            .unwrap();
        signed_authority(&mut request).unwrap();
        assert_eq!(request.uri().authority().unwrap(), signed);
        assert_eq!(request.uri().path_and_query().unwrap(), "/a%20b?key=value");
    }
}

#[tokio::test]
async fn the_provisional_limit_does_not_open_a_socket_per_request() {
    let pools = Arc::new(Pools::new(Connect::new(Arc::default(), None, false)));
    let request = Request::get("https://example.test/a")
        .body(SdkBody::empty())
        .unwrap();
    let choose = || OBJECT_SIZE.sync_scope(4, || pools.choose(&request).unwrap());
    let mut turns: Vec<_> = (0..=INDEPENDENT).map(|_| choose()).collect();
    let opening = turns.last_mut().unwrap();
    assert!(opening.opening.take().is_some());
    let (wire, _peer) = tokio::io::duplex(8192);
    let (sender, _driver) = h2::client::Builder::new()
        .initial_max_send_streams(1)
        .handshake(wire)
        .await
        .unwrap();
    let socket = Arc::new(Socket {
        available: OnceLock::new(),
        sender,
        responded: AtomicBool::new(false),
        busy: AtomicUsize::new(1),
        retired: AtomicBool::new(false),
        idle: AtomicBool::new(false),
        tcp: None,
    });
    Origin::add(&opening.origin, socket.clone(), Duration::from_millis(100));
    opening.socket = Some(socket.clone());
    turns.extend((0..100).map(|_| choose()));
    assert_eq!(turns.iter().filter(|t| t.opening.is_some()).count(), 10);
    assert_eq!(turns.iter().filter(|t| t.wait.is_some()).count(), 90);
    // A real limit of one is binding after the peer has responded.
    socket.responded.store(true, Relaxed);
    assert!(choose().opening.is_some());
}

#[tokio::test]
async fn the_first_uploads_can_spread_over_already_open_connections() {
    let (wire, _peer) = tokio::io::duplex(8192);
    let (sender, _driver) = h2::client::Builder::new()
        .initial_max_send_streams(20)
        .handshake(wire)
        .await
        .unwrap();
    let socket = |busy| {
        Arc::new(Socket {
            available: OnceLock::new(),
            sender: sender.clone(),
            responded: AtomicBool::new(false),
            busy: AtomicUsize::new(busy),
            retired: AtomicBool::new(false),
            idle: AtomicBool::new(false),
            tcp: None,
        })
    };
    let mut origin = Origin::default();
    origin.spread_uploads(|| unreachable!("wait for the first connection"));
    origin.ready = (0..4).map(|_| socket(3)).collect();
    origin.active = 12;
    origin.opening = 1;
    origin.spread_uploads(|| unreachable!("one is already opening"));
    origin.opening = 0;
    let spare = socket(1);
    origin.spread_uploads(|| Some((spare.clone(), Duration::from_millis(120))));
    assert_eq!(spare.busy.load(Relaxed), 0);
    assert!(matches!(origin.best(true), Choice::Ready(socket) if Arc::ptr_eq(&socket, &spare)));
    assert!(spare
        .available
        .get()
        .is_some_and(|n| Arc::ptr_eq(n, &origin.available)));
    origin.active = 15;
    origin.spread_uploads(|| None);
    origin.spread_uploads(|| unreachable!("no more open connections"));
    assert_eq!(origin.ready.len(), 5);
    origin.active = 30;
    origin.spread_uploads(|| Some((socket(1), Duration::from_secs(1))));
    assert_eq!(origin.ready.len(), 6, "a late handshake can still help");
}

/// The listing connection is full and the two opened ahead have sent
/// their first requests. Their stream limits are still on the way.
#[tokio::test]
async fn a_full_connection_waits_for_the_others_to_receive_settings() {
    let pools = Arc::new(Pools::new(Connect::new(Arc::default(), None, false)));
    let request = Request::get("https://example.test/a")
        .body(SdkBody::empty())
        .unwrap();
    let choose = || OBJECT_SIZE.sync_scope(4, || pools.choose(&request).unwrap());
    let origin = choose().origin.clone();
    let mut connections = Vec::new();
    for streams in [4, 1, 1] {
        let (wire, peer) = tokio::io::duplex(8192);
        let (sender, driver) = h2::client::Builder::new()
            .initial_max_send_streams(streams)
            .handshake(wire)
            .await
            .unwrap();
        connections.push((peer, driver));
        let mut state = origin.lock().unwrap();
        state.active += streams;
        state.ready.push(Arc::new(Socket {
            available: OnceLock::new(),
            sender,
            responded: AtomicBool::new(streams > 1),
            busy: AtomicUsize::new(streams),
            retired: AtomicBool::new(false),
            idle: AtomicBool::new(false),
            tcp: None,
        }));
    }
    let turn = choose();
    assert!(turn.wait.is_some());
    assert!(turn.opening.is_none());
}

/// The listing got its SETTINGS first. Most of the other sockets can
/// already send one PUT each but cannot yet take a second.
#[tokio::test(start_paused = true)]
async fn uploads_wait_for_settings_before_queueing_on_the_listing_connection() {
    let pools = Arc::new(Pools::new(Connect::new(Arc::default(), None, false)));
    let choose = |method| {
        let request = Request::builder()
            .method(method)
            .uri("https://example.test/a")
            .header("content-length", "4")
            .body(SdkBody::empty())
            .unwrap();
        OBJECT_SIZE.sync_scope(4, || pools.choose(&request).unwrap())
    };
    let origin = choose(Method::GET).origin.clone();
    let mut connections = Vec::new();
    for i in 0..8 {
        let (wire, peer) = tokio::io::duplex(8192);
        let (sender, driver) = h2::client::Builder::new()
            .initial_max_send_streams(if i == 0 { 33 } else { 1 })
            .handshake(wire)
            .await
            .unwrap();
        connections.push((peer, driver));
        let busy = if i == 0 { 32 } else { 1 };
        let mut state = origin.lock().unwrap();
        state.setup = Duration::from_millis(100);
        state.active += busy;
        state.ready.push(Arc::new(Socket {
            available: OnceLock::new(),
            sender,
            responded: AtomicBool::new(i == 0),
            busy: AtomicUsize::new(busy),
            retired: AtomicBool::new(false),
            idle: AtomicBool::new(false),
            tcp: None,
        }));
    }
    let ready = origin.lock().unwrap().ready.clone();
    for method in [Method::GET, Method::HEAD] {
        let turn = choose(method);
        assert!(Arc::ptr_eq(turn.socket.as_ref().unwrap(), &ready[0]));
    }
    let mut turn = choose(Method::PUT);
    assert!(turn.opening.is_none() && turn.socket.is_none());
    let (wake, wait) = turn.wait.take().unwrap();
    let start = Instant::now();
    turn.socket = turn.spare(wake, wait, true).await;
    assert!(Instant::now() - start >= wait);
    assert!(Arc::ptr_eq(turn.socket.as_ref().unwrap(), &ready[0]));
    drop(turn);

    // A socket that frees its first slot can take the upload immediately.
    let mut turn = choose(Method::PUT);
    let (wake, wait) = turn.wait.take().unwrap();
    let start = Instant::now();
    turn.socket = {
        let spare = turn.spare(wake.clone(), wait, true);
        tokio::pin!(spare);
        assert!(futures_util::poll!(&mut spare).is_pending());
        ready[1].busy.store(0, Relaxed);
        wake.wake();
        spare.await
    };
    assert!(Instant::now() - start < wait);
    assert!(Arc::ptr_eq(turn.socket.as_ref().unwrap(), &ready[1]));
    drop(turn);
    ready[1].busy.store(1, Relaxed);

    // Both requests queue behind the last stream. The PUT declines
    // that stream when it frees, but the HEAD must still wake up.
    let last = choose(Method::GET);
    let mut put = choose(Method::PUT);
    let mut head = choose(Method::HEAD);
    let (wake_put, wait_put) = put.wait.take().unwrap();
    let (wake_head, wait_head) = head.wait.take().unwrap();
    head.socket = {
        let upload = put.spare(wake_put, wait_put, true);
        let read = head.spare(wake_head, wait_head, false);
        tokio::pin!(upload, read);
        assert!(futures_util::poll!(&mut upload).is_pending());
        assert!(futures_util::poll!(&mut read).is_pending());
        drop(last);
        assert!(futures_util::poll!(&mut upload).is_pending());
        read.await
    };
    assert!(Instant::now() - start < wait_head);
    assert!(Arc::ptr_eq(head.socket.as_ref().unwrap(), &ready[0]));
    drop(head);
    drop(put);

    // A reply confirms the limit of one. No need to wait any longer.
    for socket in &ready[1..] {
        socket.responded.store(true, Relaxed);
    }
    let turn = choose(Method::PUT);
    assert!(Arc::ptr_eq(turn.socket.as_ref().unwrap(), &ready[0]));
}

#[test]
fn only_known_tiny_objects_with_compatible_headers_can_share() {
    let get = |url| Request::get(url).body(SdkBody::empty()).unwrap();
    let url = "https://example.test/a";
    assert!(!eligible(&get(url)));
    assert!(!OBJECT_SIZE.sync_scope(SMALL + 1, || eligible(&get(url))));
    OBJECT_SIZE.sync_scope(SMALL, || {
        assert!(eligible(&get(url)));
        assert!(!eligible(&get("http://example.test/a")));
        let mut range = get(url);
        range
            .headers_mut()
            .insert("range", "bytes=0-5".parse().unwrap());
        assert!(!eligible(&range));
        let mut signed = get(url);
        signed
            .headers_mut()
            .insert("keep-alive", "timeout=5".parse().unwrap());
        assert!(!eligible(&signed));
    });
    let put = |size| {
        Request::put(url)
            .header("content-length", size)
            .body(SdkBody::empty())
            .unwrap()
    };
    assert!(!eligible(&put(4)));
    OBJECT_SIZE.sync_scope(4, || {
        assert!(eligible(&put(4)));
        assert!(!eligible(&put(0)));
        assert!(!eligible(&put(SMALL + 1)));
        let mut part = put(1);
        *part.uri_mut() = "https://example.test/a?partNumber=3&uploadId=opaque"
            .parse()
            .unwrap();
        assert!(!eligible(&part));
        let mut copy = put(4);
        copy.headers_mut()
            .insert("x-amz-copy-source", "/source/a".parse().unwrap());
        assert!(!eligible(&copy));
    });
}

#[tokio::test]
async fn only_the_bounded_callback_prefix_can_share_a_ranged_get() {
    let url = "https://example.test/a";
    let range = |value: &str| {
        Request::get(url)
            .header("range", value)
            .body(SdkBody::empty())
            .unwrap()
    };
    let full = format!("bytes=0-{}", crate::descriptor_copy::batch::BYTES - 1);
    assert!(!eligible(&range(&full)));
    callback_request(true, async {
        assert!(eligible(&range(&full)));
        assert!(eligible(&range("bytes=0-0")));
        assert!(!eligible(
            &Request::get(url).body(SdkBody::empty()).unwrap()
        ));
        for value in [
            "bytes=1-123",
            "bytes=0-",
            "bytes=0-16384",
            "bytes=0-+1",
            "bytes=0-2,5-9",
        ] {
            assert!(!eligible(&range(value)));
        }
        let mut multiple = range(&full);
        multiple
            .headers_mut()
            .append("range", "bytes=1-2".parse().unwrap());
        assert!(!eligible(&multiple));
        let mut signed = range(&full);
        signed
            .headers_mut()
            .insert("connection", "close".parse().unwrap());
        assert!(!eligible(&signed));
    })
    .await;
    assert!(!eligible(&range(&full)));
}

#[tokio::test]
async fn a_callback_burst_can_negotiate_a_pool_without_a_listing() {
    let pools = Arc::new(Pools::new(Connect::new(Default::default(), None, false)));
    let put = |n| {
        Request::put("https://example.test/a")
            .header("content-length", n)
            .body(SdkBody::empty())
            .unwrap()
    };
    assert!(pools.choose(&put(4096)).is_none());
    callback_request(true, async {
        assert!(pools.choose(&put(0)).is_none());
        assert!(pools.choose(&put(SMALL + 1)).is_none());
        let turns = (0..128)
            .map(|_| pools.choose(&put(4096)).unwrap())
            .collect::<Vec<_>>();
        assert!(turns[..INDEPENDENT].iter().all(|t| t.opening.is_none()));
        assert!(turns[INDEPENDENT..INDEPENDENT + 64]
            .iter()
            .all(|t| t.opening.is_some()));
        assert!(turns[INDEPENDENT + 64..]
            .iter()
            .all(|t| t.opening.is_none()));
    })
    .await;
}

#[tokio::test]
async fn callbacks_use_existing_connections_before_making_offers() {
    let ahead = Arc::new(Ahead::default());
    let pools = Arc::new(Pools::new(Connect::new(ahead.clone(), None, false)));
    let get = Request::get("https://example.test/a")
        .header("range", "bytes=0-4095")
        .body(SdkBody::empty())
        .unwrap();
    let other = "https://other.test/a".parse().unwrap();
    for (uri, count, reuse) in [
        (&other, 32, INDEPENDENT),
        (get.uri(), 32, 32),
        (get.uri(), 64, 64),
    ] {
        for _ in 0..count {
            ahead.connected(uri, Duration::from_millis(150));
        }
        callback_request(true, async {
            let turns = (0..=reuse)
                .map(|_| pools.choose(&get).unwrap())
                .collect::<Vec<_>>();
            assert!(turns[..reuse].iter().all(|t| t.opening.is_none()));
            assert!(turns[reuse].opening.is_some());
        })
        .await;
    }
}

#[tokio::test]
async fn short_named_downloads_can_keep_the_lookup_connections() {
    let ahead = Arc::new(Ahead::default());
    let pools = Arc::new(Pools::new(Connect::new(ahead.clone(), None, false)));
    let get = Request::get("https://example.test/a")
        .body(SdkBody::empty())
        .unwrap();
    // Allow two trips for TCP and TLS, then eight rounds to make
    // sharing worthwhile. Until then use the lookup connections.
    ahead.named_downloads(2560);
    whole_object(4096, async {
        let turns = (0..256).map(|_| pools.choose(&get)).collect::<Vec<_>>();
        assert!(turns.iter().flatten().all(|turn| turn.opening.is_none()));
    })
    .await;
}

async fn two_stream_socket() -> (Arc<Socket>, impl std::future::Future<Output = ()>) {
    let (wire, peer) = tokio::io::duplex(8192);
    let (sender, driver) = h2::client::Builder::new()
        .initial_max_send_streams(2)
        .handshake(wire)
        .await
        .unwrap();
    let socket = Arc::new(Socket {
        available: OnceLock::new(),
        sender,
        responded: AtomicBool::new(true),
        busy: AtomicUsize::new(0),
        retired: AtomicBool::new(false),
        idle: AtomicBool::new(false),
        tcp: None,
    });
    let close = async move {
        drop(peer);
        let _ = driver.await;
    };
    (socket, close)
}

#[tokio::test]
async fn named_replacements_do_not_open_connections_or_queue_for_a_stream() {
    let ahead = Arc::new(Ahead::default());
    let pools = Arc::new(Pools::new(Connect::new(ahead.clone(), None, false)));
    let url = "https://example.test/a";
    let get = Request::get(url).body(SdkBody::empty()).unwrap();
    let range = |value: &str| {
        Request::get(url)
            .header("range", value)
            .body(SdkBody::empty())
            .unwrap()
    };
    let replace = range("bytes=0-4095");
    let origin = OBJECT_SIZE.sync_scope(4096, || pools.choose(&get).unwrap().origin.clone());
    let (socket, _close) = two_stream_socket().await;
    origin.lock().unwrap().ready.push(socket.clone());
    // An ordinary range cannot join, even with a stream available.
    assert!(pools.choose(&replace).is_none());
    ahead.named_downloads(8192);
    assert!(pools.choose(&range("bytes=4096-8191")).is_none());
    assert!(pools.choose(&range("bytes=0-999999")).is_none());
    let mut signed = range("bytes=0-4095");
    signed
        .headers_mut()
        .insert("connection", "close".parse().unwrap());
    assert!(pools.choose(&signed).is_none());
    // With one connection a second regular read could open another.
    // Replacements may only take streams that are already available.
    let first = pools.choose(&replace).unwrap();
    let second = pools.choose(&replace).unwrap();
    for turn in [&first, &second] {
        assert!(Arc::ptr_eq(turn.socket.as_ref().unwrap(), &socket));
        assert!(turn.opening.is_none());
    }
    let overflow = pools.choose(&replace).unwrap();
    assert!(overflow.socket.is_none());
    assert!(overflow.opening.is_none());
    assert!(overflow.wait.is_none());
    drop(overflow);
    drop(second);
    assert!(pools.choose(&replace).unwrap().socket.is_some());
    drop(first);
    origin.lock().unwrap().ready.clear();
    assert!(pools.choose(&replace).is_none());
}

#[tokio::test]
async fn a_replacement_keeps_its_port_wait_if_the_chosen_stream_closes() {
    replacement_without_a_port(true).await;
}

#[tokio::test]
async fn a_replacement_can_use_a_freed_stream_when_there_are_no_ports() {
    replacement_without_a_port(false).await;
}

async fn replacement_without_a_port(close_chosen: bool) {
    let peer = Peer::serve(1, Duration::ZERO, ports::Ports::with_room(1)).await;
    let first = peer.start_sharing().await;
    peer.ahead.named_downloads(8192);
    let origin = peer
        .pools
        .origins
        .lock()
        .unwrap()
        .values()
        .next()
        .unwrap()
        .clone();
    let (socket, close) = two_stream_socket().await;
    if close_chosen {
        origin.lock().unwrap().ready.push(socket.clone());
    }
    let get = Request::get(&peer.url)
        .header("range", "bytes=0-16383")
        .body(SdkBody::empty())
        .unwrap();
    let mut request = HttpRequest::try_from(get).unwrap();
    let waited = ports::Waited::default();
    request.add_extension(waited.clone());
    let mut answer = peer.connector().call(request);
    if close_chosen {
        assert_eq!(socket.busy.load(Relaxed), 1);
        close.await;
    }
    tokio::time::pause();
    let waiting = tokio::time::timeout(Duration::from_secs(1), &mut answer).await;
    tokio::time::resume();
    assert!(waiting.is_err());
    assert_eq!(socket.retired.load(Relaxed), close_chosen);
    assert!(waited.0.load(Relaxed));

    peer.bodies.add_permits(2);
    ByteStream::new(first.into_body()).collect().await.unwrap();
    let response = tokio::time::timeout(Duration::from_secs(3), answer)
        .await
        .expect("the free stream should suffice")
        .unwrap();
    assert!(response.extension::<ports::Held>().is_some());
    assert_eq!(response.status().as_u16(), 206);
    let body = ByteStream::new(response.into_body())
        .collect()
        .await
        .unwrap();
    assert_eq!(body.to_vec(), b"read");
    assert_eq!(socket.busy.load(Relaxed), 0);
    assert_eq!(origin.lock().unwrap().active, 0);
}

#[tokio::test]
async fn the_first_offers_allow_for_the_work_left_after_connecting() {
    // With only one read beyond the threshold, spread by active
    // requests as for an established pool. With 513 left, try up to
    // 23 connections even before the first reply.
    for (files, offers) in [(2561, 16), (3073, 23)] {
        let ahead = Arc::new(Ahead::default());
        let pools = Arc::new(Pools::new(Connect::new(ahead.clone(), None, false)));
        let get = Request::get("https://example.test/a")
            .body(SdkBody::empty())
            .unwrap();
        ahead.named_downloads(files);
        whole_object(4096, async {
            let turns = (0..256)
                .map(|_| pools.choose(&get).unwrap())
                .collect::<Vec<_>>();
            assert_eq!(turns.iter().filter(|t| t.opening.is_some()).count(), offers);
        })
        .await;
    }
}

#[tokio::test]
async fn named_gets_reuse_connections_then_offer_a_bounded_pool() {
    let ahead = Arc::new(Ahead::default());
    let pools = Arc::new(Pools::new(Connect::new(ahead.clone(), None, false)));
    let get = Request::get("https://example.test/a")
        .body(SdkBody::empty())
        .unwrap();
    let head = Request::head(get.uri()).body(SdkBody::empty()).unwrap();
    for _ in 0..256 {
        ahead.connected(get.uri(), Duration::from_millis(150));
    }
    let count = || {
        let choose = || pools.choose(&get).unwrap();
        let turns = (0..256).map(|_| choose()).collect::<Vec<_>>();
        let probes = turns
            .iter()
            .enumerate()
            .filter_map(|(i, t)| t.opening.is_some().then_some(i))
            .collect::<Vec<_>>();
        assert!(pools.choose(&head).is_none());
        assert!(turns.iter().all(|t| t.wait.is_none()));
        probes
    };
    whole_object(4096, async {
        assert_eq!(count(), [INDEPENDENT]);
        ahead.named_downloads(8192);
        assert_eq!(count(), (64..128).collect::<Vec<_>>());
        // Dropping the turns, including cancelled probes, released the slots.
        assert_eq!(count(), (64..128).collect::<Vec<_>>());
    })
    .await;
}

#[tokio::test]
async fn retries_of_callback_puts_and_gets_use_the_ordinary_pool_on_either_route() {
    use crate::s3::{client::transport::Pool, tuning};
    let budget = Arc::new(tuning::Budget::new(None, None));
    for method in ["PUT", "GET"] {
        let permit = budget.acquire().await;
        // The client chooses the pool before forwarding a signed request.
        // A PUT builds its callback scope anew on each attempt.
        for expected in [Pool::Callback, Pool::Usual, Pool::Usual] {
            permit
                .run(callback_request(true, async {
                    tuning::sends(method);
                    assert_eq!(Pool::current(), expected);
                    assert_eq!(callback(), expected == Pool::Callback);
                    tuning::attempted(None, Duration::ZERO);
                }))
                .await;
        }
    }
}

#[tokio::test]
async fn callback_prefixes_share_http2_connections_with_buffered_uploads() {
    let peer = Peer::start(100).await;
    let first = peer.start_sharing().await;
    let get = Request::get(&peer.url)
        .header("range", "bytes=0-16383")
        .body(SdkBody::empty())
        .unwrap();
    let prefix = callback_request(true, async {
        peer.connector()
            .call(HttpRequest::try_from(get).unwrap())
            .await
            .unwrap()
    })
    .await;
    let put = Request::put(&peer.url)
        .header("content-length", 4)
        .body(SdkBody::from("body"))
        .unwrap();
    let uploaded = callback_request(true, async {
        peer.connector()
            .call(HttpRequest::try_from(put).unwrap())
            .await
            .unwrap()
    })
    .await;
    let socket = |r: &HttpResponse| r.headers().get("socket").unwrap().to_owned();
    assert_ne!(socket(&first), socket(&prefix));
    assert!([socket(&first), socket(&prefix)].contains(&socket(&uploaded)));
    peer.bodies.add_permits(3);
    assert_eq!(prefix.status().as_u16(), 206);
    assert_eq!(prefix.headers().get("content-range"), Some("bytes 0-3/4"));
    let data = ByteStream::new(prefix.into_body()).collect().await.unwrap();
    assert_eq!(data.to_vec(), b"read");
    assert!(ByteStream::new(first.into_body())
        .collect()
        .await
        .unwrap()
        .into_bytes()
        .is_empty());
    let bytes = ByteStream::new(uploaded.into_body())
        .collect()
        .await
        .unwrap();
    assert_eq!(bytes.to_vec(), b"body");
}

#[tokio::test(start_paused = true)]
async fn a_limit_drop_after_submission_cannot_strand_a_put() {
    use tokio::io::AsyncWriteExt;
    let (wire, mut peer) = tokio::io::duplex(8192);
    let (mut client, mut driver) = h2::client::Builder::new()
        .initial_max_send_streams(8)
        .handshake(wire)
        .await
        .unwrap();
    let request = Request::put("https://example.test/a").body(()).unwrap();
    let (response, mut stream) = client.send_request(request, false).unwrap();
    // The sender is ready for another request. The driver has yet to
    // open even the first one and will see MAX_CONCURRENT_STREAMS = 0.
    assert!(futures_util::poll!(client.clone().ready()).is_ready());
    peer.write_all(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0])
        .await
        .unwrap();
    assert!(futures_util::poll!(&mut driver).is_pending());
    let result = tokio::time::timeout(
        BODY_IDLE_TIMEOUT * 2,
        put(&mut stream, SdkBody::from("body"), response, (4, None)),
    )
    .await
    .expect("PUT must time out waiting for admission");
    assert!(result.unwrap_err().is_timeout());
}

#[tokio::test(start_paused = true)]
async fn a_put_cannot_wait_forever_for_the_first_or_next_window_update() {
    use tokio::io::AsyncWriteExt;
    for window in [0, 2] {
        let (wire, mut peer) = tokio::io::duplex(8192);
        let (mut client, mut driver) = h2::client::Builder::new().handshake(wire).await.unwrap();
        peer.write_all(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, window])
            .await
            .unwrap();
        assert!(futures_util::poll!(&mut driver).is_pending());
        let request = Request::put("https://example.test/a").body(()).unwrap();
        let (response, mut stream) = client.send_request(request, false).unwrap();
        let send = put(&mut stream, SdkBody::from("body"), response, (4, None));
        tokio::pin!(send);
        assert!(futures_util::poll!(&mut send).is_pending());
        assert!(futures_util::poll!(&mut driver).is_pending());
        tokio::time::advance(BODY_IDLE_TIMEOUT + Duration::from_secs(1)).await;
        if window > 0 {
            // Progress during the first interval buys another interval.
            assert!(futures_util::poll!(&mut send).is_pending());
        }
        let result = tokio::time::timeout(BODY_IDLE_TIMEOUT * 2, send)
            .await
            .unwrap();
        assert!(result.unwrap_err().is_timeout());
    }
}

#[tokio::test(start_paused = true)]
async fn a_success_must_follow_the_last_byte_of_a_put() {
    use tokio::io::AsyncWriteExt;
    for window in [0, 2, 4] {
        let (wire, mut peer) = tokio::io::duplex(8192);
        let (mut client, mut driver) = h2::client::Builder::new().handshake(wire).await.unwrap();
        // SETTINGS_INITIAL_WINDOW_SIZE permits none, half or all of the PUT.
        peer.write_all(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, window])
            .await
            .unwrap();
        assert!(futures_util::poll!(&mut driver).is_pending());
        let request = Request::put("https://example.test/a").body(()).unwrap();
        let (response, mut stream) = client.send_request(request, false).unwrap();
        let send = put(&mut stream, SdkBody::from("body"), response, (4, None));
        tokio::pin!(send);
        assert!(futures_util::poll!(&mut send).is_pending());
        assert!(futures_util::poll!(&mut driver).is_pending());
        // A 200 response with END_STREAM before any further WINDOW_UPDATE.
        peer.write_all(&[0, 0, 1, 1, 5, 0, 0, 0, 1, 0x88])
            .await
            .unwrap();
        assert!(futures_util::poll!(&mut driver).is_pending());
        let result = tokio::time::timeout(Duration::from_secs(1), send)
            .await
            .unwrap();
        if window == 4 {
            assert_eq!(result.unwrap().status(), 200);
        } else {
            let error = result.unwrap_err();
            assert!(
                crate::s3::retry::marked_permanent(&error),
                "accepted {window} bytes"
            );
            assert!(crate::s3::retry::causes(&error).any(|e| e.is::<super::super::AcceptedEarly>()));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_put_preserves_an_early_rejection_followed_by_a_reset() {
    use tokio::io::AsyncWriteExt;
    for window in [4, 0] {
        let (wire, mut peer) = tokio::io::duplex(8192);
        let (mut client, mut driver) = h2::client::Builder::new().handshake(wire).await.unwrap();
        // Either queue the whole body or have no credit at all.
        peer.write_all(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, window])
            .await
            .unwrap();
        assert!(futures_util::poll!(&mut driver).is_pending());
        let request = Request::put("https://example.test/a").body(()).unwrap();
        let (response, mut stream) = client.send_request(request, false).unwrap();
        // Flush only the headers.
        assert!(futures_util::poll!(&mut driver).is_pending());
        let send = put(&mut stream, SdkBody::from("body"), response, (4, None));
        tokio::pin!(send);
        // Let the client queue DATA. Hold the driver
        // until the peer has sent its response and reset.
        assert!(futures_util::poll!(&mut send).is_pending());
        // Waiting for connection credit on a slow uplink can outlast
        // the connection timeout even when streams are being accepted.
        tokio::time::advance(CONNECT_TIMEOUT * 2).await;
        assert!(futures_util::poll!(&mut send).is_pending());
        // A 412 response, followed by RST_STREAM(NO_ERROR).
        peer.write_all(&[0, 0, 5, 1, 5, 0, 0, 0, 1, 8, 3, b'4', b'1', b'2'])
            .await
            .unwrap();
        peer.write_all(&[0, 0, 4, 3, 0, 0, 0, 0, 1, 0, 0, 0, 0])
            .await
            .unwrap();
        assert!(futures_util::poll!(&mut driver).is_pending());
        let result = tokio::time::timeout(Duration::from_secs(1), send)
            .await
            .unwrap();
        assert_eq!(result.unwrap().status(), 412);
    }
}

#[tokio::test]
async fn an_early_rejection_releases_the_only_stream_without_a_peer_reset() {
    let (config, trust) = certified();
    let client = for_copy(trust);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("https://{}/bucket", listener.local_addr().unwrap());
    let (headers_read, send_error) = tokio::sync::oneshot::channel();
    let server = async {
        let tls = TlsAcceptor::from(Arc::new(config));
        let stream = tls
            .accept(listener.accept().await.unwrap().0)
            .await
            .unwrap();
        let mut connection = h2::server::Builder::new()
            .max_concurrent_streams(1)
            .initial_window_size(0)
            .handshake(stream)
            .await
            .unwrap();
        let (_, mut list) = connection.accept().await.unwrap().unwrap();
        list.send_response(http::Response::new(()), true).unwrap();
        // Keep the request alive so h2 doesn't reset it on the server's
        // behalf. No more request bytes can be sent on this stream.
        let (upload, mut reply) = connection.accept().await.unwrap().unwrap();
        assert_eq!(upload.method(), Method::PUT);
        let error = http::Response::builder().status(412).body(()).unwrap();
        let mut error = reply.send_response(error, false).unwrap();
        let body = async {
            send_error.await.unwrap();
            error
                .send_data(Bytes::from_static(b"exists"), true)
                .unwrap();
        };
        let ((), next) = tokio::join!(body, connection.accept());
        let (request, mut next) = next.unwrap().unwrap();
        assert_eq!(request.method(), Method::GET);
        drop(upload);
        next.send_response(http::Response::new(()), true).unwrap();
        connection.accept().await
    };
    let requests = async {
        get(&client, &format!("{base}?list-type=2")).await.unwrap();
        let connector = client.http_connector(
            &HttpConnectorSettings::builder().build(),
            &RuntimeComponentsBuilder::for_tests().build().unwrap(),
        );
        let request = Request::put(format!("{base}/file"))
            .header("content-length", 4)
            .header("if-none-match", "*")
            .body(SdkBody::from("body"))
            .unwrap();
        let response = whole_object(4, async {
            connector
                .call(HttpRequest::try_from(request).unwrap())
                .await
        })
        .await
        .unwrap();
        assert_eq!(response.status().as_u16(), 412);
        headers_read.send(()).unwrap();
        let error = ByteStream::new(response.into_body())
            .collect()
            .await
            .unwrap();
        assert_eq!(error.to_vec(), b"exists");
        whole_object(4, get(&client, &format!("{base}/next")))
            .await
            .unwrap();
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::select! {
            _ = server => panic!("connection closed before the next request finished"),
            _ = requests => (),
        }
    })
    .await
    .expect("the rejected upload must free the stream for the next request");
}

#[test]
fn comparison_heads_do_not_probe_for_http2() {
    let pools = Arc::new(Pools::new(Connect::new(Arc::default(), None, false)));
    let head = Request::head("https://example.test/a")
        .body(SdkBody::empty())
        .unwrap();
    OBJECT_SIZE.sync_scope(4, || {
        assert!(eligible(&head));
        assert!(pools.choose(&head).is_none());
    });
}

/// Neither the order nor the size of an answer identifies the object on a
/// shared HTTP/2 connection. Uploads and downloads take different paths.
#[tokio::test]
async fn out_of_order_replies_stay_with_their_objects() {
    reversed_replies(Method::GET).await;
    reversed_replies(Method::PUT).await;
}

async fn reversed_replies(method: Method) {
    let put = method == Method::PUT;
    let (config, trust) = certified();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("https://{}/bucket", listener.local_addr().unwrap());
    let ahead = Arc::<Ahead>::default();
    ahead.copying();
    let mut connect = Connect::new(ahead, Some(trust), false);
    // Keep all four streams on the listing connection however the pool grows.
    connect.tcp.ports = Arc::new(ports::Ports::with_room(1));
    let client = SharedHttpClient::new(super::super::over(connect));
    // Reverse an even number so even the denial must change places.
    let objects = [("blue", 200), ("deny", 403), ("gold", 200), ("jade", 200)];
    let (read, mut received) = tokio::sync::mpsc::channel(1);
    let server = async {
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let stream = acceptor
            .accept(listener.accept().await.unwrap().0)
            .await
            .unwrap();
        let mut connection = h2::server::handshake(stream).await.unwrap();
        let (request, mut list) = connection.accept().await.unwrap().unwrap();
        assert_eq!(request.uri().query(), Some("list-type=2"));
        list.send_response(http::Response::new(()), true).unwrap();
        let mut pending = Vec::new();
        for _ in objects {
            pending.push(connection.accept().await.unwrap().unwrap());
        }
        let answer = async {
            for (request, mut reply) in pending.into_iter().rev() {
                let (parts, mut upload) = request.into_parts();
                assert_eq!(parts.method, method);
                let name = parts.uri.path().strip_prefix("/bucket/").unwrap();
                let mut data = Vec::new();
                while let Some(frame) = upload.data().await {
                    data.extend_from_slice(&frame.unwrap());
                }
                let expected = if put { name } else { "" };
                assert_eq!(data, expected.as_bytes());
                let response = http::Response::builder()
                    .status(if name == "deny" { 403 } else { 200 })
                    .header("x-amz-request-id", name)
                    .body(())
                    .unwrap();
                let mut body = reply.send_response(response, put).unwrap();
                if !put {
                    body.send_data(Bytes::copy_from_slice(name.as_bytes()), true)
                        .unwrap();
                }
                // Sending in reverse alone would leave delivery order up to h2.
                assert_eq!(received.recv().await, Some(name));
            }
        };
        // Drive the connection while reading PUTs and delivering the replies.
        tokio::select! {
            _ = connection.accept() => panic!("unexpected request or closed connection"),
            () = answer => (),
        }
    };
    let requests = async {
        get(&client, &format!("{base}?list-type=2")).await.unwrap();
        let connector = client.http_connector(
            &HttpConnectorSettings::builder().build(),
            &RuntimeComponentsBuilder::for_tests().build().unwrap(),
        );
        let (connector, base, read) = (&connector, &base, &read);
        futures_util::future::join_all(objects.map(|(name, status)| async move {
            let url = format!("{base}/{name}");
            let request = if put {
                Request::put(url)
                    .header("content-length", 4)
                    .body(SdkBody::from(name))
            } else {
                Request::get(url).body(SdkBody::empty())
            }
            .unwrap();
            let request = HttpRequest::try_from(request).unwrap();
            let response = whole_object(4, async { connector.call(request).await })
                .await
                .unwrap();
            assert_eq!(response.status().as_u16(), status);
            assert_eq!(response.headers().get("x-amz-request-id"), Some(name));
            let body = ByteStream::new(response.into_body())
                .collect()
                .await
                .unwrap();
            let expected = if put { "" } else { name };
            assert_eq!(body.into_bytes().as_ref(), expected.as_bytes());
            read.send(name).await.unwrap();
        }))
        .await;
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(server, requests);
    })
    .await
    .expect("all four requests must share the listing connection");
}

#[tokio::test]
async fn only_many_source_heads_can_offer_http2_without_a_listing() {
    let pools = Arc::new(Pools::new(Connect::new(Arc::default(), None, false)));
    let url = "https://example.test/a";
    let head = Request::head(url).body(SdkBody::empty()).unwrap();
    for names in [0, 1, 2560] {
        source_metadata(names, async {
            assert!(pools.choose(&head).is_none());
        })
        .await;
    }
    source_metadata(2561, async {
        let turns = (0..256)
            .map(|_| pools.choose(&head).unwrap())
            .collect::<Vec<_>>();
        assert!(turns[INDEPENDENT].opening.is_some());
        assert_eq!(
            turns.iter().filter(|turn| turn.opening.is_some()).count(),
            1
        );
        for request in [
            Request::get(url),
            Request::put(url).header("content-length", "4"),
            Request::head("http://example.test/a"),
            Request::head(url).header("range", "bytes=0-9"),
            Request::head(url).header("connection", "keep-alive"),
        ] {
            assert!(pools
                .choose(&request.body(SdkBody::empty()).unwrap())
                .is_none());
        }
    })
    .await;
    assert!(pools.choose(&head).is_none());
}

async fn negotiate_on_source_check(connector: &SharedHttpConnector, url: &str) -> HttpResponse {
    let check = || {
        let request = Request::head(url).body(SdkBody::empty()).unwrap();
        connector.call(HttpRequest::try_from(request).unwrap())
    };
    source_metadata(8192, async {
        // As in start_sharing, hold the initial requests without polling
        // them so that the next one is the first TLS handshake.
        let pending: Vec<_> = (0..INDEPENDENT).map(|_| check()).collect();
        let response = check().await.unwrap();
        drop(pending);
        response
    })
    .await
}

#[tokio::test]
async fn source_heads_can_negotiate_a_connection_for_the_files_to_follow() {
    let peer = Peer::start(8).await;
    peer.bodies.add_permits(3);
    let head = negotiate_on_source_check(&peer.connector(), &peer.url).await;
    assert_eq!(head.headers().get("socket"), Some("0"));
    let body = ByteStream::new(head.into_body()).collect().await.unwrap();
    assert!(body.into_bytes().is_empty());
    // At most eight streams here. Even another whole connection
    // couldn't serve more checks than the ordinary ones we started with.
    source_metadata(8192, async {
        let next = Request::head(&peer.url).body(SdkBody::empty()).unwrap();
        let first = peer.pools.choose(&next).unwrap();
        let second = peer.pools.choose(&next).unwrap();
        let socket = first.socket.as_ref().unwrap();
        assert!(Arc::ptr_eq(socket, second.socket.as_ref().unwrap()));
    })
    .await;
    // A filter can leave fewer reads than would justify probing for HTTP/2.
    // The checks have already negotiated it.
    peer.ahead.named_downloads(640);
    // A second read still fits. Growing the pool for it would add two
    // round trips to the last few reads of a filtered copy.
    whole_object(4096, async {
        let get = Request::get(&peer.url).body(SdkBody::empty()).unwrap();
        let first = peer.pools.choose(&get).unwrap();
        let second = peer.pools.choose(&get).unwrap();
        let socket = first.socket.as_ref().expect("reuse the lookup connection");
        let next = second.socket.as_ref().expect("reuse its spare stream");
        assert!(Arc::ptr_eq(socket, next));
    })
    .await;
    let read = peer.get().await;
    assert_eq!(read.headers().get("socket"), Some("0"));
    ByteStream::new(read.into_body()).collect().await.unwrap();

    // A replacement in the same plan may ask for the first range
    // without the whole_object scope around an ordinary small read.
    let range = Request::get(&peer.url)
        .header("range", "bytes=0-16383")
        .body(SdkBody::empty())
        .unwrap();
    let read = peer
        .connector()
        .call(HttpRequest::try_from(range).unwrap())
        .await
        .unwrap();
    assert_eq!(read.headers().get("socket"), Some("0"));
    assert_eq!(read.status().as_u16(), 206);
    let body = ByteStream::new(read.into_body()).collect().await.unwrap();
    assert_eq!(body.into_bytes().as_ref(), b"read");
}

#[tokio::test]
async fn many_named_reads_can_wait_for_spare_connections_after_choosing_http1() {
    let uri = "https://objects.example/bucket/name".parse().unwrap();
    for (http1, files, wait) in [
        (false, KEEP_LOOKUP_CONNECTIONS + 1, false),
        (true, KEEP_LOOKUP_CONNECTIONS, false),
        (true, KEEP_LOOKUP_CONNECTIONS + 1, true),
    ] {
        let ahead = Arc::new(Ahead::default());
        assert!(ahead.asked(&uri).is_none());
        ahead.connected(&uri, Duration::from_millis(150));
        if http1 {
            ahead.http1(&uri);
        }
        assert!(ahead.asked(&uri).is_none());
        ahead.named_downloads(files);
        assert_eq!(ahead.asked(&uri).is_some(), wait);
    }
}

#[tokio::test]
async fn a_full_lookup_connection_leaves_checks_and_a_short_read_plan_to_the_usual_pool() {
    let peer = Peer::start(1).await;
    peer.bodies.add_permits(1);
    let response = negotiate_on_source_check(&peer.connector(), &peer.url).await;
    ByteStream::new(response.into_body())
        .collect()
        .await
        .unwrap();

    // Hold the only stream. A new handshake for the next check or one
    // of the few remaining reads would leave lookup connections idle.
    let check = Request::head(&peer.url).body(SdkBody::empty()).unwrap();
    let busy = source_metadata(8192, async { peer.pools.choose(&check) })
        .await
        .unwrap();
    assert!(busy.socket.is_some());
    let next = source_metadata(8192, async { peer.pools.choose(&check) }).await;
    peer.ahead.named_downloads(640);
    let get = Request::get(&peer.url).body(SdkBody::empty()).unwrap();
    let read = whole_object(4096, async { peer.pools.choose(&get) }).await;
    for turn in [next.unwrap(), read.unwrap()] {
        assert!(turn.socket.is_none());
        assert!(turn.opening.is_none());
        assert!(turn.wait.is_none());
    }

    drop(busy);
    let read = whole_object(4096, async { peer.pools.choose(&get) }).await;
    assert!(read.unwrap().socket.is_some());
}

#[tokio::test]
async fn a_source_check_can_use_an_open_stream_if_another_connection_fails() {
    let mut peer = Peer::start(100).await;
    peer.bodies.add_permits(2);
    let connector = peer.connector();
    let first = negotiate_on_source_check(&connector, &peer.url).await;
    assert_eq!(first.headers().get("socket"), Some("0"));
    ByteStream::new(first.into_body()).collect().await.unwrap();
    // Keep serving the established connection but refuse new ones.
    peer.listener.abort();
    assert!((&mut peer.listener).await.unwrap_err().is_cancelled());
    source_metadata(8192, async {
        let head = Request::head(&peer.url).body(SdkBody::empty()).unwrap();
        let _busy = peer.pools.choose(&head).unwrap();
        // Two checks at once would normally grow the pool.
        assert!(peer.pools.choose(&head).unwrap().opening.is_some());
        let response = connector
            .call(HttpRequest::try_from(head).unwrap())
            .await
            .unwrap();
        assert_eq!(response.headers().get("socket"), Some("0"));
        ByteStream::new(response.into_body())
            .collect()
            .await
            .unwrap();
        // The rejected connection was optional. Keep the spare streams
        // without trying a new handshake on every subsequent check.
        let next = Request::head(&peer.url).body(SdkBody::empty()).unwrap();
        let turn = peer.pools.choose(&next).unwrap();
        assert!(turn.opening.is_none());
        assert!(turn.socket.is_some());
    })
    .await;
    // The read plan need not have qualified for a wider probe. Even
    // two reads together must remember that the extra handshake failed.
    read_twice_on_the_existing_connection(&peer).await;
}

#[tokio::test]
async fn two_filtered_reads_need_no_more_connections_after_checks() {
    let mut peer = Peer::start(8).await;
    peer.bodies.add_permits(1);
    let first = negotiate_on_source_check(&peer.connector(), &peer.url).await;
    ByteStream::new(first.into_body()).collect().await.unwrap();
    peer.listener.abort();
    assert!((&mut peer.listener).await.unwrap_err().is_cancelled());
    read_twice_on_the_existing_connection(&peer).await;
}

#[tokio::test]
async fn the_first_failed_offer_can_come_after_all_the_checks() {
    let mut peer = Peer::start(100).await;
    peer.bodies.add_permits(1);
    let first = negotiate_on_source_check(&peer.connector(), &peer.url).await;
    ByteStream::new(first.into_body()).collect().await.unwrap();
    peer.listener.abort();
    assert!((&mut peer.listener).await.unwrap_err().is_cancelled());
    // Let enough reads overlap that another connection would help.
    let mut reads = Vec::new();
    for _ in 0..INDEPENDENT + 2 {
        reads.push(peer.get().await);
    }
    peer.bodies.add_permits(reads.len());
    for read in reads {
        assert_eq!(read.headers().get("socket"), Some("0"));
        let body = ByteStream::new(read.into_body()).collect().await.unwrap();
        assert!(body.into_bytes().is_empty());
    }
}

async fn read_twice_on_the_existing_connection(peer: &Peer) {
    let first = peer.get().await;
    let next = Request::get(&peer.url).body(SdkBody::empty()).unwrap();
    let turn = OBJECT_SIZE.sync_scope(4096, || peer.pools.choose(&next).unwrap());
    assert!(turn.opening.is_none());
    drop(turn);
    let second = peer.get().await;
    peer.bodies.add_permits(2);
    for read in [first, second] {
        assert_eq!(read.headers().get("socket"), Some("0"));
        let body = ByteStream::new(read.into_body()).collect().await.unwrap();
        assert!(body.into_bytes().is_empty());
    }
}

#[tokio::test]
async fn shared_source_checks_do_not_count_as_shared_reads() {
    let budget = Arc::new(crate::s3::tuning::Budget::new(None, None));
    let peer = Peer::start(8).await;
    let first = peer.start_sharing().await;
    let second = peer.get().await;
    let connector = peer.connector();
    let request = Request::head(&peer.url).body(SdkBody::empty()).unwrap();
    let permit = budget.acquire().await;
    let check = permit
        .run(source_metadata(8192, async {
            connector
                .call(HttpRequest::try_from(request).unwrap())
                .await
                .unwrap()
        }))
        .await;
    assert!(!permit.shared_read());
    peer.bodies.add_permits(3);
    for response in [first, second, check] {
        ByteStream::new(response.into_body())
            .collect()
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn comparison_heads_reuse_the_listing_connection_without_reading_object_bytes() {
    let (config, trust) = certified();
    let client = for_copy(trust);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("https://{}/bucket", listener.local_addr().unwrap());
    let server = async {
        let tls = TlsAcceptor::from(Arc::new(config));
        let stream = tls
            .accept(listener.accept().await.unwrap().0)
            .await
            .unwrap();
        let mut connection = h2::server::handshake(stream).await.unwrap();
        let (request, mut list) = connection.accept().await.unwrap().unwrap();
        assert_eq!(request.method(), Method::GET);
        list.send_response(http::Response::new(()), true).unwrap();
        for status in [200, 404, 200] {
            let (request, mut reply) = connection.accept().await.unwrap().unwrap();
            assert_eq!(request.method(), Method::HEAD);
            assert_eq!(
                request.uri().path_and_query().unwrap(),
                "/bucket/file?versionId=x"
            );
            let response = http::Response::builder()
                .status(status)
                .header("content-length", "4096")
                .header("x-amz-version-id", "x")
                .body(())
                .unwrap();
            reply.send_response(response, true).unwrap();
        }
        connection.accept().await
    };
    let requests = async {
        get(&client, &format!("{base}?list-type=2")).await.unwrap();
        let connector = client.http_connector(
            &HttpConnectorSettings::builder().build(),
            &RuntimeComponentsBuilder::for_tests().build().unwrap(),
        );
        for status in [200, 404, 200] {
            let head = Request::head(format!("{base}/file?versionId=x"))
                .body(SdkBody::empty())
                .unwrap();
            assert!(!eligible(&head));
            assert!(!OBJECT_SIZE.sync_scope(SMALL + 1, || eligible(&head)));
            let response = whole_object(4096, async {
                connector.call(HttpRequest::try_from(head).unwrap()).await
            })
            .await
            .unwrap();
            assert_eq!(response.status().as_u16(), status);
            assert_eq!(response.headers().get("content-length"), Some("4096"));
            assert_eq!(response.headers().get("x-amz-version-id"), Some("x"));
            assert_eq!(response.body().content_length(), Some(0));
            assert!(ByteStream::new(response.into_body())
                .collect()
                .await
                .unwrap()
                .into_bytes()
                .is_empty());
        }
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::select! {
            _ = server => panic!("connection closed before the checks finished"),
            _ = requests => (),
        }
    })
    .await
    .expect("comparison HEADs must reuse the one accepted connection");
}

#[tokio::test]
async fn the_first_listing_tells_whether_uploads_can_share_connections() {
    for (streams, shares) in [(100, true), (1, false)] {
        let peer = Peer::start(streams).await;
        assert!(!peer.ahead.shares());
        let list = peer.url.replace("/one%20two?versionId=x", "?list-type=2");
        let response = get(&peer.client, &list).await.unwrap();
        assert_eq!(peer.ahead.shares(), shares, "{streams}");
        // Not once it has closed.
        for origin in peer.pools.origins.lock().unwrap().values() {
            for socket in &origin.lock().unwrap().ready {
                socket.retired.store(true, Relaxed);
            }
        }
        assert!(!peer.ahead.shares());
        drop(response);
    }
}

async fn accept_offer(
    listener: &TcpListener,
    http2: bool,
) -> tokio_rustls::StartHandshake<tokio::net::TcpStream> {
    let (socket, _) = listener.accept().await.unwrap();
    let offered =
        tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), socket)
            .await
            .unwrap();
    let hello = offered.client_hello();
    assert!(hello.alpn().unwrap().any(|p| p == b"http/1.1"));
    assert_eq!(hello.alpn().unwrap().any(|p| p == b"h2"), http2);
    offered
}

async fn answer_on_one_connection(
    listener: TcpListener,
    config: rustls::ServerConfig,
    http2: bool,
    lines: &[&str],
) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let offered = accept_offer(&listener, http2).await;
    let mut socket = BufReader::new(offered.into_stream(Arc::new(config)).await.unwrap());
    for expected in lines {
        let mut line = String::new();
        socket.read_line(&mut line).await.unwrap();
        assert_eq!(line, format!("{expected} HTTP/1.1\r\n"));
        while line != "\r\n" {
            line.clear();
            assert_ne!(socket.read_line(&mut line).await.unwrap(), 0);
        }
        socket
            .get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        socket.get_mut().flush().await.unwrap();
    }
}

enum Offer {
    SelectHttp1,
    Reject,
    Ignore,
}

#[tokio::test]
async fn source_checks_hand_an_http1_connection_back_for_the_reads() {
    check_then_read_http1(Offer::SelectHttp1).await;
}

#[tokio::test]
async fn a_refused_offer_on_a_source_check_leaves_the_http1_pool_usable() {
    check_then_read_http1(Offer::Reject).await;
}

#[tokio::test]
async fn a_source_check_can_use_http1_when_the_offer_times_out() {
    check_then_read_http1(Offer::Ignore).await;
}

async fn check_then_read_http1(offer: Offer) {
    let (mut config, trust) = certified();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let ahead = Arc::<Ahead>::default();
    ahead.copying();
    let transport = super::super::transport(ahead.clone(), Some(trust), false);
    let pools = transport.small.clone();
    let client = SharedHttpClient::new(transport);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}/file", listener.local_addr().unwrap());
    let server = async {
        let mut stalled = Vec::new();
        let http2 = matches!(offer, Offer::SelectHttp1);
        if !http2 {
            let first = accept_offer(&listener, true).await;
            if matches!(offer, Offer::Ignore) {
                // The connector tries a second socket beside a late
                // handshake. Neither answers the HTTP/2 offer.
                stalled.push(first);
                tokio::time::pause();
                tokio::time::advance(super::super::LATE + Duration::from_millis(1)).await;
                tokio::time::resume();
                stalled.push(accept_offer(&listener, true).await);
                tokio::time::pause();
                tokio::time::advance(CONNECT_TIMEOUT).await;
                tokio::time::resume();
            }
        }
        answer_on_one_connection(listener, config, http2, &["HEAD /file", "GET /file"]).await;
        drop(stalled);
    };
    let requests = async {
        let connector = client.http_connector(
            &HttpConnectorSettings::builder().build(),
            &RuntimeComponentsBuilder::for_tests().build().unwrap(),
        );
        // A request waiting for a shared stream must learn that the
        // last opening didn't produce one, even on a failed offer.
        let uri: http::Uri = url.parse().unwrap();
        let origin = pools
            .origins
            .lock()
            .unwrap()
            .entry(uri.authority().unwrap().clone())
            .or_default()
            .clone();
        let available = origin.lock().unwrap().available.clone();
        let waiting = available.reads.notified();
        tokio::pin!(waiting);
        assert!(futures_util::poll!(&mut waiting).is_pending());
        negotiate_on_source_check(&connector, &url).await;
        assert!(futures_util::poll!(&mut waiting).is_ready());
        ahead.named_downloads(8192);
        assert!(ahead.asked(&uri).is_some());
        let read = Request::get(&url).body(SdkBody::empty()).unwrap();
        whole_object(4096, async {
            assert!(pools.choose(&read).is_none());
            get(&client, &url).await.unwrap();
        })
        .await;
    };
    tokio::time::timeout(CONNECT_TIMEOUT + Duration::from_secs(5), async {
        tokio::join!(server, requests);
    })
    .await
    .expect("the read must reuse the connection from the source check");
}

#[tokio::test]
async fn first_listing_hands_an_http1_connection_back_for_reuse() {
    for alpn in [vec![b"http/1.1".to_vec()], vec![]] {
        let (mut config, trust) = certified();
        config.alpn_protocols = alpn;
        let client = for_copy(trust);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("https://{}/bucket", listener.local_addr().unwrap());
        let server = answer_on_one_connection(
            listener,
            config,
            true,
            &[
                "GET /bucket?list-type=2",
                "GET /bucket/file",
                "GET /bucket?list-type=2",
            ],
        );
        let requests = async {
            let list = format!("{base}?list-type=2");
            get(&client, &list).await.unwrap();
            whole_object(4096, get(&client, &format!("{base}/file")))
                .await
                .unwrap();
            get(&client, &list).await.unwrap();
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(server, requests);
        })
        .await
        .expect("all three requests must use the single accepted socket");
    }
}

#[tokio::test]
async fn a_cancelled_opening_releases_its_place_and_unused_connections_expire() {
    let peer = Peer::start(10).await;
    let list = Request::get(format!("{}&list-type=2", peer.url))
        .body(SdkBody::empty())
        .unwrap();
    // Cancel a request after admission but before connecting.
    drop(peer.connector().call(HttpRequest::try_from(list).unwrap()));
    let response = peer.start_sharing().await;
    tokio::time::pause();
    tokio::time::sleep(IDLE * 3).await;
    tokio::time::resume();
    let socket = response.headers().get("socket").unwrap().to_string();
    peer.bodies.add_permits(2);
    ByteStream::new(response.into_body())
        .collect()
        .await
        .unwrap();
    let response = peer.get().await;
    assert_eq!(response.headers().get("socket"), Some(socket.as_str()));
    ByteStream::new(response.into_body())
        .collect()
        .await
        .unwrap();
    tokio::time::pause();
    tokio::time::sleep(IDLE * 3).await;
    tokio::time::resume();
    let response = peer.start_sharing().await;
    assert_ne!(response.headers().get("socket"), Some(socket.as_str()));
}

#[tokio::test]
async fn abandoning_a_request_waiting_for_headers_retires_its_connection() {
    use futures_util::FutureExt;
    let peer = Peer::start(8).await;
    peer.bodies.add_permits(1);
    let first = peer.start_sharing().await;
    let socket = first.headers().get("socket").unwrap().to_string();
    ByteStream::new(first.into_body()).collect().await.unwrap();

    // The warm request is submitted immediately, but the server has yet
    // to run. Drop it as the header timeout would.
    assert!(peer.get().now_or_never().is_none());
    let again = peer.start_sharing().await;
    assert_ne!(again.headers().get("socket"), Some(socket.as_str()));
}

#[tokio::test]
async fn a_first_page_seeds_a_simultaneous_burst_larger_than_one_connections_limit() {
    let peer = Peer::delayed(8, Duration::from_millis(250)).await;
    let base = peer.url.split_once("/bucket").unwrap().0;
    peer.bodies.add_permits(1);
    let list = get(&peer.client, &format!("{base}/bucket?list-type=2"))
        .await
        .unwrap();
    ByteStream::new(list.into_body()).collect().await.unwrap();
    // Admit the whole wave before polling any connection opening.
    let requests: Vec<_> = (0..64)
        .map(|_| {
            let request = Request::get(&peer.url).body(SdkBody::empty()).unwrap();
            OBJECT_SIZE.sync_scope(4096, || {
                peer.connector()
                    .call(HttpRequest::try_from(request).unwrap())
            })
        })
        .collect();
    let responses = tokio::time::timeout(
        Duration::from_secs(5),
        futures_util::future::try_join_all(requests),
    )
    .await
    .unwrap()
    .unwrap();
    let mut used = HashMap::new();
    for response in &responses {
        *used
            .entry(response.headers().get("socket").unwrap())
            .or_insert(0) += 1;
    }
    assert_eq!(used.len(), 8, "{used:?}");
    assert!(used.values().all(|&count| count == 8));
}

#[tokio::test]
async fn a_peer_can_lower_its_limit_to_zero_between_requests() {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    let (config, trust) = certified();
    let client = for_copy(trust);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("https://{}/bucket", listener.local_addr().unwrap());
    let (stopped, pause) = tokio::sync::oneshot::channel();
    let server = async {
        let tls = TlsAcceptor::from(Arc::new(config));
        let mut h2 = tls
            .accept(listener.accept().await.unwrap().0)
            .await
            .unwrap();
        assert_eq!(h2.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        // The h2 server API cannot change MAX_CONCURRENT_STREAMS after
        // startup. Read the preface and answer the first request by hand.
        let mut preface = [0; 24];
        h2.read_exact(&mut preface).await.unwrap();
        let limit = |n| [0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, n];
        h2.write_all(&limit(8)).await.unwrap();
        let mut acknowledgements = 0;
        while acknowledgements < 2 {
            let mut frame = [0; 9];
            h2.read_exact(&mut frame).await.unwrap();
            let len = u32::from_be_bytes([0, frame[0], frame[1], frame[2]]);
            h2.read_exact(&mut vec![0; len as usize]).await.unwrap();
            match (frame[3], frame[4]) {
                (4, 0) => h2.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0]).await.unwrap(),
                (4, 1) => acknowledgements += 1,
                (1, _) => {
                    // HEADERS on stream 1, END_HEADERS | END_STREAM, :status 200.
                    h2.write_all(&[0, 0, 1, 1, 5, 0, 0, 0, 1, 0x88])
                        .await
                        .unwrap();
                    h2.write_all(&limit(0)).await.unwrap();
                }
                _ => {}
            }
            h2.flush().await.unwrap();
        }
        stopped.send(()).unwrap();
        let mut next = BufReader::new(
            tls.accept(listener.accept().await.unwrap().0)
                .await
                .unwrap(),
        );
        let mut line = String::new();
        next.read_line(&mut line).await.unwrap();
        assert_eq!(line, "PUT /bucket/file HTTP/1.1\r\n");
        while line != "\r\n" {
            line.clear();
            assert_ne!(next.read_line(&mut line).await.unwrap(), 0);
        }
        assert_eq!(next.read_u8().await.unwrap(), b'x');
        next.get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        next.get_mut().flush().await.unwrap();
    };
    let requests = async {
        get(&client, &format!("{base}?list-type=2")).await.unwrap();
        pause.await.unwrap();
        let request = Request::put(format!("{base}/file"))
            .header("content-length", 1)
            .body(SdkBody::from("x"))
            .unwrap();
        let connector = client.http_connector(
            &HttpConnectorSettings::builder().build(),
            &RuntimeComponentsBuilder::for_tests().build().unwrap(),
        );
        OBJECT_SIZE
            .sync_scope(1, || {
                connector.call(HttpRequest::try_from(request).unwrap())
            })
            .await
            .unwrap();
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(server, requests);
    })
    .await
    .expect("a new PUT must not queue behind a zero stream limit");
}

/// Without a port for another connection, a request takes a free stream of one that is open,
/// or the first that becomes free.
#[tokio::test]
async fn requests_share_streams_while_there_is_no_port() {
    for streams in [20, 1] {
        let (config, trust) = certified();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}/bucket", listener.local_addr().unwrap());
        let ahead = Arc::<Ahead>::default();
        ahead.copying();
        let mut connect = Connect::new(ahead, Some(trust), false);
        let ports = Arc::new(ports::Ports::with_room(1));
        connect.tcp.ports = ports.clone();
        let transport = super::super::over(connect);
        let pools = transport.small.clone();
        let client = SharedHttpClient::new(transport);
        let (end, ended) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let acceptor = TlsAcceptor::from(Arc::new(config));
            let tls = listener.accept().await.unwrap().0;
            let tls = acceptor.accept(tls).await.unwrap();
            let mut connection = h2::server::Builder::new()
                .max_concurrent_streams(streams)
                .handshake::<_, Bytes>(tls)
                .await
                .unwrap();
            let (mut ended, mut first) = (Some(ended), true);
            while let Some(Ok((_, mut respond))) = connection.accept().await {
                let answer = http::Response::builder().body(()).unwrap();
                let end = std::mem::take(&mut first);
                let mut body = respond.send_response(answer, !end).unwrap();
                if end {
                    let ended = ended.take().unwrap();
                    tokio::spawn(async move {
                        ended.await.unwrap();
                        body.send_data(Bytes::new(), true).unwrap();
                    });
                }
            }
        });
        let first = get(&client, &format!("{url}?list-type=2")).await.unwrap();
        let mut second = Box::pin(whole_object(4, get(&client, &url)));
        if streams == 1 {
            let waits = tokio::time::timeout(Duration::from_millis(300), &mut second);
            assert!(waits.await.is_err());
        }
        // With room for another, it need not wait for the first.
        let end = async {
            if streams == 1 {
                end.send(()).unwrap();
                ByteStream::new(first.into_body()).collect().await.unwrap();
                None
            } else {
                Some((end, first))
            }
        };
        let limit = Duration::from_secs(10);
        let (second, first) = tokio::join!(tokio::time::timeout(limit, second), end);
        let second = second.unwrap();
        let second = second.unwrap();
        assert!(second.extension::<ports::Held>().is_some());
        // Whoever has to do without another connection says why.
        assert!(ports.told());
        drop(second);
        if let Some((end, first)) = first {
            end.send(()).unwrap();
            ByteStream::new(first.into_body()).collect().await.unwrap();
        }
        let origins = pools.origins.lock().unwrap();
        let origin = origins.values().next().unwrap().lock().unwrap();
        assert_eq!(
            (origin.active, origin.opening, origin.ready.len()),
            (0, 0, 1)
        );
        assert_eq!(origin.ready[0].busy.load(Relaxed), 0);
        server.abort();
    }
}

/// If all streams are in use as well, a request does not only wait for a port, which can take
/// a minute. It gets the next stream that is free, and does not fail before.
#[tokio::test]
async fn requests_beyond_all_streams_wait_for_one() {
    let one = ports::Ports::with_room(1);
    let peer = Peer::serve(4, Duration::ZERO, one).await;
    let finish = async |response: HttpResponse| {
        let body = ByteStream::new(response.into_body());
        body.collect().await.unwrap();
    };
    peer.bodies.add_permits(1);
    finish(peer.start_sharing().await).await;
    let answers = async {
        loop {
            tokio::time::sleep(Duration::from_millis(5)).await;
            peer.bodies.add_permits(4);
        }
    };
    let requests = (0..60).map(|_| async {
        let response = whole_object(4096, get(&peer.client, &peer.url)).await;
        finish(response.unwrap()).await;
    });
    let all = tokio::time::timeout(
        Duration::from_secs(10),
        futures_util::future::join_all(requests),
    );
    tokio::select! {
        all = all => drop(all.unwrap()),
        () = answers => {}
    }
}

/// An upload gets its stream as well if a limit wraps its body, and if that can only be read
/// once.
#[tokio::test]
async fn uploads_wait_for_a_stream_however_their_bodies_come() {
    let once = http_body_util::Full::new(Bytes::from_static(b"body"));
    for body in [SdkBody::from("body"), SdkBody::from_body_1_x(once)] {
        let peer = Peer::serve(1, Duration::ZERO, ports::Ports::with_room(1)).await;
        let first = peer.start_sharing().await;
        let limited = crate::s3::client::path::limited(peer.client.clone(), 1 << 20);
        let connector = limited.http_connector(
            &HttpConnectorSettings::builder().build(),
            &RuntimeComponentsBuilder::for_tests().build().unwrap(),
        );
        let request = Request::put(&peer.url).header("content-length", 4);
        let request = HttpRequest::try_from(request.body(body).unwrap()).unwrap();
        let mut put = Box::pin(whole_object(4, async { connector.call(request).await }));
        let waits = tokio::time::timeout(Duration::from_millis(300), &mut put).await;
        assert!(waits.is_err(), "{waits:?}");
        peer.bodies.add_permits(2);
        let first = ByteStream::new(first.into_body());
        first.collect().await.unwrap();
        let limit = Duration::from_secs(10);
        let response = tokio::time::timeout(limit, put).await.unwrap().unwrap();
        assert!(response.extension::<ports::Held>().is_some());
    }
}

/// A connection of the usual pool can turn out to be closed before anything is sent. Without a
/// port for another, the request takes a stream then as well.
#[tokio::test]
async fn a_request_that_got_a_closed_connection_takes_a_stream() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    /// Runs connections, but not while they are held up. So they notice late that they are closed.
    #[derive(Clone, Default)]
    struct HeldUp(Arc<Mutex<Option<Vec<std::task::Waker>>>>);
    impl<F: Future<Output: Send> + Send + 'static> hyper::rt::Executor<F> for HeldUp {
        fn execute(&self, connection: F) {
            let (held_up, mut connection) = (self.0.clone(), Box::pin(connection));
            tokio::spawn(poll_fn(move |cx| {
                if let Some(waiting) = &mut *held_up.lock().unwrap() {
                    waiting.push(cx.waker().clone());
                    return Poll::Pending;
                }
                connection.as_mut().poll(cx)
            }));
        }
    }
    let held_up = HeldUp::default();
    let (config, trust) = certified();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}/bucket/one", listener.local_addr().unwrap());
    let ahead = Arc::<Ahead>::default();
    ahead.copying();
    let mut connect = Connect::new(ahead, Some(trust), false);
    connect.tcp.ports = Arc::new(ports::Ports::with_room(2));
    let mut transport = super::super::over(connect.clone());
    transport.usual = legacy::Client::builder(held_up.clone()).build(connect);
    let client = SharedHttpClient::new(transport);
    let (close, closes) = tokio::sync::oneshot::channel::<()>();
    let server = async move {
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let socket = listener.accept().await.unwrap().0;
        let shared = acceptor.accept(socket).await.unwrap();
        let shared = async {
            let mut shared = h2::server::handshake(shared).await.unwrap();
            while let Some(Ok((_, mut respond))) = shared.accept().await {
                respond
                    .send_response(http::Response::new(()), true)
                    .unwrap();
            }
        };
        let single = async {
            let socket = listener.accept().await.unwrap().0;
            let mut single = acceptor.accept(socket).await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(single.read_u8().await.unwrap());
            }
            let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
            single.write_all(answer).await.unwrap();
            closes.await.unwrap();
            single.shutdown().await.unwrap();
        };
        tokio::join!(shared, single);
    };
    let requests = async {
        // As long as this one goes on, another request asks for a connection of its own.
        let _list = get(&client, &format!("{url}?list-type=2")).await.unwrap();
        get(&client, &url).await.unwrap();
        // It goes back to the pool, and is closed then.
        tokio::time::sleep(Duration::from_millis(50)).await;
        *held_up.0.lock().unwrap() = Some(Vec::new());
        close.send(()).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut request = std::pin::pin!(whole_object(4, get(&client, &url)));
        assert!(futures_util::poll!(&mut request).is_pending());
        let waiting = held_up.0.lock().unwrap().take().unwrap();
        waiting.into_iter().for_each(std::task::Waker::wake);
        let limit = Duration::from_secs(10);
        let answer = tokio::time::timeout(limit, request).await.unwrap().unwrap();
        // It came over HTTP/2, and not from the closed one.
        assert!(answer.extension::<ports::Held>().is_some());
    };
    tokio::select! {
        () = server => panic!("the service goes on"),
        () = requests => {}
    }
}

/// Without a port for long, a request only waits for a stream any more, and hears of the first
/// that is free.
#[tokio::test]
async fn a_request_gets_a_stream_after_there_was_no_port_for_long() {
    let peer = Peer::serve(1, Duration::ZERO, ports::Ports::with_room(1)).await;
    let first = peer.start_sharing().await;
    let request = || whole_object(4096, get(&peer.client, &peer.url));
    tokio::time::pause();
    // The shortage begins with another request, which is given up.
    let other = tokio::time::timeout(Duration::from_secs(85), request()).await;
    assert!(other.is_err());
    let mut request = std::pin::pin!(request());
    let waits = tokio::time::timeout(Duration::from_secs(7), &mut request).await;
    assert!(waits.is_err());
    tokio::time::resume();
    peer.bodies.add_permits(2);
    let first = ByteStream::new(first.into_body());
    first.collect().await.unwrap();
    let limit = Duration::from_secs(10);
    let answer = tokio::time::timeout(limit, request).await.unwrap();
    assert!(answer.unwrap().extension::<ports::Held>().is_some());
}

/// Requests that wait for a stream and for a connection of the usual pool are sent over one of
/// them, also if one task sends so many that Tokio makes it pause.
#[tokio::test]
async fn requests_that_wait_for_both_are_sent_once() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    const REQUESTS: usize = 600;
    let (config, trust) = certified();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}/bucket/one", listener.local_addr().unwrap());
    let ahead = Arc::<Ahead>::default();
    ahead.copying();
    let mut connect = Connect::new(ahead, Some(trust), false);
    connect.tcp.ports = Arc::new(ports::Ports::with_room(4));
    let transport = super::super::over(connect);
    let pools = transport.small.clone();
    let client = SharedHttpClient::new(transport);
    let (over_http1, over_http2) = <(Arc<AtomicUsize>, Arc<AtomicUsize>)>::default();
    let (http1, http2) = (over_http1.clone(), over_http2.clone());
    let server = tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(Arc::new(config));
        loop {
            let socket = listener.accept().await.unwrap().0;
            let (acceptor, http1, http2) = (acceptor.clone(), http1.clone(), http2.clone());
            tokio::spawn(async move {
                let mut tls = acceptor.accept(socket).await.unwrap();
                if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
                    let mut server = h2::server::Builder::new();
                    let server = server.max_concurrent_streams(2).handshake::<_, Bytes>(tls);
                    let mut server = server.await.unwrap();
                    while let Some(Ok((_, mut respond))) = server.accept().await {
                        http2.fetch_add(1, Relaxed);
                        respond
                            .send_response(http::Response::new(()), true)
                            .unwrap();
                    }
                    return;
                }
                let mut head = Vec::new();
                while let Ok(byte) = tls.read_u8().await {
                    head.push(byte);
                    if head.ends_with(b"\r\n\r\n") {
                        head.clear();
                        http1.fetch_add(1, Relaxed);
                        let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
                        tls.write_all(answer).await.unwrap();
                        tls.flush().await.unwrap();
                    }
                }
            });
        }
    });
    get(&client, &format!("{url}?list-type=2")).await.unwrap();
    let few = (0..3).map(|_| get(&client, &url));
    let few = futures_util::future::join_all(few).await;
    assert!(few.iter().all(Result::is_ok), "{few:?}");
    let all = (0..REQUESTS).map(|_| async {
        let response = whole_object(4, get(&client, &url)).await.unwrap();
        // This gives the stream or the connection back.
        let body = ByteStream::new(response.into_body());
        body.collect().await.unwrap();
    });
    let all = futures_util::future::join_all(all);
    let limit = Duration::from_secs(20);
    tokio::time::timeout(limit, all).await.unwrap();
    let (over_http1, over_http2) = (over_http1.load(Relaxed), over_http2.load(Relaxed));
    assert_eq!(over_http1 + over_http2, 1 + 3 + REQUESTS);
    let least = over_http1.min(over_http2);
    assert!(least > REQUESTS / 20, "{over_http1} {over_http2}");
    // None of them still counts anywhere.
    let origins = pools.origins.lock().unwrap();
    let origin = origins.values().next().unwrap().lock().unwrap();
    assert_eq!((origin.active, origin.opening), (0, 0));
    assert!(origin.ready.iter().all(|one| one.busy.load(Relaxed) == 0));
    server.abort();
}

/// Whoever wants to know why such a request took so long hears of it also if it is given up.
#[tokio::test]
async fn a_request_without_a_stream_has_waited_for_a_port() {
    let one = ports::Ports::with_room(1);
    let peer = Peer::serve(4, Duration::ZERO, one).await;
    peer.bodies.add_permits(1);
    let first = ByteStream::new(peer.start_sharing().await.into_body());
    first.collect().await.unwrap();
    // No answer ends from now on, so the first four keep the streams.
    let requests = (0..60).map(|_| async {
        let mut request = HttpRequest::empty();
        request.set_uri(peer.url.as_str()).unwrap();
        let waited = ports::Waited::default();
        request.add_extension(waited.clone());
        let answer = whole_object(4096, async { peer.connector().call(request).await });
        let answer = tokio::time::timeout(Duration::from_secs(3), answer).await;
        (answer, waited.0.load(Relaxed))
    });
    let all = futures_util::future::join_all(requests).await;
    let given_up = all.iter().filter(|(answer, _)| answer.is_err());
    let waited: Vec<_> = given_up.map(|(_, waited)| *waited).collect();
    assert_eq!(waited, [true; 56], "{all:?}");
}

/// Without a port for the first HTTP/2 connection, a batch of small objects goes on with the
/// HTTP/1.1 connections that there are.
#[tokio::test]
async fn small_objects_share_other_connections_while_there_is_no_port() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (config, trust) = certified();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}/bucket/one", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let socket = listener.accept().await.unwrap().0;
        let mut connection = acceptor.accept(socket).await.unwrap();
        let mut head = Vec::new();
        while let Ok(byte) = connection.read_u8().await {
            head.push(byte);
            if head.ends_with(b"\r\n\r\n") {
                head.clear();
                let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
                connection.write_all(answer).await.unwrap();
                connection.flush().await.unwrap();
            }
        }
    });
    let mut connect = Connect::new(Arc::default(), Some(trust), false);
    let ports = Arc::new(ports::Ports::with_room(1));
    connect.tcp.ports = ports.clone();
    let client = SharedHttpClient::new(super::super::over(connect));
    get(&client, &url).await.unwrap();
    assert!(!ports.told());
    let batch = (0..4 * INDEPENDENT).map(|_| whole_object(4, get(&client, &url)));
    let limit = Duration::from_secs(10);
    let batch = futures_util::future::join_all(batch);
    let batch = tokio::time::timeout(limit, batch).await.unwrap();
    assert!(batch.iter().all(Result::is_ok), "{batch:?}");
    // Also of the one that looked for a port for HTTP/2.
    let held = |response: &HttpResponse| response.extension::<ports::Held>().is_some();
    assert!(batch.iter().flatten().any(held));
    server.abort();
}

/// Only once the connection has taken all of it, which takes the service's consent.
#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn an_upload_is_whole_once_the_connection_has_it() {
    use tokio::io::AsyncWriteExt;
    let (wire, mut peer) = tokio::io::duplex(8192);
    let (mut client, mut driver) = h2::client::Builder::new().handshake(wire).await.unwrap();
    // The service takes two bytes for now.
    peer.write_all(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 2])
        .await
        .unwrap();
    assert!(futures_util::poll!(&mut driver).is_pending());
    let mut upload = http::Request::put("https://example.test/a")
        .body(SdkBody::from("body"))
        .unwrap()
        .try_into()
        .unwrap();
    let _in_flight = crate::s3::stall::in_flight(&mut upload, None);
    let upload = upload.try_into_http1x().unwrap();
    let upload = upload
        .extensions()
        .get::<UploadInFlight>()
        .cloned()
        .unwrap();
    let (one, _other) = std::os::unix::net::UnixStream::pair().unwrap();
    upload.goes_by(Line::Known(crate::s3::client::Socket::on(&one)), false);
    let request = Request::put("https://example.test/a").body(()).unwrap();
    let (response, mut stream) = client.send_request(request, false).unwrap();
    let body = SdkBody::from("body");
    let send = put(&mut stream, body, response, (4, Some(upload.clone())));
    tokio::pin!(send);
    assert!(futures_util::poll!(&mut send).is_pending());
    assert!(futures_util::poll!(&mut driver).is_pending());
    assert!(upload.is_there().is_none());
    // Two more, for the stream.
    peer.write_all(&[0, 0, 4, 8, 0, 0, 0, 0, 1, 0, 0, 0, 2])
        .await
        .unwrap();
    for _ in 0..3 {
        assert!(futures_util::poll!(&mut driver).is_pending());
        assert!(futures_util::poll!(&mut send).is_pending());
    }
    assert!(upload.is_there().is_some());
}
