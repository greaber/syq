use super::*;
use crate::s3::client::transport::{
    http_client_for,
    tests::{certified, get},
    Ahead,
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

fn for_copy(trust: rustls::ClientConfig) -> SharedHttpClient {
    let ahead = Arc::<Ahead>::default();
    ahead.copying();
    http_client_for(ahead, Some(trust), false)
}

/// A peer that identifies the connection in its response headers and
/// holds every body open until the test lets it finish.
struct Peer {
    client: SharedHttpClient,
    pools: Arc<Pools>,
    ahead: Arc<Ahead>,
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
                            let mut body = request.into_body();
                            let mut data = Vec::new();
                            while let Some(frame) = body.data().await {
                                let frame = frame.unwrap();
                                body.flow_control().release_capacity(frame.len()).unwrap();
                                data.extend_from_slice(&frame);
                            }
                            let response = http::Response::builder()
                                .header("socket", id)
                                .body(())
                                .unwrap();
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
        let transport = super::super::transport(ahead.clone(), Some(trust), false);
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
async fn a_full_frame_put_reuses_an_established_pool() {
    let peer = Peer::start(100).await;
    let held = [peer.start_sharing().await, peer.get().await];
    assert_ne!(
        held[0].headers().get("socket"),
        held[1].headers().get("socket")
    );
    // Model the completed warmup on these two connections. The wire
    // peer deliberately grants only two bytes of stream credit at a time.
    let origin = peer
        .pools
        .origins
        .lock()
        .unwrap()
        .values()
        .next()
        .unwrap()
        .clone();
    for socket in &origin.lock().unwrap().ready {
        socket.credit.large_window.store(true, Relaxed);
    }
    let bytes = vec![b'x'; WARM_PUT as usize];
    let request = Request::put(&peer.url)
        .header("content-length", bytes.len())
        .body(SdkBody::from(bytes.clone()))
        .unwrap();
    let reply = whole_object(WARM_PUT, async {
        peer.connector()
            .call(HttpRequest::try_from(request).unwrap())
            .await
            .unwrap()
    })
    .await;
    let id = reply.headers().get("socket").unwrap();
    assert!(held
        .iter()
        .any(|old| old.headers().get("socket") == Some(id)));
    peer.bodies.add_permits(held.len() + 1);
    let received = ByteStream::new(reply.into_body()).collect().await.unwrap();
    assert_eq!(received.to_vec(), bytes);
}

#[test]
fn a_full_frame_put_does_not_start_a_pool() {
    let pools = Arc::new(Pools::new(Connect::new(Arc::default(), None, false)));
    let url = "https://example.test/a";
    let put = |n| {
        Request::put(url)
            .header("content-length", n)
            .body(SdkBody::empty())
            .unwrap()
    };
    for size in [SMALL + 1, WARM_PUT] {
        OBJECT_SIZE.sync_scope(size, || {
            assert!(eligible(&put(size)));
            assert!(pools.choose(&put(size)).is_none());
            assert!(!eligible(
                &Request::get(url).body(SdkBody::empty()).unwrap()
            ));
        });
    }
    assert!(!OBJECT_SIZE.sync_scope(WARM_PUT + 1, || eligible(&put(WARM_PUT + 1))));
    assert!(!OBJECT_SIZE.sync_scope(WARM_PUT, || eligible(&put(SMALL + 1))));
    OBJECT_SIZE.sync_scope(0, || {
        assert!(eligible(&put(SMALL)));
        assert!(!eligible(&put(WARM_PUT)));
    });
}

fn socket(
    sender: h2::client::SendRequest<UploadData>,
    busy: usize,
    responded: bool,
) -> Arc<Socket> {
    Arc::new(Socket {
        available: OnceLock::new(),
        sender,
        responded: AtomicBool::new(responded),
        busy: AtomicUsize::new(busy),
        credit: Arc::default(),
        retired: AtomicBool::new(false),
        idle: AtomicBool::new(false),
    })
}

#[tokio::test]
async fn full_frame_puts_use_only_the_spare_room_on_answering_connections() {
    let pools = Arc::new(Pools::new(Connect::new(Arc::default(), None, false)));
    let request = Request::put("https://example.test/a")
        .header("content-length", WARM_PUT)
        .body(SdkBody::empty())
        .unwrap();
    let choose = || OBJECT_SIZE.sync_scope(WARM_PUT, || pools.choose(&request));
    assert!(choose().is_none());
    let origin = pools.origins.lock().unwrap()[request.uri().authority().unwrap()].clone();
    let (wire, _peer) = tokio::io::duplex(8192);
    let (sender, _driver) = h2::client::Builder::new()
        .initial_max_send_streams(usize::MAX)
        .handshake(wire)
        .await
        .unwrap();
    let attach = |busy, responded| {
        let socket = socket(sender.clone(), busy, responded);
        let mut state = origin.lock().unwrap();
        state.active += busy;
        state.ready.push(socket.clone());
        socket
    };
    // Neither a listing on its own nor another connection still
    // awaiting its first answer establishes a pool to share.
    let first = attach(1, true);
    assert!(choose().is_none());
    first.credit.large_window.store(true, Relaxed);
    let pending = attach(0, false);
    pending.credit.large_window.store(true, Relaxed);
    assert!(choose().is_none());
    let second = attach(1, true);
    assert!(choose().is_none());
    second.credit.large_window.store(true, Relaxed);
    let a = choose().unwrap();
    let b = choose().unwrap();
    assert_eq!(first.busy.load(Relaxed), 2);
    assert_eq!(second.busy.load(Relaxed), 2);
    assert_eq!(pending.busy.load(Relaxed), 0);
    // No fifth stream and no new connection even if the peer has
    // advertised no limit of its own.
    assert!(choose().is_none());
    assert_eq!(origin.lock().unwrap().active, 4);
    pending.retired.store(true, Relaxed);
    // Both PUTs count as active streams, so a subsequent small PUT
    // can open another connection when demand warrants one.
    let small = Request::put("https://example.test/a")
        .header("content-length", 4)
        .body(SdkBody::empty())
        .unwrap();
    assert!(OBJECT_SIZE
        .sync_scope(4, || pools.choose(&small))
        .unwrap()
        .opening
        .is_some());
    drop((a, b));
    assert_eq!(origin.lock().unwrap().active, 2);
    first.retired.store(true, Relaxed);
    assert!(choose().is_none());
}

#[tokio::test(start_paused = true)]
async fn only_a_burst_that_passes_flow_control_can_qualify_a_connection() {
    use bytes::Buf;
    let round = Duration::from_millis(150);
    let credit = Arc::new(Credit {
        round,
        ..Default::default()
    });
    let body = || UploadData {
        bytes: Bytes::from(vec![0; 4096]),
        sent: Arc::default(),
        credit: Some(credit.clone()),
    };
    // Slow replies could keep many windows' worth of PUTs outstanding.
    // Only the rate at which the driver takes their data counts.
    for _ in 0..3 {
        for _ in 0..15 {
            body().advance(4096);
        }
        tokio::time::advance(round).await;
    }
    assert!(!credit.large_window.load(Relaxed));
    for _ in 0..19 {
        body().advance(4096);
    }
    let mut last = body();
    last.advance(4095);
    assert!(!credit.large_window.load(Relaxed));
    last.advance(1);
    assert!(credit.large_window.load(Relaxed));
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
    let socket = socket(sender, 1, false);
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
    let socket = |busy| socket(sender.clone(), busy, false);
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
    assert!(Arc::ptr_eq(&origin.best(false).unwrap(), &spare));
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
        state.ready.push(socket(sender, streams, streams > 1));
    }
    let turn = choose();
    assert!(turn.wait.is_some());
    assert!(turn.opening.is_none());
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
        put(&mut stream, SdkBody::from("body"), response, 4, None),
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
        let send = put(&mut stream, SdkBody::from("body"), response, 4, None);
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
        let send = put(&mut stream, SdkBody::from("body"), response, 4, None);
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
        let send = put(&mut stream, SdkBody::from("body"), response, 4, None);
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
async fn first_listing_hands_an_http1_connection_back_for_reuse() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    for alpn in [vec![b"http/1.1".to_vec()], vec![]] {
        let (mut config, trust) = certified();
        config.alpn_protocols = alpn;
        let client = for_copy(trust);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("https://{}/bucket", listener.local_addr().unwrap());
        let server = async {
            let (socket, _) = listener.accept().await.unwrap();
            let tls = TlsAcceptor::from(Arc::new(config));
            let mut socket = BufReader::new(tls.accept(socket).await.unwrap());
            for path in ["?list-type=2", "/file", "?list-type=2"] {
                let mut line = String::new();
                socket.read_line(&mut line).await.unwrap();
                assert_eq!(line, format!("GET /bucket{path} HTTP/1.1\r\n"));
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
        };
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
