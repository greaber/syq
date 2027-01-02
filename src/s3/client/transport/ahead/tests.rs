use super::super::{
    super::super::dns::CoalescingDns,
    http_client_for, tcp,
    tests::{certified, get, request},
    Tcp,
};
use super::*;
use aws_smithy_runtime_api::client::dns::{DnsFuture, ResolveDns, SharedDnsResolver};
use futures_util::FutureExt;
use std::{
    io::Write,
    sync::{
        atomic::{AtomicUsize, Ordering::Relaxed},
        Condvar,
    },
    thread,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
};

/// A service that answers as many requests as it is told to. It counts the connections
/// that it has had, and those that are open.
struct Service {
    url: String,
    connections: Arc<AtomicUsize>,
    open: Arc<AtomicUsize>,
    answers: Arc<Semaphore>,
    /// Closes all connections that wait for a request.
    close: tokio::sync::watch::Sender<()>,
}
impl Service {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let service = Self {
            url: format!("http://{}/", listener.local_addr().unwrap()),
            connections: Default::default(),
            open: Default::default(),
            answers: Arc::new(Semaphore::new(0)),
            close: Default::default(),
        };
        let (connections, open) = (service.connections.clone(), service.open.clone());
        let (answers, close) = (service.answers.clone(), service.close.subscribe());
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                connections.fetch_add(1, Relaxed);
                open.fetch_add(1, Relaxed);
                let (open, answers) = (open.clone(), answers.clone());
                let mut close = close.clone();
                close.mark_unchanged();
                tokio::spawn(async move {
                    tokio::select! {
                        () = Self::serve(socket, answers) => {}
                        _ = close.changed() => {}
                    }
                    open.fetch_sub(1, Relaxed);
                });
            }
        });
        service
    }
    async fn serve(mut socket: TcpStream, answers: Arc<Semaphore>) {
        let mut head = [0; 1024];
        while socket.read(&mut head).await.is_ok_and(|read| read > 0) {
            answers.acquire().await.unwrap().forget();
            let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
            socket.write_all(answer).await.unwrap();
        }
    }
    /// Wait until `count` is `expected`, and make sure that it stays there.
    async fn settle(count: &AtomicUsize, expected: usize) {
        while count.load(Relaxed) != expected {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(count.load(Relaxed), expected);
    }
    /// Answer as many `requests` once it has had so many `connections`.
    async fn answer(&self, requests: usize, connections: usize) {
        Self::settle(&self.connections, connections).await;
        self.answers.add_permits(requests);
    }
}
fn ahead(far: Duration) -> Arc<Ahead> {
    let usual = Ahead::default();
    Arc::new(Ahead { far, ..usual })
}
fn unused(ahead: &Ahead) -> usize {
    ahead.state.lock().unwrap().unused.len()
}
const ANY: Duration = Duration::ZERO;

impl Ahead {
    /// Ready a group for the HTTP/2-only peer in the multiplexing tests.
    pub(in crate::s3::client::transport) async fn prepare_shared(
        self: &Arc<Self>,
        to: &http::Uri,
        count: usize,
    ) {
        assert!(count <= FEW);
        self.expect_tiny(FEW + count);
        self.asked(to);
        self.connected(to, Duration::from_secs(1));
        let group = {
            let mut state = self.state.lock().unwrap();
            // Cancel the HTTP/1.1 connections before the first poll.
            state.unused.drain(..FEW);
            state.together.clone().unwrap()
        };
        group.seen.lock().unwrap().fast = Some(true);
        group.go.iter().for_each(Notify::notify_one);
        tokio::time::timeout(Duration::from_secs(5), async {
            while group.seen.lock().unwrap().shared.iter().flatten().count() < count {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
}

/// When the first connection is free before the second has opened, the
/// third request can wait for it too. Both still get their answers.
#[tokio::test]
async fn a_request_can_take_a_connection_while_another_is_opening() {
    let (service, ahead) = (Service::start().await, ahead(ANY));
    let client = http_client_for(ahead.clone(), None, false);
    let uri = service.url.parse().unwrap();
    assert!(ahead.asked(&uri).is_none());
    ahead.connected(&uri, Duration::from_secs(1));
    ahead.wait_for_pool(true);
    let pool = ahead.asked(&uri).unwrap();
    let spare = || pool.available();
    let fetch = || get(&client, &service.url);
    let mut first = std::pin::pin!(fetch());
    // Drive the first request up to the point where it waits for an answer.
    tokio::select! {
        _ = &mut first => panic!("no answer yet"),
        () = Service::settle(&service.connections, 1) => {}
    }
    let stalled = tokio::spawn(std::future::pending());
    let turn = Turn(Together::new(1, SURE, ANY), 0);
    ahead
        .state
        .lock()
        .unwrap()
        .unused
        .push_back((Instant::now(), Opening(stalled, turn)));
    let mut second = std::pin::pin!(fetch());
    assert!(futures_util::poll!(&mut second).is_pending());
    assert_eq!(unused(&ahead), 0);
    // Let hyper reuse the first connection while the other stays stalled.
    service.answers.add_permits(1);
    tokio::select! {
        _ = &mut second => panic!("only the first was answered"),
        result = &mut first => result.unwrap(),
    };
    tokio::select! {
        _ = &mut second => panic!("only the first was answered"),
        _ = tokio::time::sleep(Duration::from_secs(3)) => panic!("the connection never went into the background"),
        () = async {
            while spare() == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        } => {}
    }
    let mut third = std::pin::pin!(fetch());
    assert!(futures_util::poll!(&mut third).is_pending());
    assert_eq!(spare(), 0);
    service.answers.add_permits(2);
    let (second, third) = tokio::join!(second, third);
    second.unwrap();
    third.unwrap();
    Service::settle(&service.connections, 1).await;
    assert_eq!(spare(), 1);
    ahead.wait_for_pool(false);
    assert!(ahead.asked(&uri).is_none());
}

/// While the first request waits for its answer, connections are opened for those that
/// will follow, but only if the service is far away.
#[tokio::test]
async fn requests_take_connections_that_were_opened_ahead() {
    for (far, connections) in [(ANY, 4), (Duration::MAX, 1)] {
        let (service, ahead) = (Service::start().await, ahead(far));
        let client = http_client_for(ahead.clone(), None, false);
        ahead.expect(4);
        let first = get(&client, &service.url);
        let (first, ()) = tokio::join!(first, service.answer(1, connections));
        first.unwrap();
        assert_eq!(unused(&ahead), connections - 1);

        // There turn out to be more.
        ahead.expect(6);
        let others = futures_util::future::join_all((0..6).map(|_| get(&client, &service.url)));
        let (others, ()) = tokio::join!(others, service.answer(6, 6));
        assert!(others.into_iter().all(|other| other.is_ok()));
        assert_eq!(unused(&ahead), 0);
    }
}

/// A bucket may be in another region than expected, which has an address of its own.
#[tokio::test]
async fn connections_lead_to_where_the_last_request_went() {
    let (service, other) = (Service::start().await, Service::start().await);
    let ahead = ahead(ANY);
    let client = http_client_for(ahead.clone(), None, false);
    ahead.expect(3);
    for service in [&service, &other] {
        let first = get(&client, &service.url);
        tokio::join!(first, service.answer(1, 3)).0.unwrap();
        assert_eq!(unused(&ahead), 2);
    }
    // The client keeps the one that is of use. Two requests that still go there open one
    // more.
    Service::settle(&service.open, 1).await;
    let late = futures_util::future::join_all((0..2).map(|_| get(&client, &service.url)));
    let (late, ()) = tokio::join!(late, service.answer(2, 4));
    assert!(late.into_iter().all(|late| late.is_ok()));
    assert_eq!(unused(&ahead), 2);
    Service::settle(&other.open, 3).await;
    let kept = Arc::downgrade(&ahead);
    drop((client, ahead));
    Service::settle(&service.open, 0).await;
    Service::settle(&other.open, 0).await;
    assert!(kept.upgrade().is_none());
}

/// A request opens its own if the one that was opened ahead failed, or does not get
/// ready, or if the service has closed it since.
#[tokio::test]
async fn connections_that_are_of_no_use_are_not_taken() {
    let service = Service::start().await;
    let ahead = Arc::new(Ahead {
        far: ANY,
        kept: Duration::from_secs(1),
        ..Ahead::default()
    });
    let client = http_client_for(ahead.clone(), None, false);
    ahead.expect(3);
    let first = get(&client, &service.url);
    tokio::join!(first, service.answer(1, 3)).0.unwrap();
    service.close.send(()).unwrap();
    Service::settle(&service.open, 0).await;
    let failed = tokio::spawn(async { Err("no connection".into()) });
    let stalled = tokio::spawn(std::future::pending());
    let turn = Turn(Together::new(1, SURE, ANY), 0);
    for one in [failed, stalled] {
        let unused = &mut ahead.state.lock().unwrap().unused;
        unused.push_back((Instant::now(), Opening(one, turn.clone())));
    }
    let others = futures_util::future::join_all((0..4).map(|_| get(&client, &service.url)));
    let (others, ()) = tokio::join!(others, service.answer(4, 7));
    assert!(others.into_iter().all(|other| other.is_ok()));
    assert_eq!(unused(&ahead), 0);
}

async fn connected(to: &http::Uri) -> std::io::Result<hyper_util::rt::TokioIo<tcp::Listed>> {
    let stream = TcpStream::connect(to.authority().unwrap().as_str()).await?;
    let stream = tcp::Listed::new(stream, Arc::default());
    Ok(hyper_util::rt::TokioIo::new(stream))
}

/// A service may refuse more than so many connections, or leave them waiting. Requests go over
/// those that it has accepted.
#[tokio::test]
async fn a_request_takes_a_connection_that_is_ready() {
    let (service, ahead) = (Service::start().await, ahead(ANY));
    ahead.opens_with(|to, Turn(_, place)| {
        Box::pin(async move {
            match place {
                0 => std::future::pending().await,
                1 => Err("refused".into()),
                _ => Ok(Stream::Http(connected(&to).await?)),
            }
        })
    });
    let client = http_client_for(ahead.clone(), None, false);
    ahead.expect(5);
    let first = get(&client, &service.url);
    tokio::join!(first, service.answer(1, 3)).0.unwrap();
    let ready = || {
        let state = ahead.state.lock().unwrap();
        let ready = state
            .unused
            .iter()
            .filter(|(_, one)| one.stage(state.http1) > 0);
        ready.count()
    };
    while ready() < 2 {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    // One goes over the connection of the first request, and the others over these.
    let others = futures_util::future::join_all((0..3).map(|_| get(&client, &service.url)));
    let (others, ()) = tokio::join!(others, service.answer(3, 3));
    assert!(others.into_iter().all(|other| other.is_ok()));
    assert_eq!(unused(&ahead), 2);
}

/// If that has been refused after all, it goes on to another one that has been accepted. If there
/// is none, it opens its own, and does not wait for one that may be stuck.
#[tokio::test]
async fn a_request_takes_the_next_connection_if_one_has_failed() {
    for one_is_accepted in [true, false] {
        let service = Service::start().await;
        let ahead = Arc::new(Ahead {
            far: ANY,
            kept: Duration::from_secs(1000),
            ..Ahead::default()
        });
        let client = http_client_for(ahead.clone(), None, false);
        let first = get(&client, &service.url);
        tokio::join!(first, service.answer(1, 1)).0.unwrap();
        let to: http::Uri = service.url.parse().unwrap();
        let refused = || tokio::spawn(async { Err("refused".into()) });
        let stuck = tokio::spawn(std::future::pending());
        let mut opened = vec![(stuck, false), (refused(), true), (refused(), true)];
        if one_is_accepted {
            let accepted = tokio::spawn(async move {
                let stream = Stream::Http(connected(&to).await?);
                Ok(Ready::Single(Box::new(stream)))
            });
            opened.push((accepted, true));
        }
        for (one, there) in opened {
            let together = Together::new(1, SURE, ANY);
            together.seen.lock().unwrap().there[0] = there.then(Instant::now);
            let opening = Opening(one, Turn(together, 0));
            let unused = &mut ahead.state.lock().unwrap().unused;
            unused.push_back((Instant::now(), opening));
        }
        // One goes over the connection of the first request.
        let others = [(); 2].map(|()| get(&client, &service.url));
        let others = futures_util::future::join_all(others);
        let (others, ()) = tokio::join!(others, service.answer(2, 2));
        assert!(others.into_iter().all(|other| other.is_ok()));
        assert_eq!(unused(&ahead), 1);
    }
}

/// If the service leaves one that was opened ahead without an answer, a request takes the one
/// that replaces it.
#[tokio::test]
async fn a_request_takes_the_connection_that_replaces_another() {
    let (config, trust) = certified();
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}/", listener.local_addr().unwrap());
    let accepted = Arc::new(AtomicUsize::new(0));
    // The requests that are there, and the permits to answer them.
    let (arrived, answers) = (Arc::new(Semaphore::new(0)), Arc::new(Semaphore::new(1)));
    let (count, arrives, answered) = (accepted.clone(), arrived.clone(), answers.clone());
    tokio::spawn(async move {
        let mut silent = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            if count.fetch_add(1, Relaxed) == 1 {
                silent.push(socket);
                continue;
            }
            let (tls, arrives, answers) = (tls.clone(), arrives.clone(), answered.clone());
            tokio::spawn(async move {
                let mut connection = tls.accept(socket).await.unwrap();
                let mut head = [0; 1024];
                while connection.read(&mut head).await.is_ok_and(|read| read > 0) {
                    arrives.add_permits(1);
                    answers.acquire().await.unwrap().forget();
                    let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
                    connection.write_all(answer).await.unwrap();
                    connection.flush().await.unwrap();
                }
            });
        }
    });
    let ahead = ahead(ANY);
    let client = http_client_for(ahead.clone(), Some(trust), false);
    ahead.expect(2);
    get(&client, &url).await.unwrap();
    let together = ahead.state.lock().unwrap().together.clone().unwrap();
    let replaced = async {
        while together.seen.lock().unwrap().ready[0].is_none() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let limit = Duration::from_secs(20);
    tokio::time::timeout(limit, replaced).await.unwrap();
    assert_eq!(together.seen.lock().unwrap().replaced, [0]);
    // Each needs a connection, as neither gets an answer before both are there.
    let both = futures_util::future::join(get(&client, &url), get(&client, &url));
    let answer = async {
        arrived.acquire_many(3).await.unwrap().forget();
        answers.add_permits(2);
    };
    let all = async { tokio::join!(both, answer) };
    let ((one, other), ()) = tokio::time::timeout(limit, all).await.unwrap();
    one.unwrap();
    other.unwrap();
    assert_eq!(accepted.load(Relaxed), 3);
}

/// Over HTTPS, a service may send session tickets before it gets a request.
#[tokio::test(flavor = "multi_thread")]
async fn connections_opened_ahead_have_finished_the_tls_handshake() {
    const CONNECTIONS: usize = 4;
    let (config, trust) = certified();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("https://{}/", listener.local_addr().unwrap());
    let ready = Arc::new((Mutex::new(0), Condvar::new()));
    let (count, config) = (ready.clone(), Arc::new(config));
    thread::spawn(move || {
        for socket in listener.incoming() {
            let (config, count) = (config.clone(), count.clone());
            thread::spawn(move || {
                let mut session = rustls::ServerConnection::new(config).unwrap();
                let mut socket = socket.unwrap();
                while session.is_handshaking() || session.wants_write() {
                    session.complete_io(&mut socket).unwrap();
                }
                *count.0.lock().unwrap() += 1;
                count.1.notify_all();
                let mut connection = rustls::StreamOwned::new(session, socket);
                while request(&mut connection).is_some() {
                    // The first is not answered before all are ready.
                    let missing = |ready: &mut usize| *ready < CONNECTIONS;
                    let (ready, limit) = (count.0.lock().unwrap(), Duration::from_secs(20));
                    drop(count.1.wait_timeout_while(ready, limit, missing));
                    let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
                    connection.write_all(answer).unwrap();
                }
            });
        }
    });
    let ahead = ahead(ANY);
    let client = http_client_for(ahead.clone(), Some(trust), false);
    ahead.expect(CONNECTIONS);
    get(&client, &url).await.unwrap();
    assert_eq!(*ready.0.lock().unwrap(), CONNECTIONS);
    let others = (0..CONNECTIONS).map(|_| get(&client, &url));
    let others = futures_util::future::join_all(others).await;
    assert!(others.into_iter().all(|other| other.is_ok()));
    // The first connection may still be on its way back when the others start.
    assert!(*ready.0.lock().unwrap() <= CONNECTIONS + 1);
}

#[test]
fn tiny_uploads_can_share_half_the_connections_and_keep_the_first_few() {
    for (count, half) in [(FEW, 0), (FEW + 1, 1), (255, 127), (256, 128)] {
        let together = Together::new(
            count,
            GoOn {
                share: true,
                ..SURE
            },
            Duration::from_millis(100),
        );
        let mut share = 0;
        for i in 0..count {
            share += usize::from(Turn(together.clone(), i).shares());
            // However many get a port, as large a part of them shares.
            let even = half * (i + 1).saturating_sub(FEW) / (count - FEW).max(1);
            assert_eq!(share, even, "{i} of {count}");
        }
        assert_eq!(share, half);
    }
}

/// A check may need HTTP/1.1 at the same time that the small uploads
/// want HTTP/2. If the service only speaks HTTP/1.1, all are usable there.
#[tokio::test]
async fn small_uploads_reuse_the_connections_that_negotiated_http2() {
    const COUNT: usize = FEW + 4;
    for (supports_h2, fast) in [(true, true), (false, true), (true, false)] {
        let (mut config, trust) = certified();
        if !supports_h2 {
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
        }
        let tls = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = format!("https://{}/", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let ahead = ahead(ANY);
        let _client = http_client_for(ahead.clone(), Some(trust.clone()), false);
        ahead.expect_tiny(COUNT);
        ahead.asked(&to);
        ahead.connected(&to, Duration::from_secs(1));
        let group = ahead.state.lock().unwrap().together.clone().unwrap();
        group.seen.lock().unwrap().fast = Some(fast);
        if fast {
            group.go.iter().for_each(Notify::notify_one);
        }
        let accept = async {
            let mut handshakes = Vec::new();
            for _ in 0..COUNT {
                handshakes.push(tls.accept(listener.accept().await.unwrap().0));
            }
            futures_util::future::try_join_all(handshakes)
                .await
                .unwrap()
        };
        if !fast {
            // These ordinary requests have to wake the last few handshakes.
            // All must use the existing connections, including those that
            // would have offered HTTP/2 on a fast path.
            use super::super::{Connect, Service as _};
            let mut connector = Connect::new(ahead.clone(), Some(trust), false);
            let checks =
                futures_util::future::try_join_all((0..COUNT).map(|_| connector.call(to.clone())));
            let check = async {
                let (peers, streams) = tokio::join!(accept, checks);
                assert!(streams.unwrap().iter().all(|stream| !uses_http2(stream)));
                assert!(peers
                    .iter()
                    .all(|peer| peer.get_ref().1.alpn_protocol() == Some(b"http/1.1")));
                assert_eq!(unused(&ahead), 0);
            };
            tokio::time::timeout(Duration::from_secs(10), check)
                .await
                .unwrap();
            continue;
        }
        let peers = tokio::time::timeout(Duration::from_secs(10), accept)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while group.seen.lock().unwrap().ready.iter().any(Option::is_none) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let mut sharing = Vec::new();
        for mut peer in peers {
            if peer.get_ref().1.alpn_protocol() == Some(b"h2") {
                // Require the preface and acknowledgement before the
                // client can claim any connections.
                let setup = async {
                    peer.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();
                    let mut preface = [0; 24];
                    peer.read_exact(&mut preface).await.unwrap();
                    assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
                    loop {
                        let mut header = [0; 9];
                        peer.read_exact(&mut header).await.unwrap();
                        if header == [0, 0, 0, 4, 1, 0, 0, 0, 0] {
                            break;
                        }
                        let length = u32::from_be_bytes([0, header[0], header[1], header[2]]);
                        peer.read_exact(&mut vec![0; length as usize])
                            .await
                            .unwrap();
                    }
                };
                tokio::time::timeout(Duration::from_secs(5), setup)
                    .await
                    .unwrap();
                sharing.push(peer);
            }
        }
        assert!(ahead
            .shared(&http::Uri::from_static("https://elsewhere/"))
            .is_none());
        let shared = if supports_h2 { COUNT - FEW } else { 0 };
        assert_eq!(sharing.len(), shared);
        for _ in shared..COUNT {
            assert!(matches!(
                ahead.take(&to, THERE, false).unwrap().await,
                Some(Ready::Single(_))
            ));
        }
        assert!(ahead.take(&to, 0, false).is_none());
        let connect = super::super::Connect::new(ahead.clone(), Some(trust), false);
        let pools = super::super::multiplex::Pools::new(connect);
        for _ in 0..shared {
            let (ready, setup) = pools.open(to.clone()).await.unwrap();
            assert!(matches!(ready, Ready::Shared(_)));
            assert!(!setup.is_zero());
        }
        assert_eq!(unused(&ahead), 0);
    }
}

/// Counts the connections that `ahead` opens and has not given up. They never get ready.
fn counted(ahead: &Ahead) -> Arc<()> {
    let count = Arc::new(());
    let one = count.clone();
    ahead.opens_with(move |_, _| {
        let one = one.clone();
        Box::pin(async move {
            let _one = one;
            std::future::pending().await
        })
    });
    count
}
/// How many there are.
fn count(connections: &Arc<()>) -> usize {
    Arc::strong_count(connections) - 2
}

/// A listing may choose HTTP/1.1 just before the other TLS handshakes
/// finish. Ordinary requests can then claim even the connections that offered HTTP/2.
#[tokio::test(start_paused = true)]
async fn http1_can_use_pending_handshakes_after_negotiation() {
    let to = http::Uri::from_static("https://storage.example/");
    let other = http::Uri::from_static("https://storage.example:8443/");
    let ahead = ahead(ANY);
    let _open = counted(&ahead);
    ahead.expect_tiny(FEW + 4);
    ahead.asked(&to);
    ahead.connected(&to, FAR);
    for _ in 0..FEW {
        assert!(ahead.take(&to, 0, false).is_some());
    }
    ahead.http1(&other);
    assert!(ahead.take(&to, 0, false).is_none());
    ahead.http1(&to);
    for _ in 0..4 {
        assert!(ahead.take(&to, 0, false).is_some());
    }
    assert_eq!(unused(&ahead), 0);
}

/// While a copy lists its source, its other requests leave the first few connections to that.
#[tokio::test(start_paused = true)]
async fn pages_of_a_listing_keep_the_first_few_connections() {
    let to = http::Uri::from_static("https://storage.example/");
    let ahead = ahead(ANY);
    let _open = counted(&ahead);
    ahead.may_expect(2 * PAGES);
    let pages = ahead.keep_for_pages(31);
    ahead.asked(&to);
    ahead.connected(&to, FAR);
    tokio::task::yield_now().await;
    let take = |page| ahead.take(&to, 0, page).is_some();
    assert!(take(true));
    assert_eq!((0..9).filter(|_| take(false)).count(), PAGES);
    assert!(take(true));
    assert_eq!(unused(&ahead), PAGES - 2);
    // Nothing more is to be listed.
    drop(pages);
    assert_eq!((0..9).filter(|_| take(false)).count(), PAGES - 2);
    // It keeps no more than it can use, or than half.
    for (wanted, most, kept) in [(16, 31, 8), (16, 2, 2), (6, 31, 3), (1, 31, 0)] {
        ahead.may_expect(wanted);
        let _pages = ahead.keep_for_pages(most);
        assert_eq!(ahead.state.lock().unwrap().for_pages, Some(kept));
    }
}

/// Later connections may have waited for others that were opened at the same time.
#[tokio::test(start_paused = true)]
async fn the_first_connection_tells_how_far_away_the_service_is() {
    let uri: http::Uri = "https://storage.example/".parse().unwrap();
    let elsewhere: http::Uri = "https://storage.example:8443/".parse().unwrap();
    let near = FAR - Duration::from_nanos(1);
    for (first, then, connections) in [(near, FAR, 0), (FAR, near, 5)] {
        let ahead = Arc::new(Ahead::default());
        let open = counted(&ahead);
        ahead.expect(4);
        ahead.asked(&uri);
        assert!(ahead.take(&uri, 0, false).is_none());
        ahead.connected(&elsewhere, FAR);
        assert_eq!(count(&open), 0);
        ahead.connected(&uri, first);
        ahead.connected(&uri, then);
        assert_eq!(ahead.round(), Some(first));
        ahead.expect(6);
        ahead.asked(&uri);
        assert_eq!((count(&open), unused(&ahead)), (connections, connections));
    }
}

/// The name of a service can take a while to look up, however near the service is.
#[tokio::test]
async fn looking_up_a_name_does_not_count() {
    const TOOK: Duration = Duration::from_secs(1);
    #[derive(Debug)]
    struct Slow;
    impl ResolveDns for Slow {
        fn resolve_dns<'a>(&'a self, _: &'a str) -> DnsFuture<'a> {
            DnsFuture::new(async {
                tokio::time::sleep(TOOK).await;
                Ok(vec![[127, 0, 0, 1].into()])
            })
        }
    }
    let (service, ahead) = (Service::start().await, ahead(ANY));
    let url = service.url.replace("127.0.0.1", "storage.example");
    let uri: http::Uri = url.parse().unwrap();
    ahead.asked(&uri);
    let mut tcp = Tcp {
        names: CoalescingDns::new(SharedDnsResolver::new(Slow)),
        short_of_memory: false,
        ahead: Arc::downgrade(&ahead),
        ports: Arc::default(),
        beside: false,
        patience: None,
        turn: None,
        end: Arc::default(),
    };
    tower_service::Service::call(&mut tcp, uri).await.unwrap();
    assert!(ahead.state.lock().unwrap().round.unwrap() < TOOK);
}

/// Nothing may need them after all, and the service closes them sooner or later.
#[tokio::test(start_paused = true)]
async fn unused_connections_close_after_a_while() {
    let uri: http::Uri = "https://storage.example/".parse().unwrap();
    let ahead = Arc::new(Ahead::default());
    let open = counted(&ahead);
    ahead.expect(4);
    ahead.asked(&uri);
    ahead.connected(&uri, FAR);
    // Two more are opened later, and kept for as long.
    tokio::time::sleep(KEPT / 2).await;
    ahead.expect(6);
    ahead.asked(&uri);
    tokio::time::sleep(KEPT / 2 - Duration::from_millis(1)).await;
    assert_eq!((count(&open), unused(&ahead)), (6, 6));
    tokio::time::sleep(Duration::from_millis(2)).await;
    assert_eq!((count(&open), unused(&ahead)), (2, 2));
    tokio::time::sleep(KEPT / 2).await;
    assert_eq!((count(&open), unused(&ahead)), (0, 0));
    // No others take their place.
    ahead.asked(&uri);
    assert_eq!(unused(&ahead), 0);
    assert!(ahead.take(&uri, 0, false).is_none());
}

/// On a slow path, the handshakes of all connections would hold up the answers that the
/// copy waits for.
#[tokio::test(start_paused = true)]
async fn few_connections_go_on_to_tls_on_a_slow_path() {
    let uri: http::Uri = "https://storage.example/".parse().unwrap();
    // The clock counts milliseconds, which must not matter.
    let round = Duration::from_secs(10_000);
    for all in [255, 252, 128, 40] {
        // That many handshakes fit into two round trips if each connection comes so soon
        // after the one before.
        let fits = 2 * round / (all * HANDSHAKE);
        for (each, varies, late, fast) in [
            (fits - fits / 10, 0, 0, true),
            (fits - fits / 10, 0, 2, true),
            (fits + fits / 10, 0, 0, false),
            (fits + fits / 10, 0, 2, false),
            (Duration::ZERO, 100, 2, true),
            (20 * fits, 100, 2, false),
        ] {
            let kept = 10 * round;
            let usual = Ahead::default();
            let ahead = Arc::new(Ahead { kept, ..usual });
            let gone_on = Arc::new(Mutex::new(Vec::new()));
            let (opened, went) = (AtomicUsize::new(0), gone_on.clone());
            let started = Arc::new(AtomicUsize::new(0));
            ahead.opens_with(move |_, turn| {
                let place = opened.fetch_add(1, Relaxed) as u32;
                let (went, started) = (went.clone(), started.clone());
                Box::pin(async move {
                    // They are not started in the order in which they were made.
                    tokio::time::sleep(Duration::from_millis((place * 71 % all).into())).await;
                    turn.starts();
                    let order = started.fetch_add(1, Relaxed) as u32;
                    // Some take longer than others, and the first ones may take even longer.
                    let varies = order * 7 % 10 * varies * fits;
                    let last = if place < late {
                        2 * round
                    } else {
                        Duration::ZERO
                    };
                    tokio::time::sleep(round + order * each + varies + last).await;
                    turn.comes().await;
                    went.lock().unwrap().push(place);
                    std::future::pending().await
                })
            });
            ahead.expect(all as usize + 1);
            ahead.asked(&uri);
            assert!(ahead.take(&uri, 0, false).is_none());
            ahead.connected(&uri, round);
            tokio::time::sleep(kept / 2).await;
            let went_on = || {
                let mut places = gone_on.lock().unwrap().clone();
                places.sort_unstable();
                places
            };
            let go_on = if fast { all } else { FEW as u32 };
            assert_eq!(
                went_on(),
                Vec::from_iter(0..go_on),
                "{all} {each:?} {varies}"
            );
            // That tells what a handshake takes of the path.
            let (path, takes) = (ahead.cost().unwrap().path, HANDSHAKE * each);
            let about = (path / takes.as_secs_f64() - 1.0).abs() < 0.1;
            assert!(about || varies > 0, "{all} {each:?} {path}");
            // Each of the others goes on when a request takes it.
            let taken: Vec<_> = (0..FEW + 2)
                .map(|_| ahead.take(&uri, 0, false).unwrap())
                .collect();
            tokio::time::sleep(Duration::from_millis(1)).await;
            assert_eq!(went_on(), Vec::from_iter(0..go_on.max(taken.len() as u32)));
        }
    }
}

/// If they may turn out not to be needed, none goes on unless all handshakes fit into one round
/// trip.
#[tokio::test(start_paused = true)]
async fn none_goes_on_to_tls_on_a_slow_path_if_it_may_not_be_needed() {
    let uri: http::Uri = "https://storage.example/".parse().unwrap();
    let (all, round) = (15, Duration::from_secs(10_000));
    let fits = round / (all * HANDSHAKE);
    for (each, go_on) in [(fits - fits / 10, all), (fits + fits / 10, 0)] {
        let (usual, kept) = (Ahead::default(), 10 * round);
        let ahead = Arc::new(Ahead { kept, ..usual });
        let (opened, gone_on) = (AtomicUsize::new(0), Arc::new(AtomicUsize::new(0)));
        let went_on = gone_on.clone();
        ahead.opens_with(move |_, turn| {
            let place = opened.fetch_add(1, Relaxed) as u32;
            let gone_on = gone_on.clone();
            Box::pin(async move {
                turn.starts();
                tokio::time::sleep(round + place * each).await;
                turn.comes().await;
                gone_on.fetch_add(1, Relaxed);
                std::future::pending().await
            })
        });
        ahead.may_expect(all as usize + 1);
        ahead.asked(&uri);
        assert!(ahead.take(&uri, 0, false).is_none());
        ahead.connected(&uri, round);
        tokio::time::sleep(kept / 2).await;
        assert_eq!(went_on.load(Relaxed), go_on as usize, "{each:?}");
        // Each of them goes on when a request takes it.
        let taken: Vec<_> = (0..3)
            .map(|_| ahead.take(&uri, 0, false).unwrap())
            .collect();
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(went_on.load(Relaxed), taken.len().max(go_on as usize));
    }
}

/// What a connection costs shows from how much later those were ready that were opened
/// later, once most of them are. How long each took does not matter, nor do a few that
/// were lost.
#[tokio::test(start_paused = true)]
async fn connections_opened_ahead_tell_what_one_costs() {
    let ahead = Ahead::default();
    let (few, millis) = (FEW as u32, Duration::from_millis);
    ahead.opened(few - 1, millis(30), millis(6));
    assert_eq!(ahead.tells(), None);
    ahead.opened(few, millis(30), millis(6));
    ahead.state.lock().unwrap().to = Some(http::Uri::from_static("http://storage.example/"));
    assert_eq!(ahead.tells(), None);
    ahead.opened(few, millis(30), millis(6));
    assert_eq!(ahead.tells(), Some(millis(30)));
    let cost = || {
        let Cost { path, all, .. } = ahead.cost()?;
        let millis = |seconds: f64| (seconds * 1e9).round() / 1e6;
        Some((millis(path), all.map(millis)))
    };
    assert_eq!(cost(), Some((6.0, Some(6.0))));
    // It is not known yet whether the others go on to TLS at once.
    let undecided = ahead.state.lock().unwrap().together.clone().unwrap();
    undecided.seen.lock().unwrap().fast = None;
    assert_eq!(cost(), None);
    let micros = |some: std::ops::Range<u32>, each| {
        let start = Instant::now();
        let ready = some.map(|i| {
            // The first ones waited as long as the last ones.
            let varies = Duration::from_millis(u64::from(i % 10) * 7);
            (i % 25 != 24).then(|| start + varies + i * Duration::from_micros(each))
        });
        ready.collect::<Vec<_>>()
    };
    for each in [0, 20, 100, 1000] {
        ahead.ready(micros(0..200, each), millis(30), millis(1), true);
        let cost = cost().unwrap().1.unwrap() * 1e3;
        assert!((cost - each as f64).abs() < 15.0, "{each} {cost}");
    }
    // Less than half of the later ones are ready.
    let mut some = micros(0..200, 100);
    some[149..].fill(None);
    ahead.ready(some, millis(30), millis(1), true);
    assert_eq!(cost(), Some((60.0, None)));
    // On a slow path, only the first few go on to TLS at once.
    let start = Instant::now();
    let few = (0..few).map(|i| Some(start + i * millis(2)));
    let waiting = few.chain(std::iter::repeat_n(None, 200));
    ahead.ready(waiting.collect(), millis(30), millis(1), false);
    assert_eq!(cost(), Some((60.0, Some(2.0))));
    // They need not go on in the order in which they were made.
    let together = ahead.state.lock().unwrap().together.clone().unwrap();
    let order = (0..FEW / 2).flat_map(|place| [place, place + FEW / 2]);
    let order = Vec::from_iter(order);
    {
        let seen = &mut *together.seen.lock().unwrap();
        for (nth, place) in order.iter().enumerate() {
            seen.ready[*place] = Some(start + nth as u32 * millis(3));
        }
        seen.went_on = order;
    }
    assert_eq!(cost(), Some((60.0, Some(3.0))));
    // Too few have gone on yet.
    together.seen.lock().unwrap().went_on.truncate(3 * FEW / 4);
    assert_eq!(cost(), Some((60.0, None)));
}

/// On a busy machine, the first connections may be there before others have been started.
#[tokio::test(start_paused = true)]
async fn a_path_is_not_judged_before_all_connections_have_been_started() {
    let together = Together::new(64, SURE, Duration::from_millis(30));
    let turn = |place| Turn(together.clone(), place);
    let fast = || together.seen.lock().unwrap().fast;
    (0..48).for_each(|place| turn(place).starts());
    for place in 0..48 {
        // Those that may not go on to TLS yet wait.
        assert_eq!(turn(place).comes().now_or_never().is_some(), place < FEW);
    }
    assert_eq!(fast(), None);
    (48..64).for_each(|place| turn(place).starts());
    assert!(turn(48).comes().now_or_never().is_some());
    assert_eq!(fast(), Some(true));
}

/// A slow machine may start connections as far apart as a slow path would let them come.
#[tokio::test(start_paused = true)]
async fn a_path_only_holds_up_what_was_started_sooner() {
    let millis = |millis| Duration::from_millis(millis);
    // They are started 10 ms apart, and the path lets one pass each `path` ms.
    for (path, spaced) in [(1, false), (10, false), (14, false), (16, true), (90, true)] {
        let together = Together::new(64, SURE, millis(30));
        for place in 0..64 {
            let turn = Turn(together.clone(), place);
            tokio::spawn(async move {
                let place = place as u64;
                tokio::time::sleep(millis(10 * place)).await;
                turn.starts();
                tokio::time::sleep(millis(30 + path.max(10) * place - 10 * place)).await;
                turn.comes().await;
            });
        }
        tokio::time::sleep(Duration::from_secs(9)).await;
        assert_eq!(together.seen.lock().unwrap().spaced, spaced, "{path}");
    }
}

/// Connections that fail, as when there are not enough local ports, do not keep the others
/// from telling how fast the path is and what one of them costs, whenever they fail.
#[tokio::test(start_paused = true)]
async fn connections_that_fail_do_not_count() {
    const ROUND: Duration = Duration::from_millis(50);
    const EACH: Duration = Duration::from_micros(10);
    for (failed, first) in [(0, true), (70, true), (70, false), (99, true), (100, true)] {
        let together = Together::new(100, SURE, ROUND);
        (0..100).for_each(|place| Turn(together.clone(), place).starts());
        let fail = || (100 - failed..100).for_each(|place| together.fails(place));
        if first {
            fail();
        }
        tokio::time::advance(ROUND).await;
        for place in 0..100 - failed {
            together.comes(place);
            tokio::time::advance(EACH).await;
        }
        if !first {
            fail();
        }
        let seen = together.seen.lock().unwrap();
        // One alone tells nothing.
        let tells = failed < 99;
        assert_eq!(seen.fast, tells.then_some(true), "{failed} {first}");
        let each = EACH * 9 / 10..EACH * 11 / 10;
        assert_eq!(each.contains(&seen.each), tells, "{:?}", seen.each);
        assert_eq!(seen.left, 100 - failed);
    }
}

/// The network can send connections to one address to places at different distances. Those that go
/// a longer way come later, but that is not what they cost.
#[test]
fn a_longer_way_is_not_a_cost() {
    // When 32 connections to one service were there, in milliseconds, and how long each took from
    // then on for TLS. It is as far as 4, 20 or 28 ms away.
    const NEAR: [(u32, u32); 18] = [
        (4, 12),
        (4, 9),
        (5, 15),
        (5, 12),
        (5, 16),
        (5, 14),
        (5, 12),
        (5, 11),
        (5, 15),
        (5, 14),
        (5, 12),
        (5, 14),
        (5, 13),
        (5, 12),
        (6, 14),
        (6, 12),
        (6, 15),
        (6, 11),
    ];
    const FAR: [(u32, u32); 14] = [
        (19, 23),
        (20, 27),
        (20, 26),
        (20, 26),
        (20, 27),
        (20, 26),
        (20, 24),
        (20, 28),
        (20, 26),
        (20, 28),
        (21, 25),
        (28, 31),
        (28, 35),
        (28, 33),
    ];
    let millis = |time: u32| Duration::from_millis(time.into());
    // What each seems to cost, in microseconds, if they were there and ready at these times.
    let cost_without = |replaced: &[usize], times: &[(Duration, Duration)]| {
        let start = Instant::now();
        let ahead = Ahead::default();
        let ready = times
            .iter()
            .map(|(_, ready)| Some(start + *ready))
            .collect();
        ahead.ready(ready, millis(4), Duration::ZERO, true);
        let together = ahead.state.lock().unwrap().together.clone().unwrap();
        {
            let seen = &mut *together.seen.lock().unwrap();
            seen.there = times
                .iter()
                .map(|(there, _)| Some(start + *there))
                .collect();
            seen.started = (0..times.len()).map(|place| (place, start)).collect();
            seen.replaced = replaced.to_vec();
        }
        ahead.cost().unwrap().all.unwrap() * 1e6
    };
    let cost = |times: &[(Duration, Duration)]| cost_without(&[], times);
    let times = NEAR.into_iter().chain(FAR);
    let times: Vec<_> = times
        .map(|(there, tls)| (millis(there), millis(there + tls)))
        .collect();
    assert!(cost(&times) < 300.0, "{}", cost(&times));
    // One that took the place of another is left out, whenever it was there and ready.
    let (at, replaced) = ([5, 20, 21, 22], |odd: u32| {
        let mut times = times.clone();
        for (place, time) in [(5, 9), (20, 1), (21, 30), (22, 700)] {
            times.insert(place, (millis(time * odd), millis(time * odd + 3)));
        }
        times
    });
    for odd in [1, 7] {
        assert_eq!(cost_without(&at, &replaced(odd)), cost(&times), "{odd}");
    }
    // If it is not known how far away they are, they seem to cost what the later half took longer.
    let (ahead, start) = (Ahead::default(), Instant::now());
    let ready = times.iter().map(|(_, ready)| Some(start + *ready));
    ahead.ready(ready.collect(), millis(4), Duration::ZERO, true);
    let unknown = ahead.cost().unwrap().all.unwrap() * 1e6;
    assert!((1500.0..2000.0).contains(&unknown), "{unknown}");
    // A slow path or service lets one through after another.
    for each in [500, 1000, 3000, 7000, 20_000] {
        let mut times = times.clone();
        times.sort_by_key(|(_, ready)| *ready);
        let mut free = Duration::ZERO;
        for (_, ready) in &mut times {
            free = free.max(*ready) + Duration::from_micros(each);
            *ready = free;
        }
        times.sort_by_key(|(there, _)| *there);
        let times = cost(&times) / each as f64;
        assert!((0.9..1.5).contains(&times), "{each} {times}");
    }
    // If such a path loses the ends of some handshakes, they come again at the same time. That does
    // not mean that it is fast.
    let times = (0..32).map(|i| match i % 3 {
        2 => (millis(28), millis(300)),
        _ => (millis(28), millis(64 + 2 * i)),
    });
    let cost = cost(&times.collect::<Vec<_>>());
    assert!((1500.0..3000.0).contains(&cost), "{cost}");
}

/// On a slow path, only the first few go on to TLS by themselves. So those of them that fail
/// do not keep the others from telling what one costs, unless too few are left for that.
#[tokio::test(start_paused = true)]
async fn first_connections_that_fail_do_not_hide_the_cost() {
    const ROUND: Duration = Duration::from_millis(50);
    for (failed, enough) in [(0..8, true), (FEW - 1..100, false)] {
        let together = Together::new(100, SURE, ROUND);
        (0..100).for_each(|place| Turn(together.clone(), place).starts());
        failed.clone().for_each(|place| together.fails(place));
        let ahead = Ahead::default();
        ahead.state.lock().unwrap().together = Some(together.clone());
        tokio::time::advance(ROUND).await;
        for place in (0..100).filter(|place| !failed.contains(place)) {
            together.comes(place);
            tokio::time::advance(Duration::from_micros(100)).await;
        }
        assert_eq!(together.seen.lock().unwrap().fast, Some(false));
        let cost = || ahead.cost().map(|cost| cost.all);
        assert_eq!(cost(), enough.then_some(None));
        for place in (0..FEW).filter(|place| !failed.contains(place)) {
            tokio::time::advance(Duration::from_millis(1)).await;
            let seen = &mut *together.seen.lock().unwrap();
            seen.went_on.push(place);
            seen.ready[place] = Some(Instant::now());
        }
        let near = |all: f64| (all - 0.001).abs() < 1e-4;
        assert_eq!(
            cost().map(|all| all.is_some_and(near)),
            enough.then_some(true)
        );
    }
}
