use super::super::{
    super::super::dns::CoalescingDns,
    http_client_for,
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
    let turn = Turn(Together::new(1, ANY), 0);
    for one in [failed, stalled] {
        let unused = &mut ahead.state.lock().unwrap().unused;
        unused.push_back((Instant::now(), Opening(one, turn.clone())));
    }
    let others = futures_util::future::join_all((0..4).map(|_| get(&client, &service.url)));
    let (others, ()) = tokio::join!(others, service.answer(4, 7));
    assert!(others.into_iter().all(|other| other.is_ok()));
    assert_eq!(unused(&ahead), 0);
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
        assert!(ahead.take(&uri).is_none());
        ahead.connected(&elsewhere, FAR);
        assert_eq!(count(&open), 0);
        ahead.connected(&uri, first);
        ahead.connected(&uri, then);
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
        turn: None,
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
    assert!(ahead.take(&uri).is_none());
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
            assert!(ahead.take(&uri).is_none());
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
            // Each of the others goes on when a request takes it.
            let taken: Vec<_> = (0..FEW + 2).map(|_| ahead.take(&uri).unwrap()).collect();
            tokio::time::sleep(Duration::from_millis(1)).await;
            assert_eq!(went_on(), Vec::from_iter(0..go_on.max(taken.len() as u32)));
        }
    }
}

/// On a busy machine, the first connections may be there before others have been started.
#[tokio::test(start_paused = true)]
async fn a_path_is_not_judged_before_all_connections_have_been_started() {
    let together = Together::new(64, Duration::from_millis(30));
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
