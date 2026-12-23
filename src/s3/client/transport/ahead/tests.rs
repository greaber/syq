use super::super::{super::super::dns::CoalescingDns, http_client, tests::get, Tcp};
use super::*;
use aws_smithy_runtime_api::client::dns::{DnsFuture, ResolveDns, SharedDnsResolver};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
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
    let state = Mutex::default();
    Arc::new(Ahead { far, state })
}
const ANY: Duration = Duration::ZERO;

/// While the first request waits for its answer, connections are opened for those that
/// will follow, but only if the service is far away.
#[tokio::test]
async fn requests_take_connections_that_were_opened_ahead() {
    for (far, connections) in [(ANY, 4), (Duration::MAX, 1)] {
        let (service, ahead) = (Service::start().await, ahead(far));
        let client = http_client(ahead.clone());
        ahead.expect(4);
        let first = get(&client, &service.url);
        let (first, ()) = tokio::join!(first, service.answer(1, connections));
        first.unwrap();
        assert_eq!(ahead.unused(), connections - 1);

        // There turn out to be more.
        ahead.expect(6);
        let others = futures_util::future::join_all((0..6).map(|_| get(&client, &service.url)));
        let (others, ()) = tokio::join!(others, service.answer(6, 6));
        assert!(others.into_iter().all(|other| other.is_ok()));
        assert_eq!(ahead.unused(), 0);
    }
}

/// A bucket may be in another region than expected, which has an address of its own.
#[tokio::test]
async fn connections_lead_to_where_the_last_request_went() {
    let (service, other) = (Service::start().await, Service::start().await);
    let ahead = ahead(ANY);
    let client = http_client(ahead.clone());
    ahead.expect(3);
    for service in [&service, &other] {
        let first = get(&client, &service.url);
        tokio::join!(first, service.answer(1, 3)).0.unwrap();
        assert_eq!(ahead.unused(), 2);
    }
    // The client keeps the one that is of use.
    Service::settle(&service.open, 1).await;
    Service::settle(&other.open, 3).await;
    drop((client, ahead));
    Service::settle(&service.open, 0).await;
    Service::settle(&other.open, 0).await;
}

/// A request opens its own if the one that was opened ahead failed, or if the service
/// has closed it since.
#[tokio::test]
async fn connections_that_are_of_no_use_are_not_taken() {
    let (service, ahead) = (Service::start().await, ahead(ANY));
    let client = http_client(ahead.clone());
    ahead.expect(3);
    let first = get(&client, &service.url);
    tokio::join!(first, service.answer(1, 3)).0.unwrap();
    service.close.send(()).unwrap();
    Service::settle(&service.open, 0).await;
    let failed = tokio::spawn(async { Err("no connection".into()) });
    let unused = |ahead: &Ahead, one| ahead.state.lock().unwrap().unused.push_back(one);
    unused(&ahead, (Instant::now(), failed));
    let others = futures_util::future::join_all((0..3).map(|_| get(&client, &service.url)));
    let (others, ()) = tokio::join!(others, service.answer(3, 6));
    assert!(others.into_iter().all(|other| other.is_ok()));
    assert_eq!(ahead.unused(), 0);
}

/// The connections that `ahead` opens to `uri` while requests go there. They never get
/// ready.
fn asked(ahead: &Arc<Ahead>, uri: &http::Uri) -> Arc<AtomicUsize> {
    let opened = Arc::new(AtomicUsize::new(0));
    let count = opened.clone();
    ahead.asked(uri, || {
        Box::new(move || {
            count.fetch_add(1, Relaxed);
            Box::pin(std::future::pending())
        })
    });
    opened
}

/// Later connections may have waited for others that were opened at the same time.
#[tokio::test(start_paused = true)]
async fn the_first_connection_tells_how_far_away_the_service_is() {
    let uri: http::Uri = "https://storage.example/".parse().unwrap();
    let elsewhere: http::Uri = "https://storage.example:8443/".parse().unwrap();
    let near = FAR - Duration::from_nanos(1);
    for (first, then, connections) in [(near, FAR, 0), (FAR, near, 5)] {
        let ahead = Arc::new(Ahead::default());
        ahead.expect(4);
        let opened = asked(&ahead, &uri);
        assert!(ahead.take(&uri).is_none());
        ahead.connected(&elsewhere, FAR);
        assert_eq!(opened.load(Relaxed), 0);
        ahead.connected(&uri, first);
        ahead.connected(&uri, then);
        ahead.expect(6);
        asked(&ahead, &uri);
        assert_eq!(
            (opened.load(Relaxed), ahead.unused()),
            (connections, connections)
        );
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
    ahead.expect(1);
    asked(&ahead, &uri);
    let names = CoalescingDns::new(SharedDnsResolver::new(Slow));
    let mut tcp = Tcp::new(names, &ahead);
    tower_service::Service::call(&mut tcp, uri).await.unwrap();
    assert!(ahead.state.lock().unwrap().round.unwrap() < TOOK);
}

/// Nothing may need them after all, and the service closes them sooner or later.
#[tokio::test(start_paused = true)]
async fn unused_connections_close_after_a_while() {
    let uri: http::Uri = "https://storage.example/".parse().unwrap();
    let ahead = Arc::new(Ahead::default());
    ahead.expect(4);
    asked(&ahead, &uri);
    ahead.connected(&uri, FAR);
    assert_eq!(ahead.unused(), 4);
    tokio::time::sleep(KEPT - Duration::from_millis(1)).await;
    assert_eq!(ahead.unused(), 4);
    tokio::time::sleep(Duration::from_millis(2)).await;
    assert_eq!(ahead.unused(), 0);
    // No others take their place.
    asked(&ahead, &uri);
    assert_eq!(ahead.unused(), 0);
    assert!(ahead.take(&uri).is_none());
}
