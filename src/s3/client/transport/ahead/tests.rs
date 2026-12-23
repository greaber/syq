use super::super::{http_client, tests::get};
use super::*;
use std::sync::{
    atomic::{AtomicUsize, Ordering::Relaxed},
    Arc,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
};

/// A service that answers as many requests as it is told to, and the connections it
/// has.
struct Service {
    url: String,
    connections: Arc<AtomicUsize>,
    answers: Arc<Semaphore>,
}
impl Service {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let service = Self {
            url: format!("http://{}/", listener.local_addr().unwrap()),
            connections: Default::default(),
            answers: Arc::new(Semaphore::new(0)),
        };
        let (connections, answers) = (service.connections.clone(), service.answers.clone());
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                connections.fetch_add(1, Relaxed);
                tokio::spawn(Self::serve(socket, answers.clone()));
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
    /// Wait until it has as many `connections`, which none may follow.
    async fn has(&self, connections: usize) {
        while self.connections.load(Relaxed) < connections {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(self.connections.load(Relaxed), connections);
    }
}
fn unused(ahead: &Ahead) -> usize {
    ahead.0.lock().unwrap().unused.len()
}

/// While the first request waits for its answer, connections are opened for those that
/// will follow, but only if the service is far away.
#[tokio::test]
async fn requests_take_connections_that_were_opened_ahead() {
    for far in [true, false] {
        let service = Service::start().await;
        let ahead = Arc::new(Ahead::default());
        let client = http_client(ahead.clone());
        ahead.expect(4);
        let first = get(&client, &service.url);
        let asked = async {
            service.has(1).await;
            if far {
                ahead.connected(FAR);
                service.has(4).await;
                ahead.expect(6);
                service.has(6).await;
            }
            service.answers.add_permits(1);
        };
        tokio::join!(first, asked).0.unwrap();

        let others = futures_util::future::join_all((0..6).map(|_| get(&client, &service.url)));
        let asked = async {
            service.has(6).await;
            service.answers.add_permits(6);
        };
        for other in tokio::join!(others, asked).0 {
            other.unwrap();
        }
        assert_eq!(unused(&ahead), 0, "{far}");
    }
}

/// The service may have closed a connection that waited long, and one may have failed to
/// open. The request opens its own then.
#[tokio::test]
async fn connections_that_are_of_no_use_are_not_taken() {
    let service = Service::start().await;
    let ahead = Arc::new(Ahead::default());
    let client = http_client(ahead.clone());
    let answered = || async {
        service.answers.add_permits(1);
        get(&client, &service.url).await.unwrap();
    };
    answered().await;
    ahead.connected(FAR);
    ahead.expect(3);
    service.has(3).await;
    for (since, _) in &mut ahead.0.lock().unwrap().unused {
        *since -= KEPT;
    }
    let uri: http::Uri = service.url.parse().unwrap();
    let open = || unreachable!("there was a first request");
    assert!(ahead.take(&uri, open).is_none());
    assert_eq!(unused(&ahead), 0);

    let failed = tokio::spawn(async { Err::<Stream, BoxError>("no connection".into()) });
    ahead
        .0
        .lock()
        .unwrap()
        .unused
        .push_back((Instant::now(), failed));
    // One of the two takes the first request's connection.
    service.answers.add_permits(2);
    let (one, other) = tokio::join!(get(&client, &service.url), get(&client, &service.url));
    assert!(one.is_ok() && other.is_ok());
    assert_eq!(service.connections.load(Relaxed), 4);

    // Another place needs other connections.
    ahead.expect(6);
    let elsewhere: http::Uri = "http://192.0.2.1/".parse().unwrap();
    let there = ahead.take(&elsewhere, || unreachable!("there was a first request"));
    assert!(there.is_none());
}
