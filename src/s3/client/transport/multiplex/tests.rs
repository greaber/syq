use super::*;
use crate::s3::client::transport::{
    tests::{certified, get},
    with_trust,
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

/// A peer that identifies the connection in its response headers and
/// holds every body open until the test lets it finish.
struct Peer {
    client: SharedHttpClient,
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
                    let stream = tls.accept(socket).await.unwrap();
                    assert_eq!(stream.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
                    let mut connection = h2::server::Builder::new()
                        .max_concurrent_streams(streams)
                        .handshake(stream)
                        .await
                        .unwrap();
                    while let Some(Ok((request, mut respond))) = connection.accept().await {
                        assert_eq!(
                            request.uri().path_and_query().unwrap(),
                            "/bucket/one%20two?versionId=x"
                        );
                        let answers = answers.clone();
                        tokio::spawn(async move {
                            let mut body = request.into_body();
                            let mut data = Vec::new();
                            while let Some(frame) = body.data().await {
                                data.extend_from_slice(&frame.unwrap());
                            }
                            let response = http::Response::builder()
                                .header("socket", id)
                                .body(())
                                .unwrap();
                            let mut send = respond.send_response(response, false).unwrap();
                            if let Ok(permit) = answers.acquire().await {
                                permit.forget();
                                let _ = send.send_data(Bytes::from(data), true);
                            }
                        });
                    }
                });
            }
        });
        Self {
            client: with_trust(trust),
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
            object_get(4096, get(&self.client, &self.url)),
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
                GET_SIZE.sync_scope(4096, || {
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
        // Cancel one without reading it. The next request fits without
        // opening another connection. Its siblings must all finish.
        let sockets: Vec<_> = used.keys().map(|s| s.to_string()).collect();
        drop(responses.pop());
        let again = peer.get().await;
        assert!(sockets.contains(&again.headers().get("socket").unwrap().to_string()));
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
        let future = peer
            .connector()
            .call(HttpRequest::try_from(request).unwrap());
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
fn only_known_tiny_objects_with_compatible_headers_can_share() {
    let get = |url| Request::get(url).body(SdkBody::empty()).unwrap();
    let url = "https://example.test/a";
    assert!(!eligible(&get(url)));
    assert!(!GET_SIZE.sync_scope(SMALL + 1, || eligible(&get(url))));
    GET_SIZE.sync_scope(SMALL, || {
        assert!(eligible(&get(url)));
        assert!(!eligible(&get("http://example.test/a")));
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
    assert!(!eligible(&put(SMALL + 1)));
    let mut copy = put(0);
    copy.headers_mut()
        .insert("x-amz-copy-source", "/source/a".parse().unwrap());
    assert!(!eligible(&copy));
}

#[tokio::test]
async fn first_listing_hands_an_http1_connection_back_for_reuse() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    for alpn in [vec![b"http/1.1".to_vec()], vec![]] {
        let (mut config, trust) = certified();
        config.alpn_protocols = alpn;
        let client = with_trust(trust);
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
            object_get(4096, get(&client, &format!("{base}/file")))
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
    for _ in 0..3 {
        tokio::time::advance(IDLE).await;
        tokio::task::yield_now().await;
    }
    tokio::time::resume();
    let socket = response.headers().get("socket").unwrap().to_string();
    drop(response);
    let response = peer.get().await;
    assert_eq!(response.headers().get("socket"), Some(socket.as_str()));
    drop(response);
    tokio::time::pause();
    for _ in 0..3 {
        tokio::time::advance(IDLE).await;
        tokio::task::yield_now().await;
    }
    tokio::time::resume();
    let response = peer.start_sharing().await;
    assert_ne!(response.headers().get("socket"), Some(socket.as_str()));
}
