use super::*;
use crate::s3::tuning::ControlSamples;
use aws_smithy_runtime_api::client::{
    http::{http_client_fn, HttpConnector, HttpConnectorFuture, SharedHttpConnector},
    orchestrator::{HttpRequest, HttpResponse},
};
use aws_smithy_types::body::SdkBody;
use std::sync::Arc;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

#[derive(Debug, Clone)]
struct Responses;
impl HttpConnector for Responses {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let uri = request.uri().to_string();
        let head = request.method() == "HEAD";
        HttpConnectorFuture::new(async move {
            let (status, delay, body) = if uri.contains("list-type=") {
                let page = uri
                    .split(['?', '&'])
                    .find_map(|s| s.strip_prefix("continuation-token=page"))
                    .map_or(0, |s| s.parse::<usize>().unwrap());
                let next = if page < 7 {
                    format!("<IsTruncated>true</IsTruncated><NextContinuationToken>page{}</NextContinuationToken>", page+1)
                } else {
                    "<IsTruncated>false</IsTruncated>".into()
                };
                (200, 15, format!("<ListBucketResult>{next}<Contents><Key>data/{page}</Key><Size>4</Size></Contents></ListBucketResult>"))
            } else if uri.ends_with("/cold") {
                (404, 36, String::new())
            } else if head {
                (
                    uri.rsplit('/').next().unwrap().parse::<u16>().unwrap(),
                    1,
                    String::new(),
                )
            } else {
                (200, 1, "data".into())
            };
            tokio::time::advance(Duration::from_millis(delay)).await;
            let length = body.len().to_string();
            let mut response = HttpResponse::new(status.try_into().unwrap(), SdkBody::from(body));
            response.headers_mut().insert("content-length", length);
            Ok(response)
        })
    }
}

fn client(control: Arc<ControlSamples>) -> Client {
    client_of(control, SharedHttpConnector::new(Responses))
}

fn client_of(control: Arc<ControlSamples>, answers: SharedHttpConnector) -> Client {
    Client::from_conf(
        aws_sdk_s3::config::Builder::new()
            .behavior_version_latest()
            .region(Region::new("us-east-1"))
            .credentials_provider(aws_sdk_s3::config::Credentials::new(
                "test", "test", None, None, "fixture",
            ))
            .retry_config(RetryConfig::disabled())
            .http_client(http_client_fn(move |_, _| answers.clone()))
            .interceptor(ControlLatency::new(control))
            .build(),
    )
}

#[tokio::test(start_paused = true)]
async fn cold_control_response_counts_only_until_a_warm_one_arrives() {
    let control = Arc::<ControlSamples>::default();
    let client = client(control.clone());
    assert!(client
        .head_object()
        .bucket("bucket")
        .key("cold")
        .send()
        .await
        .is_err());
    // With only the first response, as when one listing page plans the
    // copy, that response describes the endpoint.
    assert_eq!(control.fastest(), 36_000_000);
    client
        .list_objects_v2()
        .bucket("bucket")
        .send()
        .await
        .unwrap();
    // 36 ms crosses the 20 and 32 ms tuning thresholds. The 15 ms
    // steady-state sample belongs in the lower concurrency tier, so it
    // replaces the slower first response.
    assert_eq!(control.fastest(), 15_000_000);
}

#[tokio::test(start_paused = true)]
async fn latency_uses_individual_control_responses_and_ignores_errors_and_data() {
    let control = Arc::<ControlSamples>::default();
    let client = client(control.clone());
    assert!(client
        .head_object()
        .bucket("bucket")
        .key("cold")
        .send()
        .await
        .is_err());
    let start = tokio::time::Instant::now();
    assert_eq!(
        list_limited(&client, None, "bucket", "data/", 1, ListOptions::default())
            .await
            .unwrap()
            .into_objects()
            .len(),
        8
    );
    // Pages that follow each other.
    assert_eq!(start.elapsed(), Duration::from_millis(120));
    assert_eq!(control.fastest(), 15_000_000);
    for status in [301, 429, 503] {
        assert!(client
            .head_object()
            .bucket("bucket")
            .key(status.to_string())
            .send()
            .await
            .is_err());
        assert_eq!(control.fastest(), 15_000_000);
    }
    client
        .get_object()
        .bucket("bucket")
        .key("data")
        .send()
        .await
        .unwrap();
    assert_eq!(control.fastest(), 15_000_000);
    assert!(client
        .head_object()
        .bucket("bucket")
        .key("404")
        .send()
        .await
        .is_err());
    assert_eq!(control.fastest(), 1_000_000);
}

/// Answers a HEAD after 30 ms and a listing after 50 ms.
#[derive(Debug, Clone)]
struct Together;
impl HttpConnector for Together {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let head = request.method() == "HEAD";
        HttpConnectorFuture::new(async move {
            tokio::time::sleep(Duration::from_millis(if head { 30 } else { 50 })).await;
            let body = "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>";
            let mut response = HttpResponse::new(200.try_into().unwrap(), SdkBody::from(body));
            let length = if head { 0 } else { body.len() };
            response
                .headers_mut()
                .insert("content-length", length.to_string());
            Ok(response)
        })
    }
}

/// Each of them opens a connection. So the slower one tells nothing that the other
/// does not.
#[tokio::test(start_paused = true)]
async fn the_first_requests_can_go_at_once() {
    let control = Arc::<ControlSamples>::default();
    let client = client_of(control.clone(), SharedHttpConnector::new(Together));
    let head = || client.head_object().bucket("bucket").key("key").send();
    let list = || client.list_objects_v2().bucket("bucket").send();
    let both = async { tokio::join!(head(), list()) };
    let (head, listed) = TOGETHER.scope((), both).await;
    assert!(head.is_ok() && listed.is_ok());
    assert_eq!(control.fastest(), 30_000_000);
    // A later one finds a connection.
    list().await.unwrap();
    assert_eq!(control.fastest(), 50_000_000);
}

/// How long the fake storage service takes to answer, and how long the fake
/// authorizing machine takes to sign. The gap leaves room for a loaded runner.
const STORAGE: Duration = Duration::from_millis(50);
const SIGNING: Duration = Duration::from_millis(2000);

#[derive(Debug, Clone)]
struct Found;
impl HttpConnector for Found {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        assert!(request.uri().contains("X-Amz-Signature="));
        HttpConnectorFuture::new(async {
            tokio::time::sleep(STORAGE).await;
            let mut response = HttpResponse::new(200.try_into().unwrap(), SdkBody::empty());
            response.headers_mut().insert("content-length", "0");
            Ok(response)
        })
    }
}

/// A request signed as it is sent waits for the authorizing machine first.
/// That wait describes the return connection, not the storage service.
#[tokio::test]
async fn latency_leaves_out_the_wait_for_a_signature() {
    use crate::destination::{read_message, write_message};
    use crate::s3::authorization::{http_client, Authorization, Configuration};
    let (socket, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
    let authorizer = std::thread::spawn(move || {
        for key in ["first", "second"] {
            let message: serde_json::Value = read_message(&mut peer).unwrap();
            assert_eq!(message["Sign"][0]["key"], key);
            if key == "second" {
                std::thread::sleep(SIGNING);
            }
            let url = format!("https://storage.example/fixture/{key}?X-Amz-Signature=fake");
            write_message(&mut peer, &serde_json::json!({ "Signed": [url] })).unwrap();
        }
    });
    let expires_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 60;
    let authorization = Arc::new(Authorization::new(
        "fixture".into(),
        Configuration {
            endpoint: "https://storage.example".into(),
            region: "auto".into(),
            expires_at,
            requested_lifetime: 60,
        },
        socket,
    ));
    let control = Arc::<ControlSamples>::default();
    let client = Client::from_conf(
        aws_sdk_s3::config::Builder::new()
            .behavior_version_latest()
            .region(Region::new("auto"))
            .endpoint_url("https://storage.example")
            .force_path_style(true)
            .credentials_provider(aws_sdk_s3::config::Credentials::new(
                "test", "test", None, None, "fixture",
            ))
            .retry_config(RetryConfig::disabled())
            .http_client(http_client(
                http_client_fn(|_, _| SharedHttpConnector::new(Found)),
                authorization,
            ))
            .interceptor(ControlLatency::new(control.clone()))
            .build(),
    );
    let start = tokio::time::Instant::now();
    for key in ["first", "second"] {
        client
            .head_object()
            .bucket("fixture")
            .key(key)
            .send()
            .await
            .unwrap();
    }
    assert!(start.elapsed() >= SIGNING + STORAGE);
    // The storage service's own time stays in the sample.
    let sample = Duration::from_nanos(control.fastest());
    assert!(sample >= STORAGE && sample < SIGNING / 2, "{sample:?}");
    authorizer.join().unwrap();
}

/// The time until a stuck connection is replaced says nothing of how soon the service answers.
/// A copy can ask for HTTP/2 with its first listing, which then goes another way.
#[tokio::test]
async fn a_replaced_connection_does_not_make_the_service_look_far_away() {
    for copies in [false, true] {
        let (mut config, trust) = transport::certified();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tls = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        let ahead = Arc::<transport::Ahead>::default();
        if copies {
            ahead.copying();
        }
        let control = Arc::<ControlSamples>::default();
        let trusting = transport::http_client_for(ahead, Some(trust), false);
        let client = client(control.clone());
        let config = client.config().to_builder();
        let config = config.http_client(trusting).endpoint_url(url);
        let client = Client::from_conf(config.force_path_style(true).build());
        let service = async {
            let _silent = listener.accept().await.unwrap();
            let socket = listener.accept().await.unwrap().0;
            let mut connection = tls.accept(socket).await.unwrap();
            for _ in 0..2 {
                let mut head = [0; 4096];
                assert!(connection.read(&mut head).await.unwrap() > 0);
                let body = "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>";
                let length = body.len();
                let answer = format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n{body}");
                connection.write_all(answer.as_bytes()).await.unwrap();
                connection.flush().await.unwrap();
            }
        };
        let listings = async {
            for known in [false, true] {
                let listing = client.list_objects_v2().bucket("bucket").send();
                listing.await.unwrap();
                assert_eq!(control.fastest() != u64::MAX, known, "{copies}");
            }
        };
        tokio::join!(service, listings);
        assert!(Duration::from_nanos(control.fastest()) < Duration::from_secs(1));
    }
}

/// Also if its pages have connections of their own, as copies go on beside them.
#[tokio::test]
async fn the_first_page_of_a_download_finds_out_whether_reads_can_share_connections() {
    for given in [false, true] {
        let (config, trust) = transport::certified();
        let tls = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let noted = seen.clone();
        let server = tokio::spawn(async move {
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                let (tls, noted) = (tls.clone(), noted.clone());
                tokio::spawn(async move {
                    let Ok(mut stream) = tls.accept(socket).await else {
                        return;
                    };
                    let alpn = stream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
                    let alpn = String::from_utf8(alpn.unwrap_or_default()).unwrap();
                    noted.lock().unwrap().push(alpn.clone());
                    let list = "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>p/a</Key><Size>4</Size></Contents></ListBucketResult>";
                    let answer = |uri: &str| {
                        if uri.contains("list-type") {
                            list
                        } else {
                            "data"
                        }
                    };
                    if alpn == "h2" {
                        let mut h2 = h2::server::handshake(stream).await.unwrap();
                        while let Some(Ok((request, mut respond))) = h2.accept().await {
                            let body = answer(&request.uri().to_string());
                            let head =
                                http::Response::builder().header("content-length", body.len());
                            let mut send = respond
                                .send_response(head.body(()).unwrap(), false)
                                .unwrap();
                            send.send_data(bytes::Bytes::from(body), true).unwrap();
                        }
                        return;
                    }
                    loop {
                        let mut head = [0; 4096];
                        let Ok(read) = stream.read(&mut head).await else {
                            return;
                        };
                        if read == 0 {
                            return;
                        }
                        let body = answer(&String::from_utf8_lossy(&head[..read]));
                        let text = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        );
                        if stream.write_all(text.as_bytes()).await.is_err() {
                            return;
                        }
                        stream.flush().await.unwrap();
                    }
                });
            }
        });
        let ahead = Arc::<transport::Ahead>::default();
        ahead.copying();
        let http = transport::http_client_for(ahead.clone(), Some(trust), false);
        let config = client(Arc::<ControlSamples>::default())
            .config()
            .to_builder();
        let config = config
            .http_client(http)
            .endpoint_url(url)
            .force_path_style(true);
        let client = Client::from_conf(config.build());
        let mut each = |_: &crate::s3::listing::engine::Entry, _: bool| Ok(());
        let options = ListOptions {
            ahead: Some(&ahead),
            each: given.then_some(&mut each as _),
            ..ListOptions::default()
        };
        list_limited(&client, None, "bucket", "p/", 32, options)
            .await
            .unwrap();
        let listing = seen.lock().unwrap().clone();
        let reads = (0..64).map(|_| {
            transport::whole_object(4, client.get_object().bucket("bucket").key("p/a").send())
        });
        for read in futures_util::future::join_all(reads).await {
            read.unwrap().body.collect().await.unwrap();
        }
        let all = seen.lock().unwrap().clone();
        let h2 = all.iter().filter(|one| *one == "h2").count();
        assert_eq!(listing, ["h2"], "{given}");
        assert!(h2 == all.len() && h2 < 16, "{given}: {h2} of {}", all.len());
        server.abort();
    }
}
