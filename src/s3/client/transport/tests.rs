use super::*;
use aws_smithy_runtime_api::client::runtime_components::RuntimeComponentsBuilder;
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
pub(super) fn certified() -> (ServerConfig, rustls::ClientConfig) {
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

    // Nobody listens there any more.
    drop(listener);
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

/// The listing can use an idle metadata connection. It must not open
/// another one for a preview, even if the idle connection goes away.
#[tokio::test]
async fn an_http1_listing_can_start_the_next_page_on_an_idle_connection() {
    use crate::s3::{client::continuations, listing::engine::Page};
    use aws_smithy_types::byte_stream::ByteStream;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
        sync::Notify,
    };

    async fn read(wire: &mut TcpStream, path: &str) {
        let mut line = Vec::new();
        while !line.ends_with(b"\r\n\r\n") {
            line.push(wire.read_u8().await.unwrap());
        }
        assert!(String::from_utf8(line)
            .unwrap()
            .starts_with(&format!("GET /{path} ")));
    }

    const START: &str = "<ListBucketResult><IsTruncated>true</IsTruncated>\
        <NextContinuationToken>B</NextContinuationToken><Contents>";
    const END: &str = "<Key>item</Key></Contents></ListBucketResult>";
    const EMPTY: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    #[derive(PartialEq, Eq)]
    enum Spare {
        None,
        Cold,
        Ready,
        ClosesAfterRequest,
    }
    for spare in [
        Spare::None,
        Spare::Cold,
        Spare::Ready,
        Spare::ClosesAfterRequest,
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let client = http_client_for(Default::default(), None, false);
        let prepared = Mutex::new(Vec::new());
        let read_header = Notify::new();
        let wire = async {
            let (mut current, _) = listener.accept().await.unwrap();
            read(&mut current, "?list-type=2&continuation-token=A").await;
            // Delay the reply to qualify for overlap. Keep the real clock
            // while using TCP so it cannot jump to the connection deadline.
            tokio::time::sleep(crate::s3::tuning::HIGH_LATENCY).await;
            current
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{START}",
                        START.len() + END.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            let (mut idle, _) = listener.accept().await.unwrap();
            read(&mut idle, "metadata").await;
            let answer: &[u8] = if spare == Spare::None {
                b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
            } else {
                EMPTY
            };
            idle.write_all(answer).await.unwrap();
            read_header.notified().await;
            if spare == Spare::Cold {
                // A short directory reply left the second connection idle,
                // but it has not yet carried a full page.
                assert!(prepared.lock().unwrap().is_empty());
                current.write_all(END.as_bytes()).await.unwrap();
                read(&mut idle, "?list-type=2&continuation-token=B").await;
                idle.write_all(EMPTY).await.unwrap();
                return;
            }
            assert_eq!(*prepared.lock().unwrap(), [true]);
            if spare != Spare::None {
                // Do not finish A until the service actually receives B.
                read(&mut idle, "?list-type=2&continuation-token=B").await;
                if spare == Spare::ClosesAfterRequest {
                    drop(idle);
                } else {
                    idle.write_all(EMPTY).await.unwrap();
                }
                current.write_all(END.as_bytes()).await.unwrap();
            } else {
                assert!(futures_util::poll!(Box::pin(listener.accept())).is_pending());
                // Both connections close. Only the ordinary request opens one.
                current.write_all(END.as_bytes()).await.unwrap();
                let (mut next, _) = listener.accept().await.unwrap();
                read(&mut next, "?list-type=2&continuation-token=B").await;
                next.write_all(EMPTY).await.unwrap();
            }
        };
        let walk = async {
            let pages = continuations::Continuations::default();
            let send = |token: String| {
                let (client, base, read_header, prepared) =
                    (&client, &base, &read_header, &prepared);
                async move {
                    let url = format!("{base}/?list-type=2&continuation-token={token}");
                    if token == "B" {
                        prepared.lock().unwrap().push(continuations::previewing());
                    }
                    let response = get(client, &url).await?;
                    if token == "B" {
                        assert!(response.status().is_success());
                        return Ok(Page::default());
                    }
                    get(client, &format!("{base}/metadata")).await.unwrap();
                    let mut stream = ByteStream::new(response.into_body());
                    let mut data = Vec::new();
                    while let Some(bytes) = stream.next().await {
                        data.extend_from_slice(&bytes.unwrap());
                        if data.len() == START.len() {
                            read_header.notify_one();
                        }
                    }
                    assert_eq!(data, format!("{START}{END}").as_bytes());
                    Ok(Page {
                        next: Some("B".to_owned()),
                        ..Default::default()
                    })
                }
            };
            assert_eq!(
                pages.page("A", send).await.unwrap().next.as_deref(),
                Some("B")
            );
            // A broken connection belongs to B. The caller still gets A.
            let next = pages.page("B", send).await;
            if spare == Spare::ClosesAfterRequest {
                assert!(matches!(next, Err(e) if e.is::<ConnectorError>()));
            } else {
                next.unwrap();
            }
        };
        let walk = super::USE_SPARE.scope(spare != Spare::Cold, walk);
        tokio::time::timeout(Duration::from_secs(10), async { tokio::join!(wire, walk) })
            .await
            .expect("listing did not finish");
        let expected: &[bool] = if spare == Spare::Cold {
            &[false]
        } else if spare == Spare::None {
            &[true, false]
        } else {
            &[true]
        };
        assert_eq!(*prepared.lock().unwrap(), expected);
    }
}

#[tokio::test]
async fn a_warm_spare_or_a_long_previous_listing_allows_http1_page_overlap() {
    use crate::s3::{
        client::{list_limited, throttling_tests::client, ListOptions, Object},
        listing::{engine::split::Expected, S3},
        seen::Seen,
    };

    #[derive(Debug, Clone)]
    struct Directory {
        files: usize,
        probe: usize,
        split: bool,
        children: Arc<Mutex<usize>>,
        used: Arc<Mutex<Vec<bool>>>,
    }
    impl HttpConnector for Directory {
        fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
            let query = request.uri().split_once('?').unwrap().1;
            let fields = url::form_urlencoded::parse(query.as_bytes())
                .collect::<std::collections::HashMap<_, _>>();
            let probe = fields.contains_key("delimiter");
            let (start, end, truncated) = if fields["prefix"] != "dir/" {
                *self.children.lock().unwrap() += 1;
                (0, 0, false)
            } else if probe {
                (0, self.probe, !self.split)
            } else {
                let start = fields.get("continuation-token").map_or(0, |token| {
                    self.used.lock().unwrap().push(
                        super::USE_SPARE
                            .try_with(|use_spare| *use_spare)
                            .unwrap_or(false),
                    );
                    token.parse::<usize>().unwrap()
                });
                let end = (start + 1000).min(self.files);
                (start, end, end < self.files)
            };
            let mut xml = format!("<ListBucketResult><IsTruncated>{truncated}</IsTruncated>");
            if truncated {
                xml.push_str(&format!(
                    "<NextContinuationToken>{end}</NextContinuationToken>"
                ));
            }
            for i in start..end {
                xml.push_str(&format!(
                    "<Contents><Key>dir/{i:04}</Key><Size>1</Size></Contents>"
                ));
            }
            if probe && self.split {
                for child in ["a", "b"] {
                    xml.push_str(&format!(
                        "<CommonPrefixes><Prefix>dir/{child}/</Prefix></CommonPrefixes>"
                    ));
                }
            }
            xml.push_str("</ListBucketResult>");
            HttpConnectorFuture::ready(Ok(HttpResponse::new(
                200.try_into().unwrap(),
                SdkBody::from(xml),
            )))
        }
    }

    async fn walk(
        seen: &Seen,
        files: usize,
        probe: usize,
        old_plan: bool,
        split: bool,
        allowed: bool,
    ) {
        let used = Arc::new(Mutex::new(Vec::new()));
        let children = Arc::new(Mutex::new(0));
        let service = client(Directory {
            files,
            probe,
            split,
            children: children.clone(),
            used: used.clone(),
        });
        if old_plan {
            let store = S3 {
                client: service.clone(),
                bucket: "bucket".into(),
                divides: false,
            };
            let keys: Vec<_> = (0..600)
                .map(|i| format!("dir/{}/{i:04}", i / 300))
                .collect();
            seen.expect(Expected::new(&store, "dir/", keys.len(), |i| &keys[i]).unwrap());
        }
        let listing = list_limited(
            &service,
            Some("https://store.invalid"),
            "bucket",
            "dir/",
            8,
            ListOptions {
                overlap_pages: true,
                seen: Some(seen),
                again: seen.is_empty(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(listing.into_objects().len(), files);
        if split {
            assert_ne!(*children.lock().unwrap(), 0);
        }
        assert_eq!(
            *used.lock().unwrap(),
            vec![allowed; (files - 1) / 1000],
            "files {files}, probe {probe}, previous plan {old_plan}, split {split}"
        );
    }

    for (probe, old_plan, split, allowed) in [
        (1000, false, false, true),
        (500, false, false, true),
        (499, false, false, false),
        (1000, true, false, false),
        // The delimiter page names two children, but doesn't agree with
        // the first ordinary page. Newer idle connections can be cold.
        (500, false, true, false),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let seen = Seen::open_in(temp.path(), "dir/");
        walk(&seen, 1500, probe, old_plan, split, allowed).await;
    }

    // Old keys stay in the cache while the live directory shrinks.
    let temp = crate::test_support::tempdir().unwrap();
    let open = || Seen::open_in(temp.path(), "dir/");
    let seen = open();
    for i in 0..8000 {
        seen.learn(
            &Object {
                key: format!("dir/{i:04}"),
                size: 1,
                etag: "\"a\"".into(),
                version: None,
                metadata: None,
                checksums: Default::default(),
                mtime: 1,
            },
            100,
        );
    }
    seen.save();
    for (files, allowed) in [(7999, false), (8000, false), (3000, true), (3000, false)] {
        let seen = open();
        assert!(!seen.is_empty());
        walk(&seen, files, 0, false, false, allowed).await;
        seen.save();
    }
}
