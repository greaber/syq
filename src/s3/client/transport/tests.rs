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
fn request(connection: &mut impl Read) -> Option<String> {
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

async fn get(client: &SharedHttpClient, url: &str) -> Result<HttpResponse, ConnectorError> {
    let request = http::Request::get(url).body(SdkBody::empty()).unwrap();
    let request = HttpRequest::try_from(request).unwrap();
    connector(client).call(request).await
}

/// Many services offer HTTP/2 and prefer it. A request must get a connection of
/// its own all the same, and leave it to a later one.
#[tokio::test(flavor = "multi_thread")]
async fn each_request_in_flight_has_a_connection_of_its_own() {
    const REQUESTS: usize = 3;
    const LATER: usize = 5;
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
    let client = http_client();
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
        let mut tcp = Tcp {
            connector: TcpConnector::new_with_resolver(Names(CoalescingDns::default())),
            short_of_memory,
            lines: Lines::default(),
        };
        let connection = tcp.call(uri.clone()).await.unwrap();
        let (mut unsent, mut length): (libc::c_int, libc::socklen_t) = (0, 4);
        let status = unsafe {
            libc::getsockopt(
                connection.stream.inner().as_raw_fd(),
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

/// A connection whose other end does nothing more ends once another one works. The
/// request may then be sent again.
#[tokio::test]
async fn an_upload_ends_with_its_dead_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let service = tokio::task::spawn_blocking(move || {
        let (mut connection, _) = listener.accept().unwrap();
        request(&mut connection).unwrap();
        (listener, connection)
    });
    // More than any buffer takes.
    let body = SdkBody::from(vec![0; 256 << 20]);
    let upload = http::Request::put(url).body(body).unwrap();
    let mut upload = connector(&http_client()).call(HttpRequest::try_from(upload).unwrap());
    let (listener, _connection) = tokio::select! {
        service = service => service.unwrap(),
        answer = &mut upload => panic!("{answer:?}"),
    };
    // The buffers fill meanwhile.
    let filled = tokio::time::timeout(Duration::from_millis(500), &mut upload).await;
    assert!(filled.is_err());

    tokio::time::pause();
    let begun = tokio::time::Instant::now();
    let error = upload.await.unwrap_err();
    assert!(begun.elapsed() >= Duration::from_secs(45));
    assert!(error.is_io(), "{error:?}");
    let text = format!("{:?}", anyhow::Error::from(error));
    assert!(
        text.contains("nothing was heard on this connection"),
        "{text}"
    );
    // Another one was made to see if that works, and is closed again.
    let (mut another, _) = listener.accept().unwrap();
    assert!(request(&mut another).is_none());
}

/// While nothing is sent, the system asks the other end for signs of life.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test(flavor = "multi_thread")]
async fn connections_ask_for_signs_of_life() {
    use std::os::fd::BorrowedFd;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(async move { get(&http_client(), &url).await });
    let (mut connection, client) = listener.accept().unwrap();
    request(&mut connection).unwrap();
    // The client's end is in this process, too.
    let its_end = (3..4096).find(|&fd| {
        let fd = unsafe { BorrowedFd::borrow_raw(fd) };
        let address = socket2::SockRef::from(&fd).local_addr();
        address.is_ok_and(|address| address.as_socket() == Some(client))
    });
    let option = |level, name| {
        let (mut value, mut length): (libc::c_int, libc::socklen_t) = (0, 4);
        let value_at = std::ptr::from_mut(&mut value).cast();
        let status =
            unsafe { libc::getsockopt(its_end.unwrap(), level, name, value_at, &mut length) };
        assert_eq!(status, 0);
        value
    };
    assert_ne!(option(libc::SOL_SOCKET, libc::SO_KEEPALIVE), 0);
    #[cfg(target_os = "linux")]
    let idle = libc::TCP_KEEPIDLE;
    #[cfg(target_os = "macos")]
    let idle = libc::TCP_KEEPALIVE;
    let options = [idle, libc::TCP_KEEPINTVL, libc::TCP_KEEPCNT];
    assert_eq!(
        options.map(|name| option(libc::IPPROTO_TCP, name)),
        [10, 10, 90]
    );
}
