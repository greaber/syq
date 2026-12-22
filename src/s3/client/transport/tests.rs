use super::*;
use aws_smithy_runtime_api::client::runtime_components::RuntimeComponentsBuilder;
use rustls::{pki_types::PrivatePkcs8KeyDer, ServerConfig, ServerConnection, StreamOwned};
use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::{Arc, Barrier, Mutex},
    thread,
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
/// its own all the same, and leave it to the next one.
#[tokio::test(flavor = "multi_thread")]
async fn each_request_in_flight_has_a_connection_of_its_own() {
    const REQUESTS: usize = 3;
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
    let protocols = Arc::new(Mutex::new(Vec::new()));
    let chosen = protocols.clone();
    let config = Arc::new(config);
    thread::spawn(move || {
        // The first requests are answered once all of them are there.
        let together = Arc::new(Barrier::new(REQUESTS));
        for socket in listener.incoming() {
            let (config, together, chosen) = (config.clone(), together.clone(), chosen.clone());
            thread::spawn(move || {
                let session = ServerConnection::new(config).unwrap();
                let mut connection = StreamOwned::new(session, socket.unwrap());
                let mut first = true;
                while request(&mut connection).is_some() {
                    if std::mem::take(&mut first) {
                        let protocol = connection.conn.alpn_protocol().map(<[u8]>::to_vec);
                        chosen.lock().unwrap().push(protocol);
                        together.wait();
                    }
                    let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndata";
                    connection.write_all(answer).unwrap();
                }
            });
        }
    });

    let client = with_trust(trust);
    for _ in 0..2 {
        let requests = (0..REQUESTS).map(|_| get(&client, &url));
        for response in futures_util::future::join_all(requests).await {
            let body =
                aws_smithy_types::byte_stream::ByteStream::new(response.unwrap().into_body());
            assert_eq!(body.collect().await.unwrap().to_vec(), b"data");
        }
    }
    let protocols = protocols.lock().unwrap();
    assert_eq!(*protocols, vec![Some(b"http/1.1".to_vec()); REQUESTS]);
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
    for give_up in [false, true, false] {
        let request = http::Request::head(&url).body(SdkBody::empty()).unwrap();
        let mut request = HttpRequest::try_from(request).unwrap();
        let capture = CaptureSmithyConnection::new();
        request.add_extension(capture.clone());
        connector.call(request).await.unwrap();
        if give_up {
            capture.get().unwrap().poison();
        }
    }
    assert_eq!(*connections.lock().unwrap(), [0, 0, 1]);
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
