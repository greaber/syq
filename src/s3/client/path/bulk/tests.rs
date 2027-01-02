use super::*;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
};

type Stream = (Request<RecvStream>, h2::server::SendResponse<Bytes>);

async fn link() -> (SendRequest<Bytes>, mpsc::UnboundedReceiver<Stream>) {
    // Smaller than one record. A read may split even the length prefix.
    let (a, b) = tokio::io::duplex(511);
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut server = h2::server::handshake(b).await.unwrap();
        while let Some(Ok(stream)) = server.accept().await {
            if tx.send(stream).is_err() {
                break;
            }
        }
    });
    let (client, driver) = h2::client::handshake(a).await.unwrap();
    tokio::spawn(driver);
    (client, rx)
}

fn provider(endpoint: &str, read_only: bool) -> Arc<Provider> {
    Arc::new(Provider {
        target: Some(
            Target {
                endpoint: endpoint.to_string(),
                bucket: "bucket".to_string(),
                read_only,
            }
            .origin()
            .unwrap(),
        ),
        limit: None,
        room: ProviderRequests::new(4, true),
        transport: transport::transport(Default::default(), None, false),
        grouped: tokio::sync::Semaphore::new(CAPACITY),
    })
}

fn put(uri: &str) -> Request<SdkBody> {
    Request::put(uri)
        .header("content-length", "4096")
        .header("syq-pool", "signed")
        .header("syq-pool", "also-signed")
        .body(SdkBody::from(vec![7; 4096]))
        .unwrap()
}

async fn header(connection: &mut BufReader<tokio::net::TcpStream>) -> String {
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        assert_ne!(connection.read_line(&mut head).await.unwrap(), 0);
    }
    head
}

#[tokio::test]
async fn one_stream_keeps_signed_requests_and_service_failures_separate() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let permitted = format!("{endpoint}/bucket/a%2Bb?part=x%2By");
    let other = format!("{endpoint}/elsewhere/b");
    const SIGNED: &str =
        "AWS4-HMAC-SHA256 Credential=test, SignedHeaders=content-length;host, Signature=example";
    let mut request = put(&permitted);
    request
        .headers_mut()
        .insert(header::AUTHORIZATION, SIGNED.parse().unwrap());
    let (client, mut streams) = link().await;
    let queue = Queue::new(client);
    let service = async {
        let mut conn = BufReader::new(listener.accept().await.unwrap().0);
        let head = header(&mut conn).await;
        assert!(
            head.starts_with("PUT /bucket/a%2Bb?part=x%2By HTTP/1.1\r\n"),
            "{head}"
        );
        assert!(head.contains(&format!("\r\nauthorization: {SIGNED}\r\n")));
        for field in ["syq-pool: signed", "syq-pool: also-signed"] {
            assert!(head.contains(field));
        }
        let mut data = vec![0; 4096];
        conn.read_exact(&mut data).await.unwrap();
        assert_eq!(data, vec![7; 4096]);
        conn.write_all(b"HTTP/1.1 503 Slow\r\ncontent-length: 4\r\nretry-after: 1\r\nx-test: a\r\nx-test: b\r\n\r\nbusy").await.unwrap();
    };
    let relay = async {
        let (r, s) = streams.recv().await.unwrap();
        assert_eq!(r.method(), METHOD);
        serve(provider(&endpoint, false), r.into_body(), s)
            .await
            .unwrap();
    };
    let (a, b, (), ()) = tokio::join!(
        queue.submit(request, Pool::Small),
        queue.submit(put(&other), Pool::Callback),
        relay,
        service
    );
    let response = a.unwrap().try_into_http1x().unwrap();
    assert_eq!(response.status(), 503);
    assert_eq!(response.headers()["retry-after"], "1");
    assert_eq!(response.headers().get_all("x-test").iter().count(), 2);
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "busy"
    );
    let Err(error) = b else {
        panic!("outside bucket")
    };
    assert!(retry::marked_permanent(&error));
    assert!(streams.try_recv().is_err());
}

#[tokio::test]
async fn cancellation_received_with_a_group_prevents_a_late_put() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let key = format!("{endpoint}/bucket/file");
    let upload = put(&key);
    let download = Request::get(&key).body(()).unwrap();
    let commands = vec![
        wire::Command {
            id: 0,
            put: true,
            callback: false,
            uri: &key,
            fields: upload.headers().into(),
            data: &[7; 4096],
        },
        wire::Command {
            id: 1,
            put: false,
            callback: false,
            uri: &key,
            fields: download.headers().into(),
            data: &[],
        },
    ];
    let (mut client, mut streams) = link().await;
    let (response, mut sender) = client
        .send_request(
            Request::builder()
                .method(METHOD)
                .uri("https://syq.invalid/")
                .body(())
                .unwrap(),
            false,
        )
        .unwrap();
    let mut data = wire::pack(&commands, wire::REQUEST).unwrap().to_vec();
    data.extend_from_slice(&[0, wire::START]);
    sender.send_data(data.into(), false).unwrap();
    let (r, s) = streams.recv().await.unwrap();
    let relay = serve(provider(&endpoint, false), r.into_body(), s);
    let service = async {
        let mut conn = BufReader::new(listener.accept().await.unwrap().0);
        assert!(header(&mut conn).await.starts_with("GET /bucket/file "));
        conn.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
            .await
            .unwrap();
    };
    let read = async {
        let mut body = response.await.unwrap().into_body();
        let mut reader = wire::Reader::default();
        let data = reader.next(&mut body, wire::REPLY).await.unwrap().unwrap();
        assert!(reader.next(&mut body, wire::REPLY).await.unwrap().is_none());
        sender.send_data(Bytes::new(), true).unwrap();
        data
    };
    let (result, (), data) = tokio::join!(relay, service, read);
    result.unwrap();
    let (id, reply): (u8, wire::Reply<'_>) = wire::unpack(&data).unwrap();
    assert_eq!(id, 1);
    assert!(matches!(reply, wire::Reply::Head { status: 200, .. }));
}

#[tokio::test]
async fn a_cancelled_call_identifies_only_its_own_request() {
    let (client, mut streams) = link().await;
    let queue = Queue::new(client);
    let key = "https://objects.example/bucket/file";
    let mut a = Box::pin(queue.submit(put(key), Pool::Small));
    let mut b = Box::pin(queue.submit(put(key), Pool::Small));
    assert!(futures_util::poll!(&mut a).is_pending());
    assert!(futures_util::poll!(&mut b).is_pending());
    let (request, mut response) = streams.recv().await.unwrap();
    let mut body = request.into_body();
    let mut reader = wire::Reader::default();
    let data = reader
        .next(&mut body, wire::REQUEST)
        .await
        .unwrap()
        .unwrap();
    let commands: Vec<wire::Command<'_>> = wire::unpack(&data).unwrap();
    assert_eq!(commands.len(), 2);
    assert_eq!(reader.start(&mut body).await.unwrap(), [false; COUNT]);
    drop(a);
    assert_eq!(body.data().await.unwrap().unwrap().as_ref(), [0]);
    let mut output = response
        .send_response(http::Response::new(()), false)
        .unwrap();
    let reset = wire::pack(&(1_u8, wire::Reply::Reset(ACCEPTED_EARLY)), wire::REPLY).unwrap();
    output.send_data(reset, false).unwrap();
    let Err(e) = b.await else {
        panic!("accepted early")
    };
    assert!(retry::marked_permanent(&e));
    // The helper has already received the withdrawal. A separate EOF
    // after the last reply must not race a reset from the client.
    output.send_data(Bytes::new(), true).unwrap();
    while let Some(data) = body.data().await {
        assert!(data.unwrap().is_empty());
    }
}

#[test]
fn short_bodies_and_callback_ranges_are_eligible_but_fresh_retries_are_not() {
    let url = "https://objects.example/bucket/file";
    let mut get = Request::get(url)
        .header("range", "bytes=0-4095")
        .body(SdkBody::empty())
        .unwrap();
    assert!(eligible(&get, Pool::Callback));
    assert!(!eligible(&get, Pool::Fresh));
    assert!(eligible(&put(url), Pool::Small));
    get.headers_mut()
        .insert("host", "wrong.example".parse().unwrap());
    let provider = provider("https://objects.example", true);
    assert!(!provider.allows(&get));
    assert!(!provider.allows(&put(url)));
    let mut request = put(url);
    request
        .headers_mut()
        .append(header::CONTENT_LENGTH, "4096".parse().unwrap());
    assert!(!eligible(&request, Pool::Small));
}

#[test]
fn grouping_only_accepts_a_short_whole_object_or_the_first_callback_read() {
    let url = "https://objects.example/bucket/file";
    let get = |range| {
        Request::get(url)
            .header(header::RANGE, range)
            .body(SdkBody::empty())
            .unwrap()
    };
    assert!(!eligible(&get("bytes=0-4095"), Pool::Small));
    for range in ["bytes=0-", "bytes=0-16384", "bytes=1-9", "bytes=0-2,3-4"] {
        assert!(!eligible(&get(range), Pool::Callback), "{range}");
    }
    let mut get = get("bytes=0-4095");
    get.headers_mut()
        .append(header::RANGE, "bytes=0-4095".parse().unwrap());
    assert!(!eligible(&get, Pool::Callback));
    for field in [
        "connection",
        "transfer-encoding",
        "x-amz-copy-source",
        "expect",
        "trailer",
    ] {
        let mut req = put(url);
        req.headers_mut().insert(field, "x".parse().unwrap());
        assert!(!eligible(&req, Pool::Small), "{field}");
    }
    assert!(!eligible(
        &put(&format!("{url}?partNumber=2&uploadId=opaque")),
        Pool::Small
    ));
}

#[tokio::test]
async fn cancelled_waiters_do_not_collect_uploads_or_queue_a_group() {
    let (client, mut streams) = link().await;
    let queue = Queue::new(client);
    let room = queue.0.grouped.acquire_many(CAPACITY as u32).await.unwrap();
    let mut call = Box::pin(queue.submit(put("https://objects.example/bucket/file"), Pool::Small));
    assert!(futures_util::poll!(&mut call).is_pending());
    assert!(queue.0.pending.lock().unwrap().is_none());
    drop(call);
    drop(room);
    assert_eq!(queue.0.grouped.available_permits(), CAPACITY);
    assert!(streams.try_recv().is_err());
}

#[tokio::test]
async fn a_burst_uses_one_stream_per_full_group_and_a_final_short_group() {
    let (client, mut streams) = link().await;
    let connector = Connector {
        queue: Some(Queue::new(client.clone())),
        channel: client,
    };
    let mut uploads = Vec::new();
    // Poll each future once before yielding. This also covers the switch
    // from ordinary streams when the link has several requests pending.
    for i in 0..8 + COUNT + 2 {
        let req =
            HttpRequest::try_from(put(&format!("https://objects.example/bucket/{i}"))).unwrap();
        let mut upload = Box::pin(transport::whole_object(4096, async {
            connector.call(req).await
        }));
        assert!(futures_util::poll!(&mut upload).is_pending());
        uploads.push(upload);
    }
    let mut lengths = Vec::new();
    let mut ordinary = 0;
    for _ in 0..10 {
        let (request, mut response) = streams.recv().await.unwrap();
        if request.method() == METHOD {
            let mut input = request.into_body();
            let data = wire::Reader::default()
                .next(&mut input, wire::REQUEST)
                .await
                .unwrap()
                .unwrap();
            let commands: Vec<wire::Command<'_>> = wire::unpack(&data).unwrap();
            assert!(commands.iter().all(|c| c.put && c.data.len() == 4096));
            let framed_len = data.len() + 4 + 1; // Length prefix and dispatch marker.
            assert!(framed_len <= mux::FRAME as usize);
            lengths.push(commands.len());
            response.send_reset(PROVIDER_TIMEOUT.into());
        } else {
            assert_eq!(request.method(), Method::PUT);
            ordinary += 1;
            response.send_reset(PROVIDER_TIMEOUT.into());
        }
    }
    lengths.sort_unstable();
    assert_eq!(lengths.len(), 2);
    assert!(lengths[1] < COUNT);
    assert_eq!(lengths.iter().sum::<usize>(), COUNT + 2);
    assert_eq!(ordinary, 8);
    for upload in uploads {
        let Err(error) = upload.await else {
            panic!("unexpected success")
        };
        assert!(error.is_timeout(), "{error}");
    }
}

/// The helper knows the connection to the service, and ends a part that gets no answer, or a file
/// that may fail. It does not do so because its link is slow.
#[tokio::test(start_paused = true)]
async fn a_helper_gives_up_what_does_not_move() {
    for (query, pieces) in [("?partNumber=1&uploadId=u", 4), ("", 4), ("", 0)] {
        a_helper_gives_it_up(query, pieces).await;
    }
}
async fn a_helper_gives_it_up(query: &str, pieces: usize) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let (client, mut streams) = link().await;
    let service = async {
        // It has all of each part, and does not answer the second one.
        for answer in [
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            "",
        ] {
            let mut conn = BufReader::new(listener.accept().await.unwrap().0);
            header(&mut conn).await;
            conn.read_exact(&mut vec![0; pieces << 20]).await.unwrap();
            conn.write_all(answer.as_bytes()).await.unwrap();
            if answer.is_empty() {
                std::future::pending::<()>().await;
            }
        }
    };
    let helper = async {
        let provider = provider(&endpoint, false);
        let (request, mut response) = streams.recv().await.unwrap();
        provider.single(request, &mut response).await.unwrap();
        let (request, mut response) = streams.recv().await.unwrap();
        let error = provider.single(request, &mut response).await.unwrap_err();
        response.send_reset(failure(&error));
        std::future::pending::<()>().await;
    };
    let send = || async {
        let slowly = futures_util::stream::unfold(0, move |sent| async move {
            tokio::time::sleep(std::time::Duration::from_secs(100)).await;
            let piece = Frame::data(Bytes::from(vec![0; 1 << 20]));
            (sent < pieces).then_some((Ok::<_, std::io::Error>(piece), sent + 1))
        });
        let slowly = futures_util::StreamExt::fuse(slowly);
        let body = match pieces {
            0 => SdkBody::empty(),
            _ => SdkBody::from_body_1_x(http_body_util::StreamBody::new(slowly)),
        };
        let upload = Request::put(format!("{endpoint}/bucket/a{query}"))
            .header("content-length", pieces << 20)
            // It has failed once before.
            .extension(Doubled(1))
            .body(body)
            .unwrap();
        let began = tokio::time::Instant::now();
        let sent = individual(client.clone(), upload, Pool::Usual).await;
        (sent, began.elapsed().as_secs())
    };
    let sends = async {
        send().await.0.unwrap();
        send().await
    };
    let (sent, seconds) = tokio::select! {
        sent = sends => sent,
        () = service => unreachable!(),
        () = helper => unreachable!(),
    };
    let error = sent.unwrap_err();
    assert!(error.is_timeout(), "{error:?}");
    let text = format!("{:?}", anyhow::Error::from(error));
    assert!(text.contains("there was no answer for 60 s"), "{text}");
    let sent = pieces as u64 * 100;
    assert!((sent + 60..sent + 120).contains(&seconds), "{seconds}");
}

/// A whole file can take as long as it likes until the service has all of it, as without a helper.
/// Only parts end if nothing moves for 5 minutes.
#[tokio::test(start_paused = true)]
async fn a_helper_goes_on_with_a_file_that_it_still_sends() {
    const SIZE: usize = 32 << 20;
    for (query, ends) in [("?partNumber=1&uploadId=u", true), ("", false)] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let (client, mut streams) = link().await;
        let service = async {
            // It takes no more than what fits in the buffers.
            let mut conn = BufReader::new(listener.accept().await.unwrap().0);
            header(&mut conn).await;
            std::future::pending::<()>().await;
        };
        let helper = async {
            let provider = provider(&endpoint, false);
            let (request, mut response) = streams.recv().await.unwrap();
            let error = provider.single(request, &mut response).await.unwrap_err();
            response.send_reset(failure(&error));
            std::future::pending::<()>().await;
        };
        let upload = Request::put(format!("{endpoint}/bucket/a{query}"))
            .header("content-length", SIZE)
            .extension(Doubled(1))
            .body(SdkBody::from(vec![0; SIZE]))
            .unwrap();
        let sent = individual(client.clone(), upload, Pool::Usual);
        let sent = tokio::time::timeout(std::time::Duration::from_secs(1000), sent);
        let sent = tokio::select! {
            sent = sent => sent,
            () = service => unreachable!(),
            () = helper => unreachable!(),
        };
        assert_eq!(sent.is_ok(), ends, "{query}");
        assert!(sent.is_err() || sent.unwrap().is_err(), "{query}");
    }
}

#[tokio::test]
async fn a_slow_reader_does_not_block_its_neighbor_or_reset_the_group() {
    // Drive the helper half explicitly. Send all of one request's initial
    // credit before its caller reads any bytes, then finish the second.
    let (client, mut streams) = link().await;
    let queue = Queue::new(client);
    let get = || {
        Request::get("https://example.test/bucket/key")
            .body(SdkBody::empty())
            .unwrap()
    };
    let mut a = Box::pin(queue.submit(get(), Pool::Small));
    let mut b = Box::pin(queue.submit(get(), Pool::Small));
    assert!(futures_util::poll!(&mut a).is_pending());
    assert!(futures_util::poll!(&mut b).is_pending());
    let (request, mut response) = streams.recv().await.unwrap();
    let mut input = request.into_body();
    let mut reader = wire::Reader::default();
    let commands = reader
        .next(&mut input, wire::REQUEST)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        wire::unpack::<Vec<wire::Command<'_>>>(&commands)
            .unwrap()
            .len(),
        2
    );
    let mut output = response
        .send_response(http::Response::new(()), false)
        .unwrap();
    let fields = http::HeaderMap::new();
    let send = |id: u8, reply: wire::Reply<'_>| wire::pack(&(id, reply), wire::REPLY).unwrap();
    output
        .send_data(
            send(
                0,
                wire::Reply::Head {
                    status: 200,
                    fields: (&fields).into(),
                    complete: None,
                },
            ),
            false,
        )
        .unwrap();
    for _ in 0..CREDITS {
        output
            .send_data(send(0, wire::Reply::Data(&[42; SHORT])), false)
            .unwrap();
    }
    output
        .send_data(
            send(
                1,
                wire::Reply::Head {
                    status: 206,
                    fields: (&fields).into(),
                    complete: Some(serde_bytes::Bytes::new(b"xyz")),
                },
            ),
            false,
        )
        .unwrap();
    let second = b.await.unwrap().try_into_http1x().unwrap();
    assert_eq!(second.status(), 206);
    assert_eq!(
        second.into_body().collect().await.unwrap().to_bytes(),
        "xyz"
    );
    let mut first = a.await.unwrap().try_into_http1x().unwrap().into_body();
    for _ in 0..CREDITS {
        let data = first.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(data.as_ref(), &[42; SHORT]);
        assert_eq!(
            input.data().await.unwrap().unwrap().as_ref(),
            [wire::CREDIT]
        );
    }
    let mut trailers = http::HeaderMap::new();
    trailers.insert("x-result", "value".parse().unwrap());
    output
        .send_data(send(0, wire::Reply::Trailers((&trailers).into())), false)
        .unwrap();
    // Only the data consumes credit. Trailers never wait for another trip.
    output.send_data(send(0, wire::Reply::End), false).unwrap();
    assert_eq!(
        first
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_trailers()
            .unwrap(),
        trailers
    );
    assert!(first.frame().await.is_none());
    output.send_data(Bytes::new(), true).unwrap();
    // An ordinary completed stream has two EOFs. A reset on each batch
    // eventually exceeds HTTP/2's limit and loses unrelated answers.
    while let Some(frame) = input.data().await {
        assert!(frame.unwrap().is_empty());
    }
}

async fn truncated_reply(trailers: bool) {
    let (client, mut streams) = link().await;
    let queue = Queue::new(client);
    let request = Request::get("https://objects.example/bucket/file")
        .body(SdkBody::empty())
        .unwrap();
    let mut call = Box::pin(queue.submit(request, Pool::Small));
    assert!(futures_util::poll!(&mut call).is_pending());
    let mut sibling =
        Box::pin(queue.submit(put("https://objects.example/bucket/second"), Pool::Small));
    assert!(futures_util::poll!(&mut sibling).is_pending());
    let (request, mut response) = streams.recv().await.unwrap();
    let mut input = request.into_body();
    let mut reader = wire::Reader::default();
    assert!(reader
        .next(&mut input, wire::REQUEST)
        .await
        .unwrap()
        .is_some());
    let mut output = response
        .send_response(http::Response::new(()), false)
        .unwrap();
    let fields = http::HeaderMap::new();
    let head = wire::Reply::Head {
        status: 200,
        fields: (&fields).into(),
        complete: None,
    };
    output
        .send_data(wire::pack(&(0_u8, head), wire::REPLY).unwrap(), false)
        .unwrap();
    if trailers {
        let mut fields = http::HeaderMap::new();
        fields.insert("x-result", "ok".parse().unwrap());
        let reply = wire::Reply::Trailers((&fields).into());
        output
            .send_data(wire::pack(&(0_u8, reply), wire::REPLY).unwrap(), true)
            .unwrap();
    } else {
        output
            .send_data(Bytes::from_static(&[0, 0, 9]), true)
            .unwrap();
    }
    let body = call.await.unwrap().try_into_http1x().unwrap().into_body();
    if trailers {
        // The SDK treats trailers as EOF. The missing End must win.
        let bytes = aws_smithy_types::byte_stream::ByteStream::new(body);
        assert!(bytes.collect().await.is_err());
    } else {
        assert!(body.collect().await.is_err());
    }
}

#[tokio::test]
async fn a_truncated_reply_is_never_an_empty_success() {
    truncated_reply(false).await;
}

#[tokio::test]
async fn trailers_cannot_hide_a_missing_end_from_the_sdk() {
    truncated_reply(true).await;
}

#[tokio::test]
async fn the_first_range_can_arrive_in_many_pieces_before_the_caller_reads() {
    // Each chunk becomes a separate frame on the storage connection. The
    // helper must be able to finish the whole range without any WAN credit.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let (client, mut streams) = link().await;
    let queue = Queue::new(client);
    let get = Request::get(format!("{endpoint}/bucket/key?versionId=a%2Bb"))
        .header("range", "bytes=0-4095")
        .header("authorization", "example signed range")
        .body(SdkBody::empty())
        .unwrap();
    let service = async {
        let mut conn = BufReader::new(listener.accept().await.unwrap().0);
        let head = header(&mut conn).await;
        assert!(head.starts_with("GET /bucket/key?versionId=a%2Bb HTTP/1.1\r\n"));
        assert!(head.contains("\r\nrange: bytes=0-4095\r\n"));
        assert!(head.contains("\r\nauthorization: example signed range\r\n"));
        conn.write_all(b"HTTP/1.1 206 Partial Content\r\ncontent-range: bytes 0-4095/8192\r\ntransfer-encoding: chunked\r\n\r\n").await.unwrap();
        for n in 0..64 {
            conn.write_all(b"40\r\n").await.unwrap();
            conn.write_all(&[n; 64]).await.unwrap();
            conn.write_all(b"\r\n").await.unwrap();
        }
        conn.write_all(b"0\r\n\r\n").await.unwrap();
    };
    let relay = async {
        let (r, s) = streams.recv().await.unwrap();
        serve(provider(&endpoint, true), r.into_body(), s)
            .await
            .unwrap();
    };
    let (response, denied, (), ()) = tokio::join!(
        queue.submit(get, Pool::Callback),
        queue.submit(put(&format!("{endpoint}/bucket/other")), Pool::Small),
        relay,
        service
    );
    assert!(denied.is_err());
    let response = response.unwrap().try_into_http1x().unwrap();
    assert_eq!(response.status(), 206);
    assert_eq!(response.headers()["content-range"], "bytes 0-4095/8192");
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(bytes.len(), 4096);
    for (n, chunk) in bytes.chunks(64).enumerate() {
        assert_eq!(chunk, [n as u8; 64]);
    }
}

#[tokio::test]
async fn a_provider_body_failure_keeps_the_received_status() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let (client, mut streams) = link().await;
    let queue = Queue::new(client);
    let get = Request::get(format!("{endpoint}/bucket/key"))
        .body(SdkBody::empty())
        .unwrap();
    let service = async {
        let mut conn = BufReader::new(listener.accept().await.unwrap().0);
        let _ = header(&mut conn).await;
        conn.write_all(b"HTTP/1.1 503 Busy\r\nretry-after: 2\r\ncontent-length: 4\r\n\r\n")
            .await
            .unwrap();
    };
    let relay = async {
        let (r, s) = streams.recv().await.unwrap();
        serve(provider(&endpoint, true), r.into_body(), s)
            .await
            .unwrap();
    };
    let (response, denied, (), ()) = tokio::join!(
        queue.submit(get, Pool::Small),
        queue.submit(put(&format!("{endpoint}/bucket/other")), Pool::Small),
        relay,
        service
    );
    assert!(denied.is_err());
    let response = response.unwrap().try_into_http1x().unwrap();
    assert_eq!(response.status(), 503);
    assert_eq!(response.headers()["retry-after"], "2");
    assert!(response.into_body().collect().await.is_err());
}

#[tokio::test]
async fn read_only_groups_check_the_method_and_every_host_separately() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let authority = listener.local_addr().unwrap().to_string();
    let endpoint = format!("http://{authority}");
    let key = format!("{endpoint}/bucket/key");
    let (client, mut streams) = link().await;
    let queue = Queue::new(client);
    let read = || {
        Request::get(&key)
            .header("host", &authority)
            .body(SdkBody::empty())
            .unwrap()
    };
    let mut invalid_host = read();
    invalid_host
        .headers_mut()
        .append(header::HOST, "different.example".parse().unwrap());
    let service = async {
        let mut conn = BufReader::new(listener.accept().await.unwrap().0);
        let head = header(&mut conn).await;
        assert!(head.starts_with("GET /bucket/key HTTP/1.1\r\n"));
        assert!(!head.contains("different.example"));
        conn.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
            .await
            .unwrap();
    };
    let relay = async {
        let (r, s) = streams.recv().await.unwrap();
        serve(provider(&endpoint, true), r.into_body(), s)
            .await
            .unwrap();
    };
    let (valid, wrong_host, write, (), ()) = tokio::join!(
        queue.submit(read(), Pool::Small),
        queue.submit(invalid_host, Pool::Small),
        queue.submit(put(&key), Pool::Small),
        service,
        relay
    );
    let response = valid.unwrap().try_into_http1x().unwrap();
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "ok"
    );
    for denied in [wrong_host, write] {
        let Err(error) = denied else {
            panic!("disallowed request reached storage")
        };
        assert!(retry::marked_permanent(&error));
    }
    assert!(streams.try_recv().is_err());
}

async fn withhold_credit(cancel_everything: bool) {
    // The test HTTP/2 link starts with 65,535 bytes of credit. Pack more
    // than that in one stream and withhold the first window update.
    let (client, mut streams) = link().await;
    let queue = Queue::new(client);
    let mut pending = Vec::new();
    for i in 0..20 {
        let request = put(&format!("https://objects.example/bucket/{i}"));
        let mut call = Box::pin(queue.submit(request, Pool::Small));
        assert!(futures_util::poll!(&mut call).is_pending());
        pending.push(call);
    }
    let (request, mut response) = streams.recv().await.unwrap();
    let mut input = request.into_body();
    let first = input.data().await.unwrap().unwrap();
    let end = 4 + u32::from_be_bytes(*first.first_chunk::<4>().unwrap()) as usize;
    assert!(end > 65535 && end < mux::FRAME as usize);
    if cancel_everything {
        drop(pending);
        // No more credit is needed to abandon a wholly cancelled group.
        while let Some(frame) = input.data().await {
            if let Err(e) = frame {
                assert_eq!(e.reason(), Some(h2::Reason::CANCEL));
                return;
            }
        }
        panic!("cancelled uploads were sent");
    }
    drop(pending.remove(0));
    let mut data = first.to_vec();
    input.flow_control().release_capacity(first.len()).unwrap();
    while data.len() <= end || data.last() != Some(&wire::START) {
        let chunk = input.data().await.unwrap().unwrap();
        input.flow_control().release_capacity(chunk.len()).unwrap();
        data.extend_from_slice(&chunk);
    }
    assert_eq!(&data[end..], &[0, wire::START]);
    response.send_reset(PROVIDER_TIMEOUT.into());
    for call in pending {
        let Err(error) = call.await else {
            panic!("unexpected success")
        };
        assert!(error.is_timeout(), "{error}");
    }
}

#[tokio::test]
async fn a_cancelled_put_is_withdrawn_before_a_blocked_group_can_start() {
    withhold_credit(false).await;
}

#[tokio::test]
async fn a_fully_cancelled_group_stops_even_with_no_send_credit() {
    withhold_credit(true).await;
}

#[tokio::test]
async fn a_stalled_storage_error_body_keeps_its_admission_slot() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let mut near = provider(&endpoint, true);
    Arc::get_mut(&mut near).unwrap().room = ProviderRequests::new(1, false);
    let get = Request::get(format!("{endpoint}/bucket/key"))
        .body(SdkBody::empty())
        .unwrap();
    let service = async {
        let mut conn = BufReader::new(listener.accept().await.unwrap().0);
        let _ = header(&mut conn).await;
        conn.write_all(b"HTTP/1.1 404 Missing\r\ncontent-length: 3\r\n\r\n")
            .await
            .unwrap();
        conn
    };
    let (mut conn, reply) = tokio::join!(service, near.individual(get, Pool::Small));
    let (response, receipt) = reply.unwrap();
    assert_eq!(response.status(), 404);
    let mut next = Box::pin(near.room.acquire());
    assert!(futures_util::poll!(&mut next).is_pending());
    conn.write_all(b"err").await.unwrap();
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "err"
    );
    receipt.complete();
    drop(next.await);
}

#[tokio::test]
async fn a_request_ready_by_itself_uses_an_individual_stream() {
    let (client, mut streams) = link().await;
    let queue = Queue::new(client);
    let mut call = Box::pin(queue.submit(put("https://objects.example/bucket/only"), Pool::Small));
    assert!(futures_util::poll!(&mut call).is_pending());
    let (mut request, mut response) = streams.recv().await.unwrap();
    assert_eq!(request.method(), Method::PUT);
    assert_eq!(request.uri().path(), "/bucket/only");
    assert!(matches!(
        pop_pool(request.headers_mut()).unwrap(),
        (Pool::Small, None)
    ));
    assert_eq!(request.headers().get_all("syq-pool").iter().count(), 2);
    let mut input = request.into_body();
    let mut body = Vec::new();
    while let Some(frame) = input.data().await {
        body.extend_from_slice(&frame.unwrap());
    }
    assert_eq!(body, vec![7; 4096]);
    response
        .send_response(http::Response::new(()), true)
        .unwrap();
    assert!(call.await.is_ok());
}

async fn missing_replies(outer_headers: bool, reset: bool) {
    let (client, mut streams) = link().await;
    let queue = Queue::new(client);
    let mut pending = Vec::new();
    for _ in 0..20 {
        let request = put("https://objects.example/bucket/key");
        let mut call = Box::pin(queue.submit(request, Pool::Small));
        assert!(futures_util::poll!(&mut call).is_pending());
        pending.push(call);
    }
    let (request, mut response) = streams.recv().await.unwrap();
    let mut input = request.into_body();
    let mut reader = wire::Reader::default();
    assert_eq!(reader.count(&mut input).await.unwrap(), pending.len());
    if !outer_headers {
        response.send_reset(PROVIDER_IO.into());
    } else {
        // Deliberately consume the entire command, so the sender sees a
        // normal write followed by a response-stream failure.
        reader
            .next(&mut input, wire::REQUEST)
            .await
            .unwrap()
            .unwrap();
        reader.start(&mut input).await.unwrap();
        let mut sender = response
            .send_response(http::Response::new(()), false)
            .unwrap();
        let fields = http::HeaderMap::new();
        let head = wire::Reply::Head {
            status: 201,
            fields: (&fields).into(),
            complete: Some(serde_bytes::Bytes::new(&[])),
        };
        sender
            .send_data(wire::pack(&(0u8, head), wire::REPLY).unwrap(), false)
            .unwrap();
        assert_eq!(pending.remove(0).await.unwrap().status().as_u16(), 201);
        if reset {
            sender.send_reset(PROVIDER_IO.into());
        } else {
            sender.send_data(Bytes::new(), true).unwrap();
        }
    }
    for call in pending {
        let Err(error) = call.await else {
            panic!("missing reply accepted")
        };
        assert!(error.is_io() && !retry::marked_permanent(&error), "{error}");
    }
}

#[tokio::test]
async fn early_provider_reset_during_a_blocked_send_is_retryable() {
    missing_replies(false, true).await;
}

#[tokio::test]
async fn missing_replies_after_outer_headers_are_retryable() {
    missing_replies(true, true).await;
    missing_replies(true, false).await;
}

#[tokio::test]
async fn successful_neighbors_keep_their_own_headers_and_bodies() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let (client, mut streams) = link().await;
    let queue = Queue::new(client);
    let request = |key| {
        Request::get(format!("{endpoint}/bucket/{key}"))
            .header("x-key", key)
            .body(SdkBody::empty())
            .unwrap()
    };
    let handle = async || {
        let mut conn = BufReader::new(listener.accept().await.unwrap().0);
        let head = header(&mut conn).await;
        let key = if head.starts_with("GET /bucket/a ") {
            "a"
        } else {
            assert!(head.starts_with("GET /bucket/b "));
            "b"
        };
        assert!(head.contains(&format!("x-key: {key}\r\n")));
        let reply = format!("HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: 1\r\nx-test: common\r\nx-test: {key}\r\n\r\n{key}");
        conn.write_all(reply.as_bytes()).await.unwrap();
    };
    let relay = async {
        let (r, s) = streams.recv().await.unwrap();
        assert_eq!(r.method(), METHOD);
        serve(provider(&endpoint, true), r.into_body(), s)
            .await
            .unwrap();
    };
    let (a, b, (), (), ()) = tokio::join!(
        queue.submit(request("a"), Pool::Small),
        queue.submit(request("b"), Pool::Small),
        handle(),
        handle(),
        relay,
    );
    for (response, key) in [(a, "a"), (b, "b")] {
        let response = response.unwrap().try_into_http1x().unwrap();
        assert_eq!(response.status(), 200);
        let values = response
            .headers()
            .get_all("x-test")
            .iter()
            .collect::<Vec<_>>();
        assert_eq!(values, ["common", key]);
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            key
        );
    }
    assert!(streams.try_recv().is_err());
}

enum LastCall {
    CancelBeforeHeaders,
    Cancel,
    FinishFirst,
    FinishLast,
}

async fn withdraw_without_credit(last: LastCall) {
    let (client, mut streams) = link().await;
    let queue = Queue::new(client);
    let mut pending = Vec::new();
    for _ in 0..28 {
        let request = put("https://objects.example/bucket/key");
        let mut call = Box::pin(queue.submit(request, Pool::Small));
        assert!(futures_util::poll!(&mut call).is_pending());
        pending.push(call);
    }
    let (request, mut response) = streams.recv().await.unwrap();
    let mut input = request.into_body();
    let mut data = input.data().await.unwrap().unwrap().to_vec();
    let end = 5 + u32::from_be_bytes(*data.first_chunk::<4>().unwrap()) as usize;
    // Allow through exactly the command and its dispatch marker, then
    // withhold all the stream and connection credit for control messages.
    while data.len() < 65_535 {
        data.extend_from_slice(&input.data().await.unwrap().unwrap());
    }
    assert_eq!(data.len(), 65_535);
    input
        .flow_control()
        .release_capacity(end - data.len())
        .unwrap();
    while data.len() < end {
        data.extend_from_slice(&input.data().await.unwrap().unwrap());
    }
    assert_eq!(data.last(), Some(&wire::START));
    let mut output = (!matches!(last, LastCall::CancelBeforeHeaders)).then(|| {
        response
            .send_response(http::Response::new(()), false)
            .unwrap()
    });
    let first = pending.remove(0);
    let late = matches!(last, LastCall::FinishLast);
    let finish = async {
        let output = output.as_mut().unwrap();
        let fields = http::HeaderMap::new();
        if late {
            // A withdrawn request may still get a reply. Counting this
            // twice would cut off the response for the one remaining call.
            let reset = wire::Reply::Reset(h2::Reason::CANCEL.into());
            output
                .send_data(wire::pack(&(1_u8, reset), wire::REPLY).unwrap(), false)
                .unwrap();
        }
        let reply = wire::Reply::Head {
            status: 200,
            fields: (&fields).into(),
            complete: (!late).then(|| serde_bytes::Bytes::new(&[])),
        };
        output
            .send_data(wire::pack(&(0_u8, reply), wire::REPLY).unwrap(), false)
            .unwrap();
        let body = first.await.unwrap().try_into_http1x().unwrap().into_body();
        if late {
            output
                .send_data(
                    wire::pack(&(0_u8, wire::Reply::End), wire::REPLY).unwrap(),
                    false,
                )
                .unwrap();
        }
        assert!(body.collect().await.unwrap().to_bytes().is_empty());
    };
    match last {
        LastCall::CancelBeforeHeaders | LastCall::Cancel => {
            drop(finish);
            tokio::task::yield_now().await;
            drop(pending);
        }
        LastCall::FinishFirst => {
            finish.await;
            drop(pending);
        }
        LastCall::FinishLast => {
            drop(pending);
            tokio::task::yield_now().await;
            finish.await;
        }
    }
    let reset = tokio::time::timeout(std::time::Duration::from_secs(3), input.data())
        .await
        .expect("reset must not wait for HTTP/2 credit")
        .unwrap()
        .unwrap_err();
    assert_eq!(reset.reason(), Some(h2::Reason::CANCEL));
}

#[tokio::test]
async fn withdrawing_every_call_after_dispatch_resets_a_stalled_stream() {
    withdraw_without_credit(LastCall::Cancel).await;
}

#[tokio::test]
async fn withdrawing_every_call_before_reply_headers_resets_a_stalled_stream() {
    withdraw_without_credit(LastCall::CancelBeforeHeaders).await;
}

#[tokio::test]
async fn withdrawing_the_remaining_calls_after_a_reply_resets_a_stalled_stream() {
    withdraw_without_credit(LastCall::FinishFirst).await;
}

#[tokio::test]
async fn the_last_reply_after_withdrawals_resets_a_stalled_stream() {
    withdraw_without_credit(LastCall::FinishLast).await;
}

#[tokio::test]
async fn cancelling_a_stalled_member_still_allows_a_large_response_to_finish() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let (client, mut streams) = link().await;
    let queue = Queue::new(client);
    let request = |key| {
        Request::get(format!("{endpoint}/bucket/{key}"))
            .body(SdkBody::empty())
            .unwrap()
    };
    let mut stalled = Box::pin(queue.submit(request("stalled"), Pool::Small));
    let mut other = Box::pin(queue.submit(request("large"), Pool::Small));
    assert!(futures_util::poll!(&mut stalled).is_pending());
    assert!(futures_util::poll!(&mut other).is_pending());
    let (r, s) = streams.recv().await.unwrap();
    let relay = serve(provider(&endpoint, true), r.into_body(), s);
    let size = 2 * WINDOW + 17;
    let service = async {
        let mut connections = Vec::new();
        for _ in 0..2 {
            let mut socket = BufReader::new(listener.accept().await.unwrap().0);
            let request = header(&mut socket).await;
            if request.starts_with("GET /bucket/stalled ") {
                connections.insert(0, socket);
            } else {
                assert!(request.starts_with("GET /bucket/large "));
                connections.push(socket);
            }
        }
        // Both provider requests have already started. Withhold the
        // second response until the cancelled one closes at the service.
        drop(stalled);
        let mut data = [0; 1];
        assert_eq!(connections[0].read(&mut data).await.unwrap(), 0);
        connections[1]
            .write_all(format!("HTTP/1.1 200 OK\r\ncontent-length: {size}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        connections[1].write_all(&vec![7; size]).await.unwrap();
    };
    let read = async {
        let response = other.await.unwrap().try_into_http1x().unwrap();
        assert_eq!(response.status(), 200);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body, vec![7; size]);
    };
    let (result, (), ()) = tokio::join!(relay, service, read);
    result.unwrap();
}
