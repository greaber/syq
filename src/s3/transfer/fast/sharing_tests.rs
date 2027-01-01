//! Whole uploads of tiny files to a service that offers HTTP/2, after the listing that negotiates
//! it.
use super::super::tests::engine;
use super::*;
use crate::s3::client::{
    for_tests::{certified, http_client_for},
    Ahead,
};
use bytes::Bytes;
use http::{Method, Request, Response};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use tokio::time::Instant;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::{server::TlsStream, TlsAcceptor};

/// How long a connection takes at least, and how much later each of a burst is ready than the
/// one before.
const CONNECT: Duration = Duration::from_millis(250);
const HANDSHAKE: Duration = Duration::from_millis(2);

/// A service that takes longer for a connection than for an upload.
#[derive(Default)]
struct Service {
    /// What the listing shows, in the order of their names.
    objects: Vec<(String, usize)>,
    /// How many requests each connection may have at once. Without that, it speaks HTTP/1.1.
    streams: Option<u32>,
    /// The uploads and checks that have come over HTTP/1.1 and over HTTP/2.
    requests: [AtomicUsize; 2],
}
impl Service {
    fn answer<B>(&self, request: &Request<B>, shared: bool) -> (Response<()>, String) {
        if *request.method() == Method::GET {
            let objects = self.objects.iter().map(|(key, size)| {
                format!("<Contents><Key>{key}</Key><Size>{size}</Size><ETag>&quot;1&quot;</ETag><LastModified>2026-01-01T00:00:00.000Z</LastModified></Contents>")
            });
            let list = format!("<ListBucketResult><IsTruncated>false</IsTruncated><KeyCount>{}</KeyCount>{}</ListBucketResult>", self.objects.len(), String::from_iter(objects));
            return (Response::new(()), list);
        }
        self.requests[usize::from(shared)].fetch_add(1, Relaxed);
        let found = request.method() == Method::PUT;
        let answer = Response::builder().status(if found { 200 } else { 404 });
        (
            answer.header("etag", "\"1\"").body(()).unwrap(),
            String::new(),
        )
    }
    async fn http2(self: Arc<Self>, stream: TlsStream<TcpStream>) {
        let mut server = h2::server::Builder::new();
        server.max_concurrent_streams(self.streams.unwrap());
        let Ok(mut connection) = server.handshake(stream).await else {
            return;
        };
        while let Some(Ok((mut request, mut respond))) = connection.accept().await {
            let service = self.clone();
            tokio::spawn(async move {
                while let Some(Ok(data)) = request.body_mut().data().await {
                    let _ = request
                        .body_mut()
                        .flow_control()
                        .release_capacity(data.len());
                }
                let (answer, body) = service.answer(&request, true);
                if let Ok(mut send) = respond.send_response(answer, false) {
                    let _ = send.send_data(Bytes::from(body), true);
                }
            });
        }
    }
    async fn http1(self: Arc<Self>, stream: TlsStream<TcpStream>) -> std::io::Result<()> {
        let mut stream = BufReader::new(stream);
        loop {
            let (mut first, mut length) = (String::new(), 0);
            if stream.read_line(&mut first).await? == 0 {
                return Ok(());
            }
            loop {
                let mut line = String::new();
                stream.read_line(&mut line).await?;
                let line = line.trim_end().to_ascii_lowercase();
                if let Some(number) = line.strip_prefix("content-length: ") {
                    length = number.parse().unwrap();
                }
                if line.is_empty() {
                    break;
                }
            }
            stream.read_exact(&mut vec![0; length]).await?;
            let mut words = first.split(' ');
            let request = Request::builder()
                .method(words.next().unwrap())
                .uri(words.next().unwrap());
            let (answer, body) = self.answer(&request.body(()).unwrap(), false);
            let head = format!(
                "HTTP/1.1 {}\r\nETag: \"1\"\r\nContent-Length: {}\r\n\r\n{body}",
                answer.status().as_u16(),
                body.len()
            );
            stream.get_mut().write_all(head.as_bytes()).await?;
            stream.get_mut().flush().await?;
        }
    }
    /// Upload files of these `sizes`. Returns whether the copy expected them to share connections.
    async fn upload(self: &Arc<Self>, sizes: impl Iterator<Item = usize>) -> bool {
        crate::raise_nofile();
        let (mut config, trust) = certified();
        if self.streams.is_none() {
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
        }
        let tls = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        let service = self.clone();
        tokio::spawn(async move {
            let mut free = Instant::now();
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                free = free.max(Instant::now() + CONNECT) + HANDSHAKE;
                let (service, tls) = (service.clone(), tls.clone());
                tokio::spawn(async move {
                    tokio::time::sleep_until(free).await;
                    let Ok(stream) = tls.accept(socket).await else {
                        return;
                    };
                    match stream.get_ref().1.alpn_protocol() {
                        Some(b"h2") => service.http2(stream).await,
                        _ => drop(service.http1(stream).await),
                    }
                });
            }
        });
        let temp = crate::test_support::tempdir().unwrap();
        let mut files = 0;
        for (i, size) in sizes.enumerate() {
            std::fs::write(temp.path().join(format!("{i:05}")), vec![1; size]).unwrap();
            files += 1;
        }
        let source = temp.path().to_str().unwrap();
        let mut engine = engine(&[
            "cp",
            "--srcs-in",
            source,
            "--to",
            "s3://bucket",
            "--into",
            "p",
        ]);
        let ahead = Ahead::anywhere();
        ahead.copying();
        let control = tuning::ControlSamples::with_ahead(ahead.clone());
        engine.tuning =
            tuning::Tuning::with_memory(&engine.options, &engine.args, control, || u64::MAX);
        engine.tuning.observe_control(Duration::from_millis(300));
        let credentials = aws_sdk_s3::config::Credentials::new("id", "secret", None, None, "test");
        let client = aws_sdk_s3::config::Builder::new()
            .behavior_version_latest()
            .region(aws_sdk_s3::config::Region::new("us-east-1"))
            .credentials_provider(credentials)
            .endpoint_url(url)
            .force_path_style(true)
            .request_checksum_calculation(
                aws_sdk_s3::config::RequestChecksumCalculation::WhenRequired,
            )
            .http_client(http_client_for(ahead, Some(trust), false));
        engine.client = aws_sdk_s3::Client::from_conf(client.build());
        let progress = Arc::get_mut(&mut engine.progress).unwrap();
        progress.object_copy = Some(Box::default());
        let engine = Arc::new(engine);
        // Its future is large for the stack of a test.
        Box::pin(engine.clone().run()).await.unwrap();
        let [alone, shared] = &self.requests;
        assert!(alone.load(Relaxed) + shared.load(Relaxed) >= files);
        engine.tuning.requests.sharing()
    }
}

/// Only a batch of uploads that can share connections starts as one. The others need one each.
#[tokio::test(flavor = "multi_thread")]
async fn only_uploads_that_share_connections_start_as_such() {
    const FILES: usize = 800;
    let tiny = || vec![4096; FILES];
    let upload = async |sizes: Vec<usize>, streams, exist: bool| {
        let objects = sizes.iter().enumerate().filter(|_| exist);
        let objects = objects.map(|(i, size)| (format!("p/{i:05}"), *size));
        let service = Arc::new(Service {
            objects: objects.collect(),
            streams,
            ..Service::default()
        });
        let shares = service.upload(sizes.into_iter()).await;
        (shares, service.requests[1].load(Relaxed))
    };
    // Most really share. On a busy machine, some wait for that too long and go alone.
    let (shares, shared) = upload(tiny(), Some(100), false).await;
    assert!(shares && shared > FILES / 2, "{shared}");

    let others = [
        // HTTP/1.1, or few requests for each connection.
        upload(tiny(), None, false),
        upload(tiny(), Some(32), false),
        // Empty files, some larger ones, and those that may be there already.
        upload(vec![0; FILES], Some(100), false),
        upload(
            [4096, 4096, 4096, 20_000].repeat(FILES / 4),
            Some(100),
            false,
        ),
        upload(tiny(), Some(100), true),
    ];
    let others = futures_util::future::join_all(others).await;
    let others = Vec::from_iter(others.into_iter().map(|(shares, ..)| shares));
    assert_eq!(others, [false; 5]);
}
