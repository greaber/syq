use super::*;
use http_body::Body as _;
use http_body_util::BodyExt as _;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};

const SECRET: &str = "secret-key";
const TOKEN: &str = "session/token+with=specials";

fn credentials() -> Credentials {
    Credentials::new("AKIDEXAMPLE", SECRET, Some(TOKEN.into()), None, "test")
}

fn sdk(endpoint: Option<&str>, region: &str) -> aws_sdk_s3::Client {
    let mut config = aws_sdk_s3::config::Builder::new()
        .behavior_version_latest()
        .region(aws_sdk_s3::config::Region::new(region.to_owned()))
        .credentials_provider(credentials());
    if let Some(endpoint) = endpoint {
        config = config.endpoint_url(endpoint).force_path_style(true);
    }
    aws_sdk_s3::Client::from_conf(config.build())
}

/// A direct client for the bucket `bucket` at `endpoint`, signing with
/// [`credentials`] from `provider`.
fn client_with(
    endpoint: &str,
    settings: Settings,
    provider: SharedCredentialsProvider,
    outage: Option<Arc<Outage>>,
    cancellation: Arc<Cancellation>,
) -> Client {
    Client::new(
        sdk(Some(endpoint), "us-east-1"),
        "bucket",
        (
            vec![Header("x-tigris-consistent".into(), "true".into())],
            vec![Header("x-syq-write-probe".into(), "1".into())],
        ),
        provider,
        settings,
        endpoint.starts_with("http:"),
        None,
        cancellation,
        outage,
    )
    .unwrap()
}

fn client(endpoint: &str, settings: Settings) -> Client {
    client_with(
        endpoint,
        settings,
        SharedCredentialsProvider::new(credentials()),
        None,
        Arc::default(),
    )
}

fn put<'a>(key: &'a str, body: &'static [u8]) -> Put<'a> {
    Put {
        key,
        body: SdkBody::from(body),
        length: body.len() as u64,
        content_md5: None,
        checksum_sha256: None,
        metadata: None,
        if_none_match: false,
        part: None,
    }
}

fn get(key: &str) -> Get<'_> {
    Get {
        key,
        range: None,
        if_match: None,
        version_id: None,
    }
}

/// One request as the loopback server received it.
#[derive(Clone, Debug)]
struct Received {
    method: String,
    target: String,
    version: http::Version,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}
impl Received {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

struct Reply {
    bytes: Vec<u8>,
    close: bool,
}

fn reply(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Reply {
    let mut bytes = format!("HTTP/1.1 {status}\r\ncontent-length: {}\r\n", body.len());
    for (name, value) in headers {
        bytes.push_str(&format!("{name}: {value}\r\n"));
    }
    bytes.push_str("\r\n");
    let mut bytes = bytes.into_bytes();
    bytes.extend_from_slice(body);
    Reply {
        bytes,
        close: false,
    }
}

struct Server {
    endpoint: String,
    received: Arc<Mutex<Vec<Received>>>,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Server {
    fn requests(&self) -> Vec<Received> {
        self.received.lock().unwrap().clone()
    }
}

/// An HTTP/1.1 loopback server that keeps connections open and answers each
/// request with `respond`.
async fn server(respond: impl Fn(&Received) -> Reply + Send + Sync + 'static) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let received = Arc::new(Mutex::new(Vec::new()));
    let respond = Arc::new(respond);
    let log = received.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            let (respond, log) = (respond.clone(), log.clone());
            tokio::spawn(async move {
                let mut socket = BufReader::new(socket);
                while let Some(request) = read_request(&mut socket).await {
                    log.lock().unwrap().push(request.clone());
                    let reply = respond(&request);
                    if socket.get_mut().write_all(&reply.bytes).await.is_err() || reply.close {
                        return;
                    }
                }
            });
        }
    });
    Server {
        endpoint,
        received,
        task,
    }
}

async fn read_head(socket: &mut BufReader<TcpStream>) -> Option<(String, Vec<(String, String)>)> {
    let mut first = String::new();
    if socket.read_line(&mut first).await.ok()? == 0 {
        return None;
    }
    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        socket.read_line(&mut line).await.ok()?;
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':')?;
        headers.push((name.to_ascii_lowercase(), value.trim().to_owned()));
    }
    Some((first.trim_end().to_owned(), headers))
}

async fn read_request(socket: &mut BufReader<TcpStream>) -> Option<Received> {
    let (first, headers) = read_head(socket).await?;
    let mut parts = first.split(' ');
    let (method, target) = (parts.next()?.to_owned(), parts.next()?.to_owned());
    let length = headers
        .iter()
        .find(|(n, _)| n == "content-length")
        .map_or(0, |(_, v)| v.parse().unwrap());
    let mut body = vec![0; length];
    socket.read_exact(&mut body).await.ok()?;
    Some(Received {
        method,
        target,
        version: http::Version::HTTP_11,
        headers,
        body,
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Check `request`'s SigV4 signature as a server does, independently of
/// aws-sigv4: the canonical path is the decoded path encoded again, so a
/// key escaped differently from S3's rules fails here.
fn verify_signature(request: &Received) {
    use aws_lc_rs::hmac;
    use sha2::Digest as _;
    let authorization = request.header("authorization").expect("signed");
    let fields = authorization
        .strip_prefix("AWS4-HMAC-SHA256 ")
        .expect("SigV4");
    let field = |name: &str| {
        fields
            .split(", ")
            .find_map(|f| f.strip_prefix(name))
            .unwrap_or_else(|| panic!("{name} in {authorization}"))
    };
    let credential = field("Credential=");
    let signed = field("SignedHeaders=");
    let signature = field("Signature=");
    let (_, scope) = credential.split_once('/').unwrap();
    let date = request.header("x-amz-date").expect("dated");
    let (path, query) = request
        .target
        .split_once('?')
        .unwrap_or((&request.target, ""));
    let decoded = percent_encoding::percent_decode_str(path).collect::<Vec<u8>>();
    let canonical_path = percent_encoding::percent_encode(&decoded, KEY).to_string();
    let mut query = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            let canonical = |text: &str| {
                let decoded = percent_encoding::percent_decode_str(text).collect::<Vec<u8>>();
                percent_encoding::percent_encode(&decoded, QUERY).to_string()
            };
            (canonical(name), canonical(value))
        })
        .collect::<Vec<_>>();
    query.sort();
    let query = query
        .iter()
        .map(|(n, v)| format!("{n}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let headers = signed
        .split(';')
        .map(|name| {
            let value = request
                .header(name)
                .unwrap_or_else(|| panic!("signed header {name} sent"));
            format!(
                "{name}:{}\n",
                value.split_whitespace().collect::<Vec<_>>().join(" ")
            )
        })
        .collect::<String>();
    let payload = request
        .header("x-amz-content-sha256")
        .expect("payload hash");
    let canonical = [
        request.method.as_str(),
        &canonical_path,
        &query,
        &headers,
        signed,
        payload,
    ]
    .join("\n");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{date}\n{scope}\n{}",
        hex(&sha2::Sha256::digest(canonical.as_bytes()))
    );
    let mut key = format!("AWS4{SECRET}").into_bytes();
    for part in scope.split('/') {
        key = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &key), part.as_bytes())
            .as_ref()
            .to_vec();
    }
    let expected = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &key), to_sign.as_bytes());
    assert_eq!(signature, hex(expected.as_ref()), "{canonical}");
}

const ODD_KEY: &str = "dir/a b+c!$&'()*,;=:@[]{}|^`\"<>%41~._-é/../x//y?#";

/// PUT and UploadPart requests carry a valid SigV4 signature over the
/// session token, the body headers and the escaped key and upload ID, and
/// the object-writing header only on the PUT.
#[tokio::test]
async fn requests_are_signed_with_the_session_token_and_escaped_names() {
    let server = server(|_| reply("200 OK", &[("etag", "\"tag\"")], b"")).await;
    let client = client(&server.endpoint, Settings::default());
    let output = client
        .put_object(Put {
            content_md5: Some("md5==".into()),
            metadata: Some(HashMap::from([("syq-mode".into(), "420".into())])),
            if_none_match: true,
            ..put(ODD_KEY, b"hello")
        })
        .await
        .unwrap();
    assert_eq!(output.e_tag(), Some("\"tag\""));
    client
        .upload_part(Put {
            part: Some(("upload+id/with=specials", 7)),
            ..put(ODD_KEY, b"part")
        })
        .await
        .unwrap();
    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    for request in &requests {
        verify_signature(request);
        assert_eq!(request.header("x-amz-security-token"), Some(TOKEN));
        assert!(request
            .header("authorization")
            .unwrap()
            .contains("x-amz-security-token"));
        assert_eq!(
            request.header("x-amz-content-sha256"),
            Some("UNSIGNED-PAYLOAD")
        );
        assert_eq!(request.header("x-tigris-consistent"), Some("true"));
        let path = request.target.split('?').next().unwrap();
        assert_eq!(
            percent_encoding::percent_decode_str(path)
                .decode_utf8()
                .unwrap(),
            format!("/bucket/{ODD_KEY}")
        );
    }
    let (put, part) = (&requests[0], &requests[1]);
    assert_eq!(put.body, b"hello");
    assert_eq!(put.header("content-length"), Some("5"));
    assert_eq!(put.header("content-md5"), Some("md5=="));
    assert_eq!(put.header("if-none-match"), Some("*"));
    assert_eq!(put.header("x-amz-meta-syq-mode"), Some("420"));
    assert_eq!(put.header("x-syq-write-probe"), Some("1"));
    assert_eq!(part.body, b"part");
    assert_eq!(part.header("x-syq-write-probe"), None);
    assert!(part
        .target
        .ends_with("?partNumber=7&uploadId=upload%2Bid%2Fwith%3Dspecials"));
}

/// The path of a direct request is the one the SDK sends for the same key.
#[tokio::test]
async fn keys_are_escaped_as_the_sdk_escapes_them() {
    let sdk = sdk(Some("http://127.0.0.1:9"), "us-east-1");
    let endpoint = Endpoint::capture(&sdk, "bucket").await.unwrap();
    for key in [
        ODD_KEY,
        "plain",
        "/leading",
        "trailing/",
        "a%2Fb",
        "日本語 キー",
        "\u{7f}\t",
    ] {
        let (uri, _) = signed_probe(&sdk, "bucket", key).await.unwrap();
        let sdk_path = uri.split('?').next().unwrap();
        let ours = request(
            &endpoint,
            Method::GET,
            key,
            "",
            HeaderMap::new(),
            SdkBody::empty(),
        )
        .unwrap();
        assert_eq!(ours.uri().to_string(), sdk_path, "{key:?}");
    }
}

/// The endpoint and signing scope follow the SDK: path-style for a custom
/// endpoint, virtual hosted-style on AWS, and the region the SDK signs for.
#[tokio::test]
async fn the_endpoint_comes_from_the_sdk() {
    let custom = Endpoint::capture(&sdk(Some("http://127.0.0.1:9"), "auto"), "b")
        .await
        .unwrap();
    assert_eq!(
        custom,
        Endpoint {
            base: "http://127.0.0.1:9/b".into(),
            region: "auto".into(),
            service: "s3".into(),
        }
    );
    let aws = Endpoint::capture(&sdk(None, "eu-west-3"), "my-bucket")
        .await
        .unwrap();
    assert_eq!(
        aws,
        Endpoint {
            base: "https://my-bucket.s3.eu-west-3.amazonaws.com".into(),
            region: "eu-west-3".into(),
            service: "s3".into(),
        }
    );
    let signed = |authorization: &str| vec![("authorization".to_owned(), authorization.to_owned())];
    let probe = format!("https://h/{PROBE_KEY}?x-id=GetObject");
    for (headers, error) in [
        (
            signed("AWS4-ECDSA-P256-SHA256 Credential=a/b/s3/aws4_request"),
            "only SigV4",
        ),
        (
            vec![("x-amz-s3session-token".into(), "t".into())],
            "directory buckets",
        ),
        (signed("AWS4-HMAC-SHA256 Credential=a/b"), "only SigV4"),
    ] {
        let parsed = Endpoint::parse(&probe, &headers).unwrap_err();
        assert!(parsed.to_string().contains(error), "{parsed}");
    }
    assert!(Endpoint::parse(
        "https://h/other",
        &signed("AWS4-HMAC-SHA256 Credential=a/20260101/r/s3/aws4_request, SignedHeaders=host")
    )
    .is_err());
}

/// Frames of `sizes` bytes, in order, from `data`.
fn framed(data: &'static [u8], sizes: &[usize]) -> SdkBody {
    let mut frames = Vec::new();
    let mut offset = 0;
    for &size in sizes.iter().cycle() {
        if offset >= data.len() {
            break;
        }
        let end = (offset + size).min(data.len());
        frames.push(Ok::<_, BoxError>(Frame::data(Bytes::from_static(
            &data[offset..end],
        ))));
        offset = end;
    }
    SdkBody::from_body_1_x(http_body_util::StreamBody::new(futures_util::stream::iter(
        frames,
    )))
}

fn data(length: usize) -> &'static [u8] {
    let bytes: Vec<u8> = (0..length).map(|i| (i * 7 + i / 251) as u8).collect();
    Box::leak(bytes.into_boxed_slice())
}

/// The trailer body is the SDK's own aws-chunked encoding with a CRC32
/// trailer, byte for byte, whatever frames the file body yields.
#[tokio::test]
async fn aws_chunked_bodies_match_the_sdk_encoding() {
    use aws_runtime::content_encoding::{AwsChunkedBody, AwsChunkedBodyOptions};
    for length in [
        0,
        1,
        AWS_CHUNK as usize - 1,
        AWS_CHUNK as usize,
        AWS_CHUNK as usize + 1,
        (1 << 20) + 12345,
    ] {
        let data = data(length);
        let checksum = aws_smithy_checksums::ChecksumAlgorithm::Crc32.into_impl();
        let trailer = aws_smithy_checksums::http::HttpChecksum::size(&*checksum);
        let options = AwsChunkedBodyOptions::new(length as u64, vec![trailer])
            .with_chunk_size(AWS_CHUNK as usize);
        assert_eq!(
            encoded_length(length as u64, trailer),
            options.encoded_length()
        );
        let sdk = AwsChunkedBody::new(
            aws_smithy_checksums::body::calculate::ChecksumBody::new(SdkBody::from(data), checksum),
            options,
        )
        .collect()
        .await
        .unwrap()
        .to_bytes();
        for sizes in [&[1 << 20][..], &[1000, 70_000, 3][..]] {
            let body = Chunked::new(framed(data, sizes), length as u64);
            assert_eq!(body.size_hint().exact(), Some(sdk.len() as u64));
            let ours = body.collect().await.unwrap().to_bytes();
            let first = ours.iter().zip(sdk.iter()).position(|(a, b)| a != b);
            assert!(
                ours == sdk,
                "length {length}, frames {sizes:?}: {} vs {} bytes, first difference at {first:?}: ours {:?}, sdk {:?}",
                ours.len(),
                sdk.len(),
                String::from_utf8_lossy(&ours[ours.len().saturating_sub(60)..]),
                String::from_utf8_lossy(&sdk[sdk.len().saturating_sub(60)..]),
            );
        }
    }
}

/// A source shorter or longer than its declared length fails the upload
/// rather than send a body the trailer misdescribes.
#[tokio::test]
async fn aws_chunked_bodies_reject_a_source_of_another_length() {
    let data = data(100_000);
    for (declared, expected) in [(100_001, "ended before"), (99_999, "exceeded")] {
        let result = Chunked::new(framed(data, &[4096]), declared)
            .collect()
            .await;
        let Err(error) = result else {
            panic!("a source of {declared} bytes was accepted")
        };
        let message = error.to_string();
        assert!(message.contains(expected), "{message}");
    }
}

/// A trailer upload reads its body once, sends the headers aws-chunked
/// encoding needs, and its trailer holds the CRC32 of the bytes sent.
#[tokio::test]
async fn trailer_uploads_send_the_crc32_of_the_bytes_once_read() {
    let server = server(|_| reply("200 OK", &[("etag", "\"t\"")], b"")).await;
    let client = client(
        &server.endpoint,
        Settings {
            trailer: true,
            ..Settings::default()
        },
    );
    let data = data(300_000);
    let pulled = Arc::new(AtomicU64::new(0));
    let counted = pulled.clone();
    let body = framed(data, &[1 << 20]).map(move |body| {
        let counted = counted.clone();
        SdkBody::from_body_1_x(http_body_util::BodyExt::map_frame(body, move |frame| {
            if let Some(data) = frame.data_ref() {
                counted.fetch_add(data.len() as u64, Relaxed);
            }
            frame
        }))
    });
    client
        .put_object(Put {
            body,
            length: data.len() as u64,
            ..put("k", b"")
        })
        .await
        .unwrap();
    assert_eq!(pulled.load(Relaxed), data.len() as u64);
    let request = &server.requests()[0];
    verify_signature(request);
    assert_eq!(
        request.header("x-amz-content-sha256"),
        Some("STREAMING-UNSIGNED-PAYLOAD-TRAILER")
    );
    assert_eq!(request.header("content-encoding"), Some("aws-chunked"));
    assert_eq!(
        request.header("x-amz-decoded-content-length"),
        Some("300000")
    );
    assert_eq!(
        request.header("x-amz-trailer"),
        Some("x-amz-checksum-crc32")
    );
    // Decode the chunks and check the trailer against the decoded bytes.
    let mut rest = &request.body[..];
    let mut decoded = Vec::new();
    loop {
        let line = rest.iter().position(|&b| b == b'\r').unwrap();
        let size = usize::from_str_radix(std::str::from_utf8(&rest[..line]).unwrap(), 16).unwrap();
        rest = &rest[line + 2..];
        if size == 0 {
            break;
        }
        decoded.extend_from_slice(&rest[..size]);
        assert_eq!(&rest[size..size + 2], b"\r\n");
        rest = &rest[size + 2..];
    }
    assert_eq!(decoded, data);
    let mut checksum = aws_smithy_checksums::ChecksumAlgorithm::Crc32.into_impl();
    checksum.update(data);
    let expected = format!(
        "x-amz-checksum-crc32:{}\r\n\r\n",
        checksum.header_value().to_str().unwrap()
    );
    assert_eq!(std::str::from_utf8(rest).unwrap(), expected);
}

/// A GET body that ends before its Content-Length fails, and so does one
/// that runs past it.
#[tokio::test]
async fn truncated_and_overlong_bodies_fail() {
    let server = server(|_| Reply {
        bytes: b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\netag: \"e\"\r\n\r\n0123456789".to_vec(),
        close: true,
    })
    .await;
    let output = client(&server.endpoint, Settings::default())
        .get_object(get("k"))
        .await
        .unwrap();
    assert_eq!(output.content_length(), Some(100));
    assert!(output.body.collect().await.is_err());
    let long = Exact {
        body: SdkBody::from(&b"twenty bytes of body"[..]),
        remaining: 10,
    };
    let error = long.collect().await.unwrap_err();
    assert!(error.to_string().contains("exceeded"), "{error}");
    let short = Exact {
        body: SdkBody::from(&b"short"[..]),
        remaining: 10,
    };
    let error = short.collect().await.unwrap_err();
    assert!(error.to_string().contains("5 bytes short"), "{error}");
}

/// A full-object checksum in the response is checked against the body; a
/// multipart object's checksum of checksums is not.
#[tokio::test]
async fn full_object_checksums_are_validated() {
    let mut crc = aws_smithy_checksums::ChecksumAlgorithm::Crc32.into_impl();
    crc.update(b"body");
    let right: &'static str = Box::leak(crc.header_value().to_str().unwrap().to_owned().into());
    let server = server(move |request| {
        assert_eq!(request.header("x-amz-checksum-mode"), Some("ENABLED"));
        let checksum = match request.target.as_str() {
            "/bucket/right" => right,
            "/bucket/wrong" => "AAAAAA==",
            _ => "AAAAAA==-3",
        };
        reply("200 OK", &[("x-amz-checksum-crc32", checksum)], b"body")
    })
    .await;
    let client = client(&server.endpoint, Settings::default());
    for (key, valid) in [("right", true), ("wrong", false), ("parts", true)] {
        let output = client.get_object(get(key)).await.unwrap();
        assert_eq!(output.body.collect().await.is_ok(), valid, "{key}");
    }
}

/// A successful GET carries what downloads check: length, range, ETag,
/// version, modification time and syq's metadata.
#[tokio::test]
async fn get_outputs_carry_the_response_headers() {
    let server = server(|request| {
        assert_eq!(request.header("range"), Some("bytes=2-5"));
        assert_eq!(request.header("if-match"), Some("\"e\""));
        assert!(request.target.ends_with("?versionId=v%2B1"));
        verify_signature(request);
        reply(
            "206 Partial Content",
            &[
                ("content-range", "bytes 2-5/10"),
                ("etag", "\"e\""),
                ("x-amz-version-id", "v+1"),
                ("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT"),
                ("x-amz-meta-syq-format", "1"),
                ("x-amz-meta-syq-kind", "file"),
            ],
            b"2345",
        )
    })
    .await;
    let output = client(&server.endpoint, Settings::default())
        .get_object(Get {
            key: "k",
            range: Some("bytes=2-5".into()),
            if_match: Some("\"e\"".into()),
            version_id: Some("v+1".into()),
        })
        .await
        .unwrap();
    assert_eq!(output.content_length(), Some(4));
    assert_eq!(output.content_range(), Some("bytes 2-5/10"));
    assert_eq!(output.e_tag(), Some("\"e\""));
    assert_eq!(output.version_id(), Some("v+1"));
    assert_eq!(output.last_modified().unwrap().secs(), 1445412480);
    let metadata = output.metadata().unwrap();
    assert_eq!(metadata.get("syq-kind").map(String::as_str), Some("file"));
    assert_eq!(output.body.collect().await.unwrap().into_bytes(), "2345");
}

/// Error responses become the SDK's service errors, which the copy's retry
/// loops classify as they classify the SDK's own: throttling and server
/// errors are retried, with any Retry-After hint, and count as throttling;
/// a denial is final; checksum codes keep their meaning.
#[tokio::test]
async fn error_statuses_map_as_the_sdk_maps_them() {
    let error = |code: &str| {
        format!("<?xml version=\"1.0\"?><Error><Code>{code}</Code><Message>m</Message></Error>")
    };
    let server = server(move |request| match request.target.as_str() {
        "/bucket/429" => reply("429 Too Many Requests", &[("retry-after", "3")], b""),
        "/bucket/503" => reply("503 Slow Down", &[], error("SlowDown").as_bytes()),
        "/bucket/500" => reply(
            "500 Internal Server Error",
            &[],
            error("InternalError").as_bytes(),
        ),
        "/bucket/403" => reply("403 Forbidden", &[], error("AccessDenied").as_bytes()),
        "/bucket/digest" => reply("400 Bad Request", &[], error("BadDigest").as_bytes()),
        "/bucket/md5" => reply("400 Bad Request", &[], error("InvalidRequest").as_bytes()),
        _ => reply("404 Not Found", &[], error("NoSuchKey").as_bytes()),
    })
    .await;
    let outage = Arc::new(Outage::default());
    let client = client_with(
        &server.endpoint,
        Settings::default(),
        SharedCredentialsProvider::new(credentials()),
        Some(outage.clone()),
        Arc::default(),
    );
    use crate::s3::transfer::retryable;
    use aws_sdk_s3::error::ProvideErrorMetadata as _;
    for (key, retry, code) in [
        ("429", true, None),
        ("503", true, Some("SlowDown")),
        ("500", true, Some("InternalError")),
        ("403", false, Some("AccessDenied")),
        ("digest", false, Some("BadDigest")),
        ("md5", false, Some("InvalidRequest")),
    ] {
        let error = client.put_object(put(key, b"x")).await.unwrap_err();
        assert_eq!(retryable(&error), retry, "{key}");
        assert_eq!(error.code(), code, "{key}");
        assert_eq!(
            error.raw_response().unwrap().status().as_u16().to_string(),
            key.parse::<u16>().map_or("400".into(), |s| s.to_string()),
        );
        assert!(!crate::s3::retry::permanent(&error));
    }
    let error = client.put_object(put("429", b"x")).await.unwrap_err();
    assert_eq!(
        crate::s3::retry::server_delay(error.raw_response().unwrap()),
        Some(Duration::from_secs(3))
    );
    let digest = client.put_object(put("digest", b"x")).await.unwrap_err();
    assert_eq!(crate::s3::checksum::corrupted(&digest), Some("BadDigest"));
    let md5 = client.put_object(put("md5", b"x")).await.unwrap_err();
    assert!(crate::s3::checksum::requires_checksum(&md5));
    let missing = client.get_object(get("missing")).await.unwrap_err();
    assert_eq!(missing.code(), Some("NoSuchKey"));
    assert!(!retryable(&missing));
    // The 429 twice and the 503 asked the client to slow down.
    assert_eq!(outage.throttled_responses(), 3);
}

/// A body error marked permanent, such as a source file that changed, ends
/// the upload without retries, as it does through the SDK.
#[tokio::test]
async fn a_body_can_mark_its_error_permanent() {
    struct Failing;
    impl http_body::Body for Failing {
        type Data = Bytes;
        type Error = BoxError;
        fn poll_frame(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
            Poll::Ready(Some(Err(Box::new(std::io::Error::other(
                crate::s3::retry::Permanent::new(anyhow::anyhow!("source changed")),
            )))))
        }
    }
    let server = server(|_| reply("200 OK", &[], b"")).await;
    let client = client(&server.endpoint, Settings::default());
    let error = client
        .put_object(Put {
            body: SdkBody::from_body_1_x(Failing),
            length: 1024,
            ..put("k", b"")
        })
        .await
        .unwrap_err();
    assert!(crate::s3::retry::permanent(&error));
    assert!(!crate::s3::transfer::retryable(&error));
    let message = format!(
        "{}",
        aws_smithy_types::error::display::DisplayErrorContext(&error)
    );
    assert!(message.contains("source changed"), "{message}");
}

/// Cancelling the copy stops a request waiting for its response and a
/// response body still arriving.
#[tokio::test]
async fn cancellation_stops_requests_and_bodies() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let accepted = tokio::spawn(async move {
        let mut sockets = Vec::new();
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = BufReader::new(socket);
            let request = read_request(&mut socket).await.unwrap();
            if request.target.ends_with("/body") {
                socket
                    .get_mut()
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 1000\r\n\r\nabc")
                    .await
                    .unwrap();
            }
            sockets.push(socket);
        }
    });
    let cancellation = Arc::new(Cancellation::default());
    let client = client_with(
        &endpoint,
        Settings::default(),
        SharedCredentialsProvider::new(credentials()),
        None,
        cancellation.clone(),
    );
    let output = client.get_object(get("body")).await.unwrap();
    let waiting = client.get_object(get("silent"));
    tokio::pin!(waiting);
    assert!(
        tokio::time::timeout(Duration::from_millis(200), &mut waiting)
            .await
            .is_err()
    );
    cancellation.cancel();
    let error = waiting.await.unwrap_err();
    let message = format!(
        "{}",
        aws_smithy_types::error::display::DisplayErrorContext(&error)
    );
    assert!(message.contains("cancelled"), "{message}");
    let error = output.body.collect().await.unwrap_err();
    let message = format!(
        "{}",
        aws_smithy_types::error::display::DisplayErrorContext(&error)
    );
    assert!(message.contains("cancelled"), "{message}");
    accepted.abort();
}

/// Credentials are fetched once while they stay valid, and again when they
/// are about to expire.
#[tokio::test]
async fn credentials_are_reused_until_they_near_expiry() {
    #[derive(Debug)]
    struct Counting(AtomicUsize, Option<SystemTime>);
    impl ProvideCredentials for Counting {
        fn provide_credentials<'a>(
            &'a self,
        ) -> aws_credential_types::provider::future::ProvideCredentials<'a>
        where
            Self: 'a,
        {
            self.0.fetch_add(1, Relaxed);
            aws_credential_types::provider::future::ProvideCredentials::ready(Ok(Credentials::new(
                "AKIDEXAMPLE",
                SECRET,
                None,
                self.1,
                "counting",
            )))
        }
    }
    let server = server(|request| {
        verify_signature(request);
        reply("200 OK", &[], b"")
    })
    .await;
    for (expiry, fetches) in [
        (None, 1),
        (Some(SystemTime::now() + Duration::from_secs(3600)), 1),
        (Some(SystemTime::now() + Duration::from_secs(30)), 3),
    ] {
        let provider = Arc::new(Counting(AtomicUsize::new(0), expiry));
        let client = client_with(
            &server.endpoint,
            Settings::default(),
            SharedCredentialsProvider::new(CountingRef(provider.clone())),
            None,
            Arc::default(),
        );
        for _ in 0..3 {
            client.put_object(put("k", b"x")).await.unwrap();
        }
        assert_eq!(provider.0.load(Relaxed), fetches, "{expiry:?}");
    }
    #[derive(Debug)]
    struct CountingRef(Arc<Counting>);
    impl ProvideCredentials for CountingRef {
        fn provide_credentials<'a>(
            &'a self,
        ) -> aws_credential_types::provider::future::ProvideCredentials<'a>
        where
            Self: 'a,
        {
            self.0.provide_credentials()
        }
    }
}

/// With HTTP/2 on, a plain-HTTP endpoint is spoken to in HTTP/2 from the
/// start, and uploads and downloads round-trip.
#[tokio::test]
async fn http2_round_trips() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let received = Arc::new(Mutex::new(Vec::new()));
    let log = received.clone();
    let task = tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let log = log.clone();
            tokio::spawn(async move {
                let mut connection = h2::server::handshake(socket).await.unwrap();
                while let Some(Ok((request, mut respond))) = connection.accept().await {
                    let log = log.clone();
                    tokio::spawn(async move {
                        let (parts, mut body) = request.into_parts();
                        let mut data = Vec::new();
                        while let Some(chunk) = body.data().await {
                            let chunk = chunk.unwrap();
                            body.flow_control().release_capacity(chunk.len()).unwrap();
                            data.extend_from_slice(&chunk);
                        }
                        let received = Received {
                            method: parts.method.to_string(),
                            target: parts.uri.path().to_owned(),
                            version: parts.version,
                            headers: parts
                                .headers
                                .iter()
                                .map(|(n, v)| (n.to_string(), v.to_str().unwrap().to_owned()))
                                .collect(),
                            body: data.clone(),
                        };
                        log.lock().unwrap().push(received);
                        let reply = if parts.method == Method::GET {
                            b"from h2".to_vec()
                        } else {
                            Vec::new()
                        };
                        let response = http::Response::builder()
                            .status(200)
                            .header("etag", "\"h2\"")
                            .header("content-length", reply.len())
                            .body(())
                            .unwrap();
                        let mut send = respond.send_response(response, reply.is_empty()).unwrap();
                        if !reply.is_empty() {
                            send.send_data(reply.into(), true).unwrap();
                        }
                    });
                }
            });
        }
    });
    let client = client(
        &endpoint,
        Settings {
            http2: true,
            ..Settings::default()
        },
    );
    let output = client.put_object(put("up", b"via h2")).await.unwrap();
    assert_eq!(output.e_tag(), Some("\"h2\""));
    let output = client.get_object(get("down")).await.unwrap();
    assert_eq!(output.body.collect().await.unwrap().into_bytes(), "from h2");
    let received = received.lock().unwrap().clone();
    assert_eq!(received.len(), 2);
    for request in &received {
        assert_eq!(request.version, http::Version::HTTP_2);
        assert!(request.header("authorization").is_some());
    }
    assert_eq!(received[0].body, b"via h2");
    task.abort();
}

static ZEROS: [u8; 1 << 20] = [0; 1 << 20];
const STREAMED: u64 = 96 << 20;
/// Far less than the object: what socket buffers and a few chunks may hold.
const AHEAD: u64 = 16 << 20;

/// A large upload is pulled from its source only as the server reads it,
/// and a large download arrives only as the reader takes it: neither is
/// held in memory whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bodies_stream_within_bounded_memory() {
    struct Generated(u64, Arc<AtomicU64>);
    impl http_body::Body for Generated {
        type Data = Bytes;
        type Error = BoxError;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
            if self.0 == 0 {
                return Poll::Ready(None);
            }
            let n = self.0.min(ZEROS.len() as u64);
            self.0 -= n;
            self.1.fetch_add(n, Relaxed);
            Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(
                &ZEROS[..n as usize],
            )))))
        }
    }
    // Small fixed socket buffers, so that the kernel cannot hide unbounded
    // buffering (loopback autotuning may grow them to tens of megabytes).
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(256 << 10).unwrap();
    socket.set_send_buffer_size(256 << 10).unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(1).unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let produced = Arc::new(AtomicU64::new(0));
    let (consumed, ahead) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let (server_consumed, server_ahead, server_produced) =
        (consumed.clone(), ahead.clone(), produced.clone());
    let task = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut socket = BufReader::new(socket);
        // The upload: read slowly, noting how far the source ran ahead.
        let (_, headers) = read_head(&mut socket).await.unwrap();
        assert!(headers.contains(&("content-length".into(), STREAMED.to_string())));
        let mut buffer = vec![0; 256 << 10];
        let mut read = 0;
        while read < STREAMED {
            let n = socket
                .read(&mut buffer[..(STREAMED - read).min(256 << 10) as usize])
                .await
                .unwrap();
            read += n as u64;
            server_consumed.store(read, Relaxed);
            let ahead = server_produced.load(Relaxed) - read;
            server_ahead.fetch_max(ahead, Relaxed);
            tokio::time::sleep(Duration::from_micros(500)).await;
        }
        socket
            .get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
            .await
            .unwrap();
        // The download: write as fast as the socket takes it.
        read_head(&mut socket).await.unwrap();
        socket
            .get_mut()
            .write_all(format!("HTTP/1.1 200 OK\r\ncontent-length: {STREAMED}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut written = 0;
        while written < STREAMED {
            socket.get_mut().write_all(&ZEROS).await.unwrap();
            written += ZEROS.len() as u64;
            server_produced.store(written, Relaxed);
        }
    });
    let client = client(
        &endpoint,
        Settings {
            socket_buffer: Some(256 << 10),
            ..Settings::default()
        },
    );
    client
        .put_object(Put {
            body: SdkBody::from_body_1_x(Generated(STREAMED, produced.clone())),
            length: STREAMED,
            ..put("big", b"")
        })
        .await
        .unwrap();
    let upload_ahead = ahead.load(Relaxed);
    assert!(
        upload_ahead < AHEAD,
        "the upload ran {upload_ahead} bytes ahead"
    );
    produced.store(0, Relaxed);
    let mut body = client.get_object(get("big")).await.unwrap().body;
    let (mut taken, mut download_ahead) = (0u64, 0u64);
    while let Some(bytes) = body.next().await {
        taken += bytes.unwrap().len() as u64;
        download_ahead = download_ahead.max(produced.load(Relaxed).saturating_sub(taken));
        tokio::time::sleep(Duration::from_micros(200)).await;
    }
    assert_eq!(taken, STREAMED);
    assert!(
        download_ahead < AHEAD,
        "the download ran {download_ahead} bytes ahead"
    );
    task.await.unwrap();
}
