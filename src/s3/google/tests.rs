use super::*;
use aws_sdk_s3::config::{Builder, Region, RequestChecksumCalculation};
use aws_smithy_runtime_api::client::{
    http::{http_client_fn, HttpConnector, HttpConnectorFuture, SharedHttpConnector},
    orchestrator::HttpResponse,
};
use aws_smithy_types::body::SdkBody;

/// The SHA-256 of nothing.
const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn credentials() -> Credentials {
    Credentials::new("fixture-key", "fixture-secret", None, None, "test")
}

/// The signature was made by a separate program, whose requests Google accepts.
#[test]
fn a_signature_is_what_google_expects() {
    let headers = BTreeMap::from([
        ("content-type", "text/plain"),
        ("host", "storage.googleapis.com"),
        ("x-goog-content-sha256", "UNSIGNED-PAYLOAD"),
        ("x-goog-date", "20261231T235959Z"),
        ("x-goog-if-generation-match", "0"),
        ("x-goog-meta-note", " two  words\tmore "),
    ]);
    let time = headers["x-goog-date"];
    let path = "/bucket/a%20b/c%2Bd";
    assert_eq!(
        sign(("PUT", path, ""), &headers, time, "auto", &credentials()).unwrap(),
        "GOOG4-HMAC-SHA256 Credential=fixture-key/20261231/auto/storage/goog4_request, \
         SignedHeaders=content-type;host;x-goog-content-sha256;x-goog-date;\
         x-goog-if-generation-match;x-goog-meta-note, \
         Signature=0c48a057d4a81f1fc1a8ee2f2fbc76c17444d23a7ded425ebeccfe4324b92502"
    );
}

/// The link was made by a separate program as well, whose links Google accepts.
#[test]
fn a_link_is_what_google_expects() {
    let address = "https://storage.googleapis.com:443/bucket/a%20b/../c%2Bd";
    let request = Unsigned::new("PUT", "a b/../c+d")
        .header("if-none-match", "*")
        .header("x-amz-copy-source", "bucket/a%20b/.c?versionId=7")
        .header("x-amz-meta-note", "two words")
        .header("x-amz-checksum-crc32", "dropped")
        .header("content-md5", "abc==");
    let lasts = (1_798_761_599, 604_800);
    let link = |request: &Unsigned| link(address, request, lasts, "auto", &credentials());
    assert!(needs_own_form(&request));
    assert_eq!(
        link(&request).unwrap(),
        "https://storage.googleapis.com:443/bucket/a%20b/../c%2Bd\
         ?X-Goog-Algorithm=GOOG4-HMAC-SHA256\
         &X-Goog-Credential=fixture-key%2F20261231%2Fauto%2Fstorage%2Fgoog4_request\
         &X-Goog-Date=20261231T235959Z&X-Goog-Expires=604800\
         &X-Goog-SignedHeaders=content-md5%3Bhost%3Bx-goog-copy-source%3B\
         x-goog-copy-source-generation%3Bx-goog-if-generation-match%3Bx-goog-meta-note\
         &X-Goog-Signature=fb3adf2a5ab8520c813a644997837a1189a882297f02c33cd5832a7d6c176b42"
    );
    for (name, value) in [
        ("if-none-match", "\"tag\""),
        // These would take the place of others.
        (IF_GENERATION, "7"),
        ("x-goog-copy-source", "bucket/other"),
        ("x-goog-copy-source-generation", "8"),
    ] {
        assert!(
            link(&request.clone().header(name, value)).is_err(),
            "{name}"
        );
    }
    // What the user says goes before what the object has.
    let mut mine = request.clone().header("x-goog-meta-note", "mine");
    let both = link(&mine).unwrap();
    mine.headers.remove("x-amz-meta-note");
    assert_eq!(both, link(&mine).unwrap());
    assert_ne!(both, link(&request).unwrap());
}

/// The same for a request with a query, which has to be signed in order, and for one that
/// tells a version.
#[test]
fn a_query_is_signed_as_google_expects() {
    let asked = "x=&prefix=a%20b/(%C3%BC)%2B&list-type=2&delimiter=%2F";
    assert_eq!(
        canonical(asked).unwrap(),
        "delimiter=%2F&list-type=2&prefix=a%20b%2F%28%C3%BC%29%2B&x="
    );
    assert_eq!(canonical("uploads").unwrap(), "uploads=");
    let headers = BTreeMap::from([
        ("host", "storage.googleapis.com"),
        ("x-goog-content-sha256", "UNSIGNED-PAYLOAD"),
        ("x-goog-date", "20261231T235959Z"),
        ("x-goog-user-project", "mine"),
    ]);
    let query = canonical(&asked[3..]).unwrap();
    let target = ("GET", "/bucket/", query.as_str());
    let signed = sign(
        target,
        &headers,
        headers["x-goog-date"],
        "auto",
        &credentials(),
    );
    let signature = "c9f2479b4982cdc1f3028750a47192976283559a1c8b386fef8a0f057153c8ce";
    let signed = signed.unwrap();
    assert!(signed.ends_with(signature), "{signed}");

    let request = Unsigned::new("GET", "a b/../c")
        .query("versionId", "7")
        .query("prefix", "a b/+")
        .header("x-goog-user-project", "mine");
    assert!(needs_own_form(&request));
    // It may be encoded in another way here.
    let address = "https://storage.googleapis.com/bucket/a%20b/../c?prefix=a+b%2F%2B&versionId=7";
    let lasts = (1_798_761_599, 60);
    assert_eq!(
        link(address, &request, lasts, "auto", &credentials()).unwrap(),
        "https://storage.googleapis.com/bucket/a%20b/../c\
         ?X-Goog-Algorithm=GOOG4-HMAC-SHA256\
         &X-Goog-Credential=fixture-key%2F20261231%2Fauto%2Fstorage%2Fgoog4_request\
         &X-Goog-Date=20261231T235959Z&X-Goog-Expires=60\
         &X-Goog-SignedHeaders=host%3Bx-goog-user-project&prefix=a%20b%2F%2B&versionId=7\
         &X-Goog-Signature=ff5b7e0576e89a5020c400222f73502aed763cf8600d067ac1281ae670f185a6"
    );
    // Google would complete an upload whatever is there.
    let complete = Unsigned::new("POST", "key").query("uploadId", "id");
    for condition in [("if-none-match", "*"), (IF_GENERATION, "0")] {
        let complete = complete.clone().header(condition.0, condition.1);
        assert!(link(address, &complete, lasts, "auto", &credentials()).is_err());
    }
}

/// What the user says to Google goes before what syq or the user says to S3.
#[test]
fn googles_own_settings_go_first() {
    let given = [
        ("x-goog-storage-class", "COLDLINE"),
        ("x-amz-storage-class", "STANDARD"),
        ("x-amz-acl", "private"),
        ("x-amz-tagging", "a=b"),
        ("content-type", "text/x"),
    ];
    let expected = [
        ("content-type", "text/x"),
        ("x-goog-acl", "private"),
        ("x-goog-storage-class", "COLDLINE"),
    ];
    let expected = expected.map(|(name, value)| (name.to_owned(), value.to_owned()));
    assert_eq!(own_form(given.into_iter()).unwrap(), expected.into());
}

/// Google does not apply these, and says nothing about it.
#[test]
fn a_header_that_google_would_ignore_is_refused() {
    let own = "x-goog-user-project: mine";
    let key = "x-amz-server-side-encryption-customer-key: c2VjcmV0";
    for (headers, lost) in [
        (
            &[key][..],
            Some("x-amz-server-side-encryption-customer-key"),
        ),
        (
            &[own, key],
            Some("x-amz-server-side-encryption-customer-key"),
        ),
        (&[own, "x-amz-tagging: a=b"], Some("x-amz-tagging")),
        (&["x-amz-tagging: a=b", own], Some("x-amz-tagging")),
        (&["x-amz-tagging: a=b"], Some("x-amz-tagging")),
        (
            &["x-amz-server-side-encryption: aws:kms"],
            Some("x-amz-server-side-encryption"),
        ),
        (
            &[
                "x-amz-server-side-encryption: aws:kms",
                "x-amz-server-side-encryption: AES256",
            ],
            None,
        ),
        (&["x-amz-grant-read: id=1"], Some("x-amz-grant-read")),
        (&[own, "x-amz-request-payer: a"], Some("request-payer")),
        (&["x-amz-request-payer: a"], None),
        (&["x-amz-server-side-encryption: AES256"], None),
        (
            &[own, "x-amz-storage-class: NEARLINE", "cache-control: x"],
            None,
        ),
    ] {
        let headers: Vec<crate::s3::Header> = headers.iter().map(|h| h.parse().unwrap()).collect();
        let error = check_headers(headers.iter()).err().map(|e| e.to_string());
        assert_eq!(error.is_some(), lost.is_some(), "{error:?}");
        let error = error.unwrap_or_default();
        assert!(error.contains(lost.unwrap_or_default()), "{error}");
        assert!(!error.contains("c2Vj"), "{error}");
    }
}

/// An object with metadata that syq cannot read is not one without it.
#[tokio::test]
async fn answers_of_google_have_the_names_for_s3() {
    #[derive(Debug, Clone)]
    struct Found(&'static [u8]);
    impl HttpConnector for Found {
        fn call(&self, _: HttpRequest) -> HttpConnectorFuture {
            let label = http::HeaderValue::from_bytes(self.0).unwrap();
            let response = http::Response::builder()
                .header("content-length", "0")
                .header("x-goog-meta-label", label)
                .header("x-goog-generation", "7")
                .header("x-goog-metageneration", "3")
                .header(
                    "x-goog-hash",
                    "crc32c=AAAAAA==,md5=1B2M2Y8AsgTpgAmY7PhCfg==",
                )
                .body(SdkBody::empty())
                .unwrap();
            HttpConnectorFuture::ready(Ok(HttpResponse::try_from(response).unwrap()))
        }
    }
    for (label, versioned) in [("café", true), ("café", false)] {
        let client = answering(Found(label.as_bytes()));
        let head = client.head_object().bucket("bucket").key("key");
        let head = head.set_version_id(versioned.then(|| "7".into()));
        let head = head.send().await.unwrap();
        assert_eq!(head.metadata().unwrap()["label"], label);
        assert_eq!(head.version_id(), versioned.then_some("7"));
        assert_eq!(head.checksum_crc32_c(), Some("AAAAAA=="));
        let revision = Revision::told(head.expiration());
        assert_eq!(revision, Some(Revision::new("7", "3")));
        assert_eq!(generation(&head), Some("7"));
    }
    let client = answering(Found(b"caf\xe9"));
    let head = client.head_object().bucket("bucket").key("key");
    let error = aws_sdk_s3::error::DisplayErrorContext(head.send().await.unwrap_err());
    assert!(error.to_string().contains("x-goog-meta-label"), "{error}");
    // Nobody looks at it where only the object itself matters.
    let head = client.head_object().bucket("bucket").key("key").customize();
    let head = head.interceptor(crate::s3::remove::SkipUnusedHeaders);
    let head = head.send().await.unwrap();
    assert!(head.metadata().is_none_or(|m| m.is_empty()));
}

#[test]
fn a_revision_is_one_version_with_one_set_of_metadata() {
    let revision = Revision::new("1767225600000000", "1");
    for (generation, metageneration) in [
        ("1767225600000000", "2"),
        ("1767225600000001", "1"),
        ("176722560000000", "01"),
        ("", ""),
    ] {
        assert_ne!(Revision::new(generation, metageneration), revision);
    }
    let bytes = Revision::to_bytes(Some(revision));
    assert_eq!(Revision::from_bytes(bytes), Some(revision));
    assert_eq!(Revision::from_bytes(Revision::to_bytes(None)), None);
    // What other services say there.
    let expires = "expiry-date=\"Fri, 21 Dec 2012 00:00:00 GMT\", rule-id=\"1\"";
    let partly = "google revision  7";
    assert_eq!(
        [None, Some(expires), Some(partly)].map(Revision::told),
        [None; 3]
    );
}

fn answering(connector: impl HttpConnector + 'static) -> Client {
    let connector = SharedHttpConnector::new(connector);
    let config = Builder::new()
        .behavior_version_latest()
        .region(Region::new("auto"))
        .endpoint_url("https://storage.googleapis.com")
        .force_path_style(true)
        .credentials_provider(credentials())
        .retry_config(aws_sdk_s3::config::retry::RetryConfig::disabled())
        .http_client(http_client_fn(move |_, _| connector.clone()))
        .interceptor(Answers);
    Client::from_conf(config.build())
}

/// Keeps the last request.
#[derive(Clone, Debug, Default)]
struct Keep(Arc<Mutex<Option<http::Request<()>>>>);
impl HttpConnector for Keep {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let request = request.try_into_http1x().unwrap().map(|_| ());
        *self.0.lock().unwrap() = Some(request);
        let answer = HttpResponse::new(200.try_into().unwrap(), SdkBody::empty());
        HttpConnectorFuture::ready(Ok(answer))
    }
}

/// The request that a client of Google sends if `send` is what it is to do.
async fn sent(send: impl AsyncFnOnce(Client)) -> Option<http::Request<()>> {
    let keep = Keep::default();
    let connector = SharedHttpConnector::new(keep.clone());
    let config = Builder::new()
        .behavior_version_latest()
        .region(Region::new("europe-west3"))
        .endpoint_url("https://storage.googleapis.com:443")
        .force_path_style(true)
        .credentials_provider(credentials())
        .request_checksum_calculation(RequestChecksumCalculation::WhenRequired)
        .http_client(http_client_fn(move |_, _| connector.clone()))
        .push_auth_scheme(Signing::default());
    send(Client::from_conf(config.build())).await;
    let request = keep.0.lock().unwrap().take();
    request
}

fn headers(request: &http::Request<()>, start: &str) -> Vec<(String, String)> {
    let headers = request.headers().iter();
    let text = headers.map(|(name, value)| (name.to_string(), value.to_str().unwrap().into()));
    let mut found: Vec<_> = text.filter(|(name, _)| name.starts_with(start)).collect();
    found.sort();
    found
}

#[tokio::test]
async fn an_upload_that_must_be_new_is_one_of_google() {
    let request = sent(async |client| {
        let put = client.put_object().bucket("bucket").key("a b/ü+c");
        let put = put
            .metadata("syq-mtime", "7")
            .storage_class("NEARLINE".into());
        let put = put
            .acl("private".into())
            .checksum_sha256("sum")
            .tagging("a=b");
        let _ = put.content_type("text/x").if_none_match("*").send().await;
    });
    let request = request.await.unwrap();
    assert_eq!(
        request.uri(),
        "https://storage.googleapis.com:443/bucket/a%20b/%C3%BC%2Bc"
    );
    assert_eq!(headers(&request, "x-amz-"), []);
    assert_eq!(headers(&request, "if-none-match"), []);
    let own = headers(&request, "x-goog-");
    let time = request.headers()["x-goog-date"].to_str().unwrap();
    let expected = [
        ("x-goog-acl", "private"),
        ("x-goog-content-sha256", EMPTY),
        ("x-goog-date", time),
        ("x-goog-if-generation-match", "0"),
        ("x-goog-meta-syq-mtime", "7"),
        ("x-goog-storage-class", "NEARLINE"),
    ];
    assert_eq!(
        own,
        expected.map(|(name, value)| (name.into(), value.into()))
    );
    // All of it is signed, and for the address without the usual port.
    let signature = request.headers()["authorization"].to_str().unwrap();
    let scope = format!("fixture-key/{}/europe-west3/storage/", &time[..8]);
    assert!(signature.starts_with(&format!("GOOG4-HMAC-SHA256 Credential={scope}")));
    let names = signature.split("SignedHeaders=").nth(1).unwrap();
    let names: Vec<_> = names.split(", ").next().unwrap().split(';').collect();
    let must = own.iter().map(|(name, _)| name.as_str());
    for name in must.chain(["host", "content-type"]) {
        assert!(names.contains(&name), "{name} is not in {signature}");
    }
    let mut signed = BTreeMap::from([("host", "storage.googleapis.com")]);
    for name in names.into_iter().filter(|name| *name != "host") {
        signed.insert(name, request.headers()[name].to_str().unwrap());
    }
    let path = request.uri().path();
    let expected = sign(
        ("PUT", path, ""),
        &signed,
        time,
        "europe-west3",
        &credentials(),
    );
    assert_eq!(signature, expected.unwrap());
}

#[tokio::test]
async fn a_copy_that_must_be_new_names_its_source_as_google_does() {
    for (source, etag, expected) in [
        (
            "bucket/a%2Fb?versionId=17",
            None,
            [
                ("x-goog-copy-source", "bucket/a%2Fb"),
                ("x-goog-copy-source-generation", "17"),
            ],
        ),
        (
            "bucket/a%2Fb",
            Some("\"tag\""),
            [
                ("x-goog-copy-source", "bucket/a%2Fb"),
                ("x-goog-copy-source-if-match", "\"tag\""),
            ],
        ),
    ] {
        let request = sent(async |client| {
            let copy = client.copy_object().bucket("bucket").key("to");
            let copy = copy
                .copy_source(source)
                .set_copy_source_if_match(etag.map(Into::into));
            let copy = copy.tagging_directive("COPY".into()).if_none_match("*");
            let _ = copy.metadata_directive("COPY".into()).send().await;
        });
        let request = request.await.unwrap();
        assert_eq!(headers(&request, "x-amz-"), []);
        let own = expected.map(|(name, value)| (name.to_owned(), value.to_owned()));
        assert_eq!(headers(&request, "x-goog-copy-source"), own);
        assert_eq!(request.headers()["x-goog-metadata-directive"], "COPY");
        assert_eq!(request.headers()["x-goog-if-generation-match"], "0");
    }
}

#[tokio::test]
async fn other_requests_stay_as_they_are() {
    let put = sent(async |client| {
        let put = client.put_object().bucket("bucket").key("key");
        let _ = put.metadata("a", "b").send().await;
    });
    let get = sent(async |client| {
        let get = client.get_object().bucket("bucket").key("key");
        let _ = get.if_none_match("\"tag\"").send().await;
    });
    for request in [put.await.unwrap(), get.await.unwrap()] {
        assert_eq!(headers(&request, "x-goog-"), []);
        let signature = request.headers()["authorization"].to_str().unwrap();
        assert!(signature.starts_with("AWS4-HMAC-SHA256 "), "{signature}");
    }
}

/// Google checks the contents if the signature covers their hash.
#[tokio::test]
async fn a_hash_of_the_contents_stays_in_the_signature() {
    let request = sent(async |client| {
        let put = client.put_object().bucket("bucket").key("key");
        let put = put.body(b"contents".to_vec().into()).if_none_match("*");
        let _ = put.send().await;
    });
    let hash = "d1b2a59fbea7e20077af9f91b27e95e865061b270be03ff539ab3b73587882e8";
    let request = request.await.unwrap();
    assert_eq!(request.headers()["x-goog-content-sha256"], hash);
}

#[tokio::test]
async fn an_update_keeps_to_the_version_that_it_names() {
    let request = sent(async |client| {
        let copy = client.copy_object().bucket("bucket").key("key");
        let copy = copy.copy_source("bucket/key?versionId=17").customize();
        let copy = copy.mutate_request(|request| {
            request.headers_mut().insert(IF_GENERATION, "17");
        });
        let _ = copy.send().await;
    });
    let request = request.await.unwrap();
    assert_eq!(headers(&request, "x-amz-"), []);
    assert_eq!(request.headers()[IF_GENERATION], "17");
    assert_eq!(request.headers()["x-goog-copy-source-generation"], "17");
}

/// Google would complete it, and replace what is there.
#[tokio::test]
async fn a_condition_that_google_would_ignore_is_not_sent() {
    let request = sent(async |client| {
        let complete = client
            .complete_multipart_upload()
            .bucket("bucket")
            .key("key");
        let error = complete.upload_id("id").if_none_match("*").send().await;
        let error = aws_sdk_s3::error::DisplayErrorContext(error.unwrap_err()).to_string();
        assert!(
            error.contains("keeps no condition for this request"),
            "{error}"
        );
    });
    assert!(request.await.is_none());
    let request = sent(async |client| {
        let put = client.put_object().bucket("bucket").key("key");
        assert!(put.if_none_match("\"tag\"").send().await.is_err());
    });
    assert!(request.await.is_none());
    for name in [
        IF_GENERATION,
        "x-goog-content-sha256",
        "x-goog-copy-source",
        "x-goog-date",
        "x-goog-meta-syq-mode",
    ] {
        assert!(format!("{name}: 1").parse::<crate::s3::Header>().is_err());
    }
}
