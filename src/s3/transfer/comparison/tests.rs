use super::*;
use aws_smithy_runtime_api::client::{
    http::{HttpConnector, HttpConnectorFuture},
    orchestrator::{HttpRequest, HttpResponse},
};
use aws_smithy_types::body::SdkBody;
use std::sync::{atomic::AtomicUsize, Mutex};

/// Serves `bytes` as every object. Those whose name starts with `stored` come
/// with the digest that syq stores.
#[derive(Clone, Debug, Default)]
struct Service {
    bytes: bytes::Bytes,
    requests: Arc<Mutex<Vec<String>>>,
    active: Arc<AtomicUsize>,
    most: Arc<AtomicUsize>,
}
impl HttpConnector for Service {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let service = self.clone();
        let key = request.uri().split('?').next().unwrap();
        let stored = key.rsplit('/').next().unwrap().starts_with("stored");
        let head = request.method() == "HEAD";
        let range = request.headers().get("range").map(|range| {
            let (start, last) = range["bytes=".len()..].split_once('-').unwrap();
            let last: usize = last.parse().unwrap();
            (start.parse::<usize>().unwrap(), last)
        });
        let log = &mut self.requests.lock().unwrap();
        log.push(request.method().to_owned());
        HttpConnectorFuture::new(async move {
            let active = service.active.fetch_add(1, Relaxed) + 1;
            service.most.fetch_max(active, Relaxed);
            tokio::time::sleep(Duration::from_millis(20)).await;
            service.active.fetch_sub(1, Relaxed);
            let all = service.bytes.len();
            let (start, last) = range.unwrap_or((0, all - 1));
            let body = match head {
                true => SdkBody::empty(),
                false => SdkBody::from(service.bytes.slice(start..=last)),
            };
            let status = if range.is_some() { 206 } else { 200 };
            let mut response = HttpResponse::new(status.try_into().unwrap(), body);
            let headers = response.headers_mut();
            headers.insert("etag", "\"object\"");
            headers.insert("content-length", (last + 1 - start).to_string());
            if range.is_some() {
                headers.insert("content-range", format!("bytes {start}-{last}/{all}"));
            }
            if stored {
                for (name, value) in [
                    ("format", "1"),
                    ("kind", "file"),
                    ("mode", "420"),
                    ("uid", "0"),
                    ("gid", "0"),
                    ("mtime", "100"),
                    ("mtime-nsec", "0"),
                    ("blake3", &"0".repeat(64)),
                ] {
                    headers.insert(format!("x-amz-meta-syq-{name}"), value.to_owned());
                }
            }
            Ok(response)
        })
    }
}

fn reader(service: &Service, algorithm: HashAlgorithm, rehash: bool, waiting: usize) -> Reader {
    let argv = ["cp", "--from", "s3://bucket", "object", "--as", "local"];
    let mut engine = super::super::tests::engine(&argv);
    engine.client = crate::s3::client::throttling_tests::client(service.clone());
    Reader {
        engine: Arc::new(engine),
        algorithm,
        rehash,
        service_digests: false,
        stored: Stored::default(),
        waiting: Arc::new(Semaphore::new(waiting)),
        buffers: Default::default(),
    }
}

fn listed(key: &str, service: &Service) -> listing::engine::Entry {
    listing::engine::Entry {
        key: key.into(),
        size: service.bytes.len() as u64,
        last_modified: None,
        etag: Some("\"object\"".into()),
        storage_class: None,
    }
}

/// One request does for an object, once others have shown whether syq stored
/// digests with them.
#[tokio::test(start_paused = true)]
async fn objects_are_read_at_once_unless_others_had_a_stored_digest() {
    for (size, rehash, expected) in [
        // Asking about the first would take as long as getting it.
        (100, false, ["GET", "GET", "GET", "HEAD", "HEAD GET", "GET"]),
        (
            100 << 10,
            false,
            ["HEAD GET", "GET", "GET", "HEAD", "HEAD GET", "GET"],
        ),
        (100, true, ["GET"; 6]),
    ] {
        let service = Service {
            bytes: vec![7; size].into(),
            ..Default::default()
        };
        let reader = reader(&service, HashAlgorithm::Blake3, rehash, WAITING_MIB);
        let hash = Digest::hash_bytes(HashAlgorithm::Blake3, &service.bytes).value;
        let keys = ["a", "b", "stored-a", "stored-b", "c", "d"];
        for (key, expected) in keys.into_iter().zip(expected) {
            let listed = listed(key, &service);
            let found = reader.describe(&listed, None, true).await.unwrap();
            let stored = key.starts_with("stored") && !rehash;
            let digest = if stored { &"0".repeat(64) } else { &hash };
            assert_eq!(found.digest.as_ref(), Some(digest), "{key}");
            let requests = std::mem::take(&mut *service.requests.lock().unwrap());
            assert_eq!(requests.join(" "), expected, "{key} of {size}");
        }
        // The body does not matter without the digest.
        let listed = listed("a", &service);
        let found = reader.describe(&listed, None, false).await.unwrap();
        assert!(found.digest.is_none() && found.target.is_none());
        assert_eq!(*service.requests.lock().unwrap(), ["HEAD"]);
    }
}

/// Objects that are hashed in order share the memory for the ranges that wait.
/// Each goes on even if there is none to borrow, and one alone uses it all.
#[tokio::test(start_paused = true)]
async fn objects_hashed_in_order_share_memory() {
    let bytes: Vec<u8> = (0..(24 << 20) + 5).map(|i| (i % 251) as u8).collect();
    let hash = Digest::hash_bytes(HashAlgorithm::Sha256, &bytes).value;
    for (objects, waiting, most) in [(1, 256, 7), (1, 16, 4), (3, 16, 4), (3, 24, 6)] {
        let service = Service {
            bytes: bytes.clone().into(),
            ..Default::default()
        };
        let reader = reader(&service, HashAlgorithm::Sha256, true, waiting);
        let listed = listed("object", &service);
        let all = (0..objects).map(|_| reader.describe(&listed, None, true));
        for found in futures_util::future::join_all(all).await {
            assert_eq!(found.unwrap().digest.as_deref(), Some(hash.as_str()));
        }
        assert_eq!(service.most.load(Relaxed), most, "{objects} in {waiting}");
        assert_eq!(reader.waiting.available_permits(), waiting);
        assert!(reader.buffers.lock().unwrap().len() <= most);
    }
}

#[tokio::test(start_paused = true)]
async fn an_object_that_changed_after_the_listing_is_an_error() {
    let service = Service {
        bytes: vec![7; 100].into(),
        ..Default::default()
    };
    for digest in [true, false] {
        let reader = reader(&service, HashAlgorithm::Blake3, false, WAITING_MIB);
        let mut listed = listed("a", &service);
        listed.etag = Some("\"earlier\"".into());
        let error = reader.describe(&listed, None, digest).await.err().unwrap();
        assert!(error.to_string().contains("changed after listing"));
    }
}
