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

const DIGEST: Details = Details {
    digest: true,
    target: false,
};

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
        spare: Default::default(),
        parts: Semaphore::new(fast::PARTS_IN_PROGRESS),
    }
}

fn listed(key: &str, service: &Service) -> listing::engine::Entry {
    listing::engine::Entry {
        key: key.into(),
        size: service.bytes.len() as u64,
        last_modified: None,
        etag: Some("\"object\"".into()),
        storage_class: None,
        metageneration: None,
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
        // A larger one is asked about whatever the others had.
        (
            2 << 20,
            false,
            [
                "HEAD GET", "HEAD GET", "HEAD", "HEAD", "HEAD GET", "HEAD GET",
            ],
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
            let found = reader.describe(&listed, None, DIGEST).await.unwrap();
            let stored = key.starts_with("stored") && !rehash;
            let digest = if stored { &"0".repeat(64) } else { &hash };
            assert_eq!(found.digest.as_ref(), Some(digest), "{key}");
            let requests = std::mem::take(&mut *service.requests.lock().unwrap());
            assert_eq!(requests.join(" "), expected, "{key} of {size}");
        }
        // The body does not matter without the digest.
        let listed = listed("a", &service);
        let nothing = Details::default();
        let found = reader.describe(&listed, None, nothing).await.unwrap();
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
        let all = (0..objects).map(|_| reader.describe(&listed, None, DIGEST));
        for found in futures_util::future::join_all(all).await {
            assert_eq!(found.unwrap().digest.as_deref(), Some(hash.as_str()));
        }
        assert_eq!(service.most.load(Relaxed), most, "{objects} in {waiting}");
        assert_eq!(reader.waiting.available_permits(), waiting);
    }
}

#[tokio::test(start_paused = true)]
async fn an_object_that_changed_after_the_listing_is_an_error() {
    let service = Service {
        bytes: vec![7; 100].into(),
        ..Default::default()
    };
    for wanted in [DIGEST, Details::default()] {
        let reader = reader(&service, HashAlgorithm::Blake3, false, WAITING_MIB);
        let mut listed = listed("a", &service);
        listed.etag = Some("\"earlier\"".into());
        let error = reader.describe(&listed, None, wanted).await.err().unwrap();
        assert!(error.to_string().contains("changed after listing"));
    }
}

#[test]
fn ranges_hashed_in_order_follow_the_object_and_the_requests() {
    for (size, most, part) in [
        ((4 << 20) + 1, 32, 4 << 20),
        (511 << 20, 32, 4 << 20),
        (512 << 20, 32, 8 << 20),
        (8 << 30, 32, 8 << 20),
        (24 << 20, 2, 4 << 20),
        (32 << 20, 2, 8 << 20),
    ] {
        assert_eq!(ordered_part(size, most), part, "{size} by {most}");
    }
}

/// Buffers of both sizes together never take more than what may wait, those
/// included that nobody uses.
#[tokio::test]
async fn buffers_of_all_sizes_share_the_memory() {
    let reader = reader(&Service::default(), HashAlgorithm::Sha256, true, 256);
    for round in 0..6 {
        let mib = if round % 2 == 0 { 4 } else { 8 };
        let mut used = Vec::new();
        while let Ok(room) = reader.waiting.clone().try_acquire_many_owned(mib) {
            used.push((reader.buffer((mib as usize) << 20), room));
            let spare = reader.spare.lock().unwrap();
            let held = used.iter().map(|(buffer, _)| buffer).chain(spare.iter());
            let held: usize = held.map(Vec::capacity).sum();
            assert!(held <= 256 << 20, "{held} in round {round}");
        }
        assert_eq!(used.len(), 256 / mib as usize);
        let returned = used.into_iter().map(|(buffer, _)| buffer);
        reader.spare.lock().unwrap().extend(returned);
    }
}

/// Objects of few parts are read many at a time, and those of many parts not.
#[tokio::test(start_paused = true)]
async fn as_many_objects_are_read_as_their_parts_allow() {
    // The most requests include those that ask about the objects.
    for (mib, objects, least, most) in [(9, 100, 180, 200), (72, 40, 200, 328)] {
        let service = Service {
            bytes: vec![7; mib << 20].into(),
            ..Default::default()
        };
        let reader = reader(&service, HashAlgorithm::Blake3, true, WAITING_MIB);
        reader
            .engine
            .tuning
            .observe_control(Duration::from_millis(30));
        reader.engine.tuning.configure(512, 512, false);
        let listed = listed("object", &service);
        let all = (0..objects).map(|_| reader.describe(&listed, None, DIGEST));
        for found in futures_util::future::join_all(all).await {
            assert!(found.unwrap().digest.is_some());
        }
        let peak = service.most.load(Relaxed);
        assert!((least..=most).contains(&peak), "{peak} of {objects}");
    }
}

/// A comparison connects as a copy does, but only a copy says that it stands still.
#[tokio::test]
async fn only_a_copy_is_watched() {
    use crate::s3::stall::tests::is_watched;
    let words = [
        "cp",
        "--from=s3://bucket",
        "object",
        "--as=copy",
        "--s3-endpoint=http://127.0.0.1:1",
        "--s3-region=us-east-1",
        "--quiet",
    ];
    let args = Args::parse_args(&words.map(Into::into)).unwrap();
    let compares = Reader::connect(args.clone(), HashAlgorithm::Blake3, false);
    compares.await.unwrap();
    assert!(!is_watched());
    let progress = Progress::new(false, false, None);
    Engine::new(Arc::new(args), progress).await.unwrap();
    assert!(is_watched());
}

/// Contents kept from a comparison take part of a limited space until they are
/// written. If that takes long, others must not begin and find it full.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn slow_writes_do_not_have_compared_contents_fetched_twice() {
    // The space is enough for 128 of them.
    const FILES: usize = 200;
    let dir = crate::test_support::tempdir().unwrap();
    let root = Arc::new(Root::open(dir.path()).unwrap());
    let service = Service {
        bytes: vec![1; INLINE_DOWNLOAD as usize].into(),
        ..Default::default()
    };
    let mut engine = crate::s3::transfer::tests::engine(&[
        "cp",
        "--from",
        "s3://bucket",
        "object",
        "--as",
        "destination",
        "--performance-tuning",
        "s3-requests=16",
    ]);
    engine.client = crate::s3::client::throttling_tests::client(service.clone());
    let engine = Arc::new(engine);
    engine.tuning.requests.count_arrived(tuning::WITH_ARRIVED);
    let workers = Concurrency {
        objects: 4096,
        ready: usize::MAX,
        requests: Some(engine.tuning.requests.clone()),
    };
    for n in 0..FILES {
        let old = vec![0; INLINE_DOWNLOAD as usize];
        std::fs::write(dir.path().join(n.to_string()), old).unwrap();
    }
    let copy = {
        let (engine, root) = (engine.clone(), root.clone());
        move |n: usize| {
            let (engine, root) = (engine.clone(), root.clone());
            async move {
                let path = RelativePath::new(n.to_string().as_bytes()).unwrap();
                let object = Object {
                    key: format!("plain{n}"),
                    size: INLINE_DOWNLOAD,
                    etag: "\"object\"".into(),
                    version: None,
                    metadata: None,
                    checksums: Default::default(),
                    mtime: 1,
                    metageneration: None,
                };
                let existing = root.metadata_optional(&path)?.unwrap();
                let check = engine.verify_download(&root, &path, &object, &existing, false);
                let DownloadCheck::Different(body) = check.await? else {
                    panic!("the contents differ");
                };
                let metadata = object.metadata_or_plain();
                let body = body.unwrap_or(SingleBody::Request(None, None));
                let validation = (&metadata, None, Default::default());
                engine
                    .download_single(&object, &root, &path, validation, (None, None), body)
                    .await?;
                anyhow::Ok(())
            }
        }
    };
    // Whoever writes a file needs this.
    let writing = engine.file_permissions.lock().unwrap();
    let copies = tokio::spawn(crate::s3::admission::parallel(
        (0..FILES).collect(),
        workers,
        copy,
    ));
    // Long enough for all to arrive that may begin.
    tokio::time::sleep(Duration::from_millis(700)).await;
    drop(writing);
    copies.await.unwrap().unwrap();
    let requests = service.requests.lock().unwrap();
    assert_eq!(
        requests.iter().filter(|method| *method == "GET").count(),
        FILES
    );
    let new = std::fs::read(dir.path().join("199")).unwrap();
    assert!(new == service.bytes);
}
