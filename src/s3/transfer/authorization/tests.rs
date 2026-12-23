//! Downloads whose requests another machine signs, from a bucket that takes
//! a while to answer.
use super::super::tests::engine;
use super::*;
use crate::destination::{read_message, write_message};
use crate::s3::authorization::{http_client, request_for, Authorization, Signer};
use aws_smithy_runtime_api::client::{
    http::{http_client_fn, HttpConnector, HttpConnectorFuture, SharedHttpConnector},
    orchestrator::{HttpRequest, HttpResponse},
};
use aws_smithy_types::body::SdkBody;
use std::{
    sync::{atomic::AtomicUsize, Mutex},
    time::Duration,
};

const ANSWER: Duration = Duration::from_millis(30);
const BODY: &str = "contents";

/// The bucket `fixture` with the objects `tree/00000` and on. Each HEAD of an
/// object shows a newer version than the last.
#[derive(Debug, Default)]
struct Bucket {
    objects: usize,
    /// A listed object that is gone when it is looked up.
    gone: Option<String>,
    /// The method, key and version of each request, in the order they came.
    requests: Mutex<Vec<(String, String, Option<String>)>>,
    versions: Mutex<BTreeMap<String, String>>,
    in_flight: AtomicUsize,
    most: AtomicUsize,
}
#[derive(Clone, Debug)]
struct Service(Arc<Bucket>);
impl HttpConnector for Service {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let bucket = self.0.clone();
        let url = url::Url::parse(request.uri()).unwrap();
        let query: BTreeMap<_, _> = url.query_pairs().into_owned().collect();
        assert!(query.contains_key("X-Amz-Signature"), "{url}");
        let method = request.method().to_owned();
        let key = url.path().strip_prefix("/fixture/").unwrap().to_owned();
        let response = if query.contains_key("list-type") {
            // A page that goes on after a key, whether named or a token.
            let after = query.get("start-after");
            let after = query.get("continuation-token").or(after);
            let mut keys = (0..bucket.objects)
                .map(|i| format!("tree/{i:05}"))
                .filter(|key| key.starts_with(&query["prefix"]) && after.is_none_or(|a| key > a));
            let most = query["max-keys"].parse().unwrap();
            let page: Vec<_> = keys.by_ref().take(most).collect();
            let next = keys
                .next()
                .and(page.last())
                .map(|last| format!("<NextContinuationToken>{last}</NextContinuationToken>"));
            let contents = page.iter().map(|key| {
                let size = BODY.len();
                format!("<Contents><Key>{key}</Key><Size>{size}</Size></Contents>")
            });
            let xml = format!(
                "<ListBucketResult><IsTruncated>{}</IsTruncated>{}{}</ListBucketResult>",
                next.is_some(),
                contents.collect::<String>(),
                next.unwrap_or_default(),
            );
            HttpResponse::new(200.try_into().unwrap(), SdkBody::from(xml))
        } else if key == "tree" {
            HttpResponse::new(404.try_into().unwrap(), SdkBody::empty())
        } else {
            let asked = query.get("versionId").cloned();
            let mut requests = bucket.requests.lock().unwrap();
            requests.push((method.clone(), key.clone(), asked.clone()));
            let version = asked.unwrap_or_else(|| format!("v{}", requests.len()));
            drop(requests);
            if bucket.gone.as_ref() == Some(&key) {
                HttpResponse::new(404.try_into().unwrap(), SdkBody::empty())
            } else {
                let body = if method == "HEAD" {
                    (bucket.versions.lock().unwrap()).insert(key, version.clone());
                    SdkBody::empty()
                } else {
                    SdkBody::from(BODY)
                };
                let mut response = HttpResponse::new(200.try_into().unwrap(), body);
                let headers = response.headers_mut();
                headers.insert("content-length", BODY.len().to_string());
                headers.insert("etag", "\"tag\"");
                headers.insert("last-modified", "Wed, 23 Dec 2026 09:00:00 GMT");
                headers.insert("x-amz-version-id", version);
                response
            }
        };
        HttpConnectorFuture::new(async move {
            let now = bucket.in_flight.fetch_add(1, Relaxed) + 1;
            bucket.most.fetch_max(now, Relaxed);
            tokio::time::sleep(ANSWER).await;
            bucket.in_flight.fetch_sub(1, Relaxed);
            Ok(response)
        })
    }
}
impl Bucket {
    fn holding(objects: usize) -> Self {
        Self {
            objects,
            ..Self::default()
        }
    }
    /// The keys that `method` was sent for, with their versions.
    fn sent(&self, method: &str) -> BTreeMap<String, Option<String>> {
        let requests = self.requests.lock().unwrap();
        let sent = requests.iter().filter(|(sent, ..)| sent == method);
        let keys: BTreeMap<_, _> = sent
            .clone()
            .map(|(_, key, version)| (key.clone(), version.clone()))
            .collect();
        assert_eq!(sent.count(), keys.len(), "each is sent once");
        keys
    }
}

/// Copies from `bucket` as `argv` says, where the signing machine refuses to
/// sign the GET of the key `refuses`.
async fn copy(
    bucket: &Arc<Bucket>,
    argv: &[&str],
    refuses: Option<&'static str>,
) -> (Arc<Engine>, Arc<Authorization>, Result<()>) {
    use aws_sdk_s3::config::{Builder, Credentials, Region};
    let mut engine = engine(argv);
    let display = crate::s3::CopyDisplay::new(engine.args.dry_run);
    let progress = Arc::get_mut(&mut engine.progress).unwrap();
    progress.object_copy = Some(Box::new(display));
    let signer = Signer::fixture(request_for(&engine.args, &engine.options).unwrap());
    let (local, mut remote) = std::os::unix::net::UnixStream::pair().unwrap();
    let configuration = signer.configuration.clone();
    std::thread::spawn(move || loop {
        let Ok(message) = read_message::<serde_json::Value>(&mut remote) else {
            return;
        };
        let Some(batch) = message.get("Sign") else {
            return write_message(&mut remote, &"Finished").unwrap();
        };
        let batch: Vec<Unsigned> = serde_json::from_value(batch.clone()).unwrap();
        let refused = |r: &Unsigned| r.method == "GET" && Some(r.key.as_str()) == refuses;
        let reply = if batch.iter().any(refused) {
            serde_json::json!({ "Error": "outside the approved paths" })
        } else {
            let urls: Vec<_> = batch.iter().map(|r| signer.sign(r).unwrap()).collect();
            serde_json::json!({ "Signed": urls })
        };
        write_message(&mut remote, &reply).unwrap();
    });
    let authorization = Arc::new(Authorization::new("fixture".into(), configuration, local));
    let service = Service(bucket.clone());
    let service = http_client_fn(move |_, _| SharedHttpConnector::new(service.clone()));
    let config = Builder::new()
        .behavior_version_latest()
        .region(Region::new("auto"))
        .endpoint_url("https://storage.example")
        .force_path_style(true)
        .credentials_provider(Credentials::new("fixture", "fixture", None, None, "test"))
        .http_client(http_client(service, authorization.clone()));
    engine.client = aws_sdk_s3::Client::from_conf(config.build());
    engine.authorization = Some(authorization.clone());
    engine.tuning.observe_control(ANSWER);
    let engine = Arc::new(engine);
    let copied = tokio::time::timeout(Duration::from_secs(60), engine.clone().copy());
    let copied = copied.await.expect("the copy ends");
    (engine, authorization, copied)
}

fn copied(into: &std::path::Path) -> usize {
    let Ok(files) = std::fs::read_dir(into) else {
        return 0;
    };
    files
        .map(|file| std::fs::read(file.unwrap().path()).unwrap())
        .inspect(|contents| assert_eq!(contents, BODY.as_bytes()))
        .count()
}

#[tokio::test(start_paused = true)]
async fn signed_downloads_begin_while_other_objects_are_looked_up() {
    const OBJECTS: usize = 1500;
    let temp = crate::test_support::tempdir().unwrap();
    let into = temp.path().join("into");
    let argv = [
        "cp",
        "--from",
        "s3://fixture",
        "--srcs-in",
        "tree",
        "--into",
    ];
    let argv = [&argv[..], &[into.to_str().unwrap()]].concat();
    let bucket = Arc::new(Bucket::holding(OBJECTS));
    let started = tokio::time::Instant::now();
    let (engine, authorization, result) = copy(&bucket, &argv, None).await;
    let rounds = started.elapsed().as_millis() / ANSWER.as_millis();
    result.unwrap();
    assert_eq!(engine.progress.errors.load(Relaxed), 0);
    assert_eq!(copied(&into), OBJECTS);
    // Every object is looked up and read once. What is read is the version
    // that was looked up, and nothing else was signed.
    assert_eq!(bucket.sent("HEAD").len(), OBJECTS);
    let looked_up = bucket.versions.lock().unwrap().clone();
    let read = bucket.sent("GET");
    assert_eq!(read.len(), OBJECTS);
    for (key, version) in &read {
        assert_eq!(version.as_ref(), looked_up.get(key), "{key}");
    }
    let signed = authorization.signed_so_far();
    let gets = signed
        .iter()
        .filter(|r| r.method == "GET" && !r.key.is_empty());
    assert_eq!(gets.clone().count(), OBJECTS);
    for get in gets {
        assert_eq!(get.query.get("versionId"), looked_up.get(&get.key));
    }
    // Hundreds of lookups run at once, and copies beside them.
    let most = bucket.most.load(Relaxed);
    assert!(most >= 256, "{most}");
    assert!(rounds < 20, "{rounds}");
    let requests = bucket.requests.lock().unwrap();
    let first = requests.iter().position(|r| r.0 == "GET").unwrap();
    let last = requests.iter().rposition(|r| r.0 == "HEAD").unwrap();
    assert!(first < last, "copying waited for every lookup");
    // Signing goes on in few exchanges.
    let exchanges = authorization.exchanges_so_far();
    assert!(exchanges < OBJECTS / 20, "{exchanges}");
}

#[tokio::test(start_paused = true)]
async fn a_request_limit_covers_lookups_and_downloads_together() {
    for option in ["--performance-tuning", "--resource-limits"] {
        let temp = crate::test_support::tempdir().unwrap();
        let into = temp.path().join("into");
        let argv = ["cp", "--from", "s3://fixture", "--srcs-in", "tree"];
        let limit = [option, "s3-requests=3", "--into", into.to_str().unwrap()];
        let bucket = Arc::new(Bucket::holding(40));
        let (_, _, result) = copy(&bucket, &[&argv[..], &limit].concat(), None).await;
        result.unwrap();
        assert_eq!(copied(&into), 40);
        assert_eq!(bucket.most.load(Relaxed), 3, "{option}");
    }
}

/// The same as for a copy with its own credentials.
#[tokio::test(start_paused = true)]
async fn an_object_that_vanished_fails_alone_and_is_not_signed_for() {
    for before in [false, true] {
        let temp = crate::test_support::tempdir().unwrap();
        let into = temp.path().join("into");
        std::fs::create_dir(&into).unwrap();
        std::fs::write(into.join("extra"), BODY).unwrap();
        let argv = [
            "cp",
            "--from",
            "s3://fixture",
            "--srcs-in",
            "tree",
            "--into",
        ];
        let prune = if before { "--prune-before" } else { "--prune" };
        let argv = [&argv[..], &[into.to_str().unwrap(), prune]].concat();
        let bucket = Arc::new(Bucket {
            gone: Some("tree/00007".into()),
            ..Bucket::holding(40)
        });
        let (engine, authorization, result) = copy(&bucket, &argv, None).await;
        result.unwrap();
        assert_eq!(engine.progress.errors.load(Relaxed), 1);
        // The others are there, and nothing was deleted.
        assert_eq!(copied(&into), 39 + 1);
        assert!(into.join("extra").exists());
        let signed = authorization.signed_so_far();
        let gets = signed
            .iter()
            .filter(|r| r.method == "GET" && !r.key.is_empty());
        assert!(gets.clone().all(|get| get.key != "tree/00007"));
        assert_eq!(gets.count(), 39);
    }
}

#[tokio::test(start_paused = true)]
async fn pruning_before_a_signed_download_waits_for_every_signature() {
    let temp = crate::test_support::tempdir().unwrap();
    let into = temp.path().join("into");
    for refuses in [Some("tree/00399"), None] {
        std::fs::create_dir_all(&into).unwrap();
        std::fs::write(into.join("extra"), BODY).unwrap();
        let argv = ["cp", "--from", "s3://fixture", "--srcs-in", "tree"];
        let argv = [
            &argv[..],
            &["--prune-before", "--into", into.to_str().unwrap()],
        ]
        .concat();
        let bucket = Arc::new(Bucket::holding(400));
        let (_, _, result) = copy(&bucket, &argv, refuses).await;
        assert_eq!(result.is_err(), refuses.is_some());
        assert_eq!(into.join("extra").exists(), refuses.is_some());
        assert_eq!(copied(&into), if refuses.is_some() { 1 } else { 400 });
        assert_eq!(
            bucket.sent("GET").len(),
            if refuses.is_some() { 0 } else { 400 }
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_refusal_to_sign_ends_the_copy() {
    let temp = crate::test_support::tempdir().unwrap();
    let into = temp.path().join("into");
    let argv = [
        "cp",
        "--from",
        "s3://fixture",
        "--srcs-in",
        "tree",
        "--into",
    ];
    let argv = [&argv[..], &[into.to_str().unwrap()]].concat();
    let bucket = Arc::new(Bucket::holding(3000));
    let (_, authorization, result) = copy(&bucket, &argv, Some("tree/02000")).await;
    let error = format!("{:#}", result.unwrap_err());
    assert!(error.contains("outside the approved paths"), "{error}");
    // What was signed for before may have been copied, and nothing else.
    let signed = authorization.signed_so_far();
    let read = bucket.sent("GET");
    assert!(read.len() < 3000 && !read.contains_key("tree/02000"));
    assert!(read
        .keys()
        .all(|key| signed.iter().any(|r| r.key == *key && r.method == "GET")));
}

#[tokio::test(start_paused = true)]
async fn an_object_looked_up_by_its_name_is_not_looked_up_again() {
    let temp = crate::test_support::tempdir().unwrap();
    let file = temp.path().join("file");
    let argv = ["cp", "--from", "s3://fixture", "tree/00000", "--as"];
    let argv = [&argv[..], &[file.to_str().unwrap()]].concat();
    let bucket = Arc::new(Bucket::holding(1));
    let (_, _, result) = copy(&bucket, &argv, None).await;
    result.unwrap();
    assert_eq!(std::fs::read(&file).unwrap(), BODY.as_bytes());
    assert_eq!(bucket.sent("HEAD").len(), 1);
    let version = bucket.versions.lock().unwrap()["tree/00000"].clone();
    assert_eq!(bucket.sent("GET")["tree/00000"], Some(version));
}
