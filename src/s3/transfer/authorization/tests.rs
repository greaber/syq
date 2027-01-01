//! Downloads whose requests another machine signs, from a bucket that takes
//! a while to answer.
use super::super::tests::engine;
use super::*;
use crate::destination::{read_message, write_message};
use crate::s3::authorization::{self, http_client, request_for, Authorization};
use aws_smithy_runtime_api::client::{
    http::{http_client_fn, HttpConnector, HttpConnectorFuture, SharedHttpConnector},
    orchestrator::{HttpRequest, HttpResponse},
};
use aws_smithy_types::body::SdkBody;
use std::{
    sync::{
        atomic::{AtomicBool, AtomicUsize},
        Mutex, OnceLock,
    },
    time::Duration,
};

const ANSWER: Duration = Duration::from_millis(30);
const SECOND: Duration = Duration::from_secs(1);
const BODY: &str = "contents";
fn contents(key: &str) -> &'static str {
    match key.ends_with('/') {
        true => "",
        false => BODY,
    }
}

/// The bucket `fixture` with the objects `tree/00000` and on. Each HEAD of an
/// object shows a newer version than the last.
#[derive(Debug, Default)]
struct Bucket {
    objects: usize,
    /// More keys. Those that end in a slash are directory markers.
    others: Vec<&'static str>,
    /// An object that takes an hour to read, and one that takes an hour to
    /// look up.
    slow: Option<&'static str>,
    slow_lookup: Option<&'static str>,
    /// A listed object that is gone when it is looked up, and one that is gone
    /// after it has been looked up once.
    gone: Option<String>,
    goes: Option<&'static str>,
    /// The method, key and version of each request, in the order they came.
    requests: Mutex<Vec<(String, String, Option<String>)>>,
    versions: Mutex<BTreeMap<String, String>>,
    in_flight: AtomicUsize,
    most: AtomicUsize,
    /// The copy is interrupted when so many requests have come.
    interrupt: Option<usize>,
    interrupted: OnceLock<Arc<AtomicBool>>,
}
#[derive(Clone, Debug)]
struct Service(Arc<Bucket>);
impl HttpConnector for Service {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let bucket = self.0.clone();
        let url = url::Url::parse(request.uri()).unwrap();
        let query: BTreeMap<_, _> = url.query_pairs().into_owned().collect();
        let signed = query.contains_key("X-Amz-Signature");
        assert!(signed || request.headers().contains_key("authorization"));
        let method = request.method().to_owned();
        let key = url.path().strip_prefix("/fixture/").unwrap().to_owned();
        let response = if query.contains_key("list-type") {
            // A page that goes on after a key, whether named or a token.
            let after = query.get("start-after");
            let after = query.get("continuation-token").or(after);
            let numbered = (0..bucket.objects).map(|i| format!("tree/{i:05}"));
            let mut keys: Vec<_> = numbered
                .chain(bucket.others.iter().map(|key| key.to_string()))
                .collect();
            keys.sort();
            let mut keys = keys
                .into_iter()
                .filter(|key| key.starts_with(&query["prefix"]) && after.is_none_or(|a| key > a));
            let most = query["max-keys"].parse().unwrap();
            let page: Vec<_> = keys.by_ref().take(most).collect();
            let next = keys
                .next()
                .and(page.last())
                .map(|last| format!("<NextContinuationToken>{last}</NextContinuationToken>"));
            let listed = page.iter().map(|key| {
                let size = contents(key).len();
                format!("<Contents><Key>{key}</Key><Size>{size}</Size></Contents>")
            });
            let xml = format!(
                "<ListBucketResult><IsTruncated>{}</IsTruncated>{}{}</ListBucketResult>",
                next.is_some(),
                listed.collect::<String>(),
                next.unwrap_or_default(),
            );
            HttpResponse::new(200.try_into().unwrap(), SdkBody::from(xml))
        } else if key == "tree" {
            HttpResponse::new(404.try_into().unwrap(), SdkBody::empty())
        } else {
            let asked = query.get("versionId").cloned();
            let mut requests = bucket.requests.lock().unwrap();
            requests.push((method.clone(), key.clone(), asked.clone()));
            if bucket.interrupt == Some(requests.len()) {
                bucket.interrupted.get().unwrap().store(true, Relaxed);
            }
            let version = asked.unwrap_or_else(|| format!("v{}", requests.len()));
            let before = requests.iter().filter(|request| request.1 == key).count();
            drop(requests);
            let gone = bucket.goes == Some(&key[..]) && before > 1;
            if gone || bucket.gone.as_ref() == Some(&key) {
                HttpResponse::new(404.try_into().unwrap(), SdkBody::empty())
            } else {
                let contents = contents(&key);
                let body = if method == "HEAD" {
                    (bucket.versions.lock().unwrap()).insert(key, version.clone());
                    SdkBody::empty()
                } else {
                    SdkBody::from(contents)
                };
                let mut response = HttpResponse::new(200.try_into().unwrap(), body);
                let headers = response.headers_mut();
                headers.insert("content-length", contents.len().to_string());
                headers.insert("etag", "\"tag\"");
                headers.insert("last-modified", "Wed, 23 Dec 2026 09:00:00 GMT");
                headers.insert("x-amz-version-id", version);
                response
            }
        };
        let slow = match method.as_str() {
            "HEAD" => bucket.slow_lookup,
            _ => bucket.slow,
        };
        let slow = slow.is_some_and(|slow| url.path().ends_with(slow));
        HttpConnectorFuture::new(async move {
            let now = bucket.in_flight.fetch_add(1, Relaxed) + 1;
            bucket.most.fetch_max(now, Relaxed);
            tokio::time::sleep(if slow { 3600 * SECOND } else { ANSWER }).await;
            bucket.in_flight.fetch_sub(1, Relaxed);
            Ok(response)
        })
    }
}
impl Bucket {
    /// Whether every lookup came before the first object was read.
    fn looks_up_first(&self) -> bool {
        let requests = self.requests.lock().unwrap();
        let first = requests.iter().position(|r| r.0 == "GET").unwrap();
        requests[first..].iter().all(|r| r.0 == "GET")
    }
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

/// What the signing machine does when it is asked for the GET of a key.
#[derive(Clone, Copy)]
enum Signer {
    /// It is not asked: the copy has its own credentials.
    Unasked,
    Signs,
    Refuses(&'static str),
    RefusesLookup(&'static str),
    Leaves(&'static str),
}
use Signer::*;

/// Copies from `bucket` as `argv` says.
async fn copy(
    bucket: &Arc<Bucket>,
    argv: &[&str],
    signs: Signer,
) -> (Arc<Engine>, Arc<Authorization>, Result<()>) {
    let (engine, authorization) = prepare(bucket, argv, signs);
    let copied = tokio::time::timeout(Duration::from_secs(60), engine.clone().copy());
    let copied = copied.await.expect("the copy ends");
    (engine, authorization, copied)
}

fn prepare(
    bucket: &Arc<Bucket>,
    argv: &[&str],
    signs: Signer,
) -> (Arc<Engine>, Arc<Authorization>) {
    use aws_sdk_s3::config::{Builder, Credentials, Region};
    // Copies overlap with lookups only where enough files can be open.
    crate::raise_nofile();
    let mut engine = engine(argv);
    let display = crate::s3::CopyDisplay::new(engine.args.dry_run);
    let progress = Arc::get_mut(&mut engine.progress).unwrap();
    progress.object_copy = Some(Box::new(display));
    let signer =
        authorization::Signer::fixture(request_for(&engine.args, &engine.options).unwrap());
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
        let asks = |method: &str, key: &str| {
            let asked = |r: &Unsigned| r.method == method && r.key == key;
            batch.iter().any(asked)
        };
        let refuses = match signs {
            Leaves(key) if asks("GET", key) => return,
            Refuses(key) => asks("GET", key),
            RefusesLookup(key) => asks("HEAD", key),
            _ => false,
        };
        let reply = if refuses {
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
    let service = crate::s3::cancel::client(service, engine.uploads.clone());
    let config = Builder::new()
        .behavior_version_latest()
        .region(Region::new("auto"))
        .endpoint_url("https://storage.example")
        .force_path_style(true)
        .credentials_provider(Credentials::new("fixture", "fixture", None, None, "test"));
    let config = match signs {
        Unasked => config.http_client(service),
        _ => {
            engine.authorization = Some(authorization.clone());
            config.http_client(http_client(service, authorization.clone()))
        }
    };
    engine.client = aws_sdk_s3::Client::from_conf(config.build());
    engine.tuning.observe_control(ANSWER);
    bucket.interrupted.set(engine.cancelled.clone()).unwrap();
    (Arc::new(engine), authorization)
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
    let (engine, authorization, result) = copy(&bucket, &argv, Signs).await;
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
    assert!(!bucket.looks_up_first(), "copying waited for every lookup");
    // Signing goes on in few exchanges.
    let exchanges = authorization.exchanges_so_far();
    assert!(exchanges < OBJECTS / 20, "{exchanges}");
}

#[tokio::test(start_paused = true)]
async fn a_limit_of_the_user_covers_lookups_which_come_first() {
    for option in ["--performance-tuning", "--resource-limits"] {
        for (limit, most) in [("s3-requests=3", 3), ("s3-objects=5", 64)] {
            let temp = crate::test_support::tempdir().unwrap();
            let into = temp.path().join("into");
            let argv = ["cp", "--from", "s3://fixture", "--srcs-in", "tree"];
            let limit = [option, limit, "--into", into.to_str().unwrap()];
            let bucket = Arc::new(Bucket::holding(200));
            let (_, _, result) = copy(&bucket, &[&argv[..], &limit].concat(), Signs).await;
            result.unwrap();
            assert_eq!(copied(&into), 200);
            assert_eq!(bucket.most.load(Relaxed), most, "{limit:?}");
            assert!(bucket.looks_up_first(), "{limit:?}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn signed_lookups_share_the_limit_with_an_outstanding_listing() {
    for limit in [
        "--performance-tuning=s3-requests=3",
        "--resource-limits=s3-requests=3",
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let into = temp.path().join("into");
        let argv = [
            "cp",
            "--from",
            "s3://fixture",
            "--srcs-in",
            "tree",
            limit,
            "--into",
            into.to_str().unwrap(),
        ];
        let bucket = Arc::new(Bucket::holding(24));
        let (engine, _authorization) = prepare(&bucket, &argv, Signs);
        // One slot is still held by a page of a previous listing. The
        // lookups and downloads can use the other two without waiting.
        let _listing = engine.source_requests().acquire().await;
        tokio::time::timeout(60 * SECOND, engine.clone().copy())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(copied(&into), 24);
        assert_eq!(bucket.most.load(Relaxed), 2, "{limit}");
        assert!(bucket.looks_up_first());
    }
}

#[tokio::test(start_paused = true)]
async fn a_discarded_signed_listing_keeps_its_slot_until_the_answer() {
    use crate::s3::listing::{engine::Store as _, S3};
    use std::{future::Future as _, task::Poll};

    let bucket = Arc::new(Bucket::holding(1));
    let argv = [
        "cp",
        "--from",
        "s3://fixture",
        "--srcs-in",
        "tree",
        "--performance-tuning=s3-requests=1",
        "--into",
        "d",
    ];
    let (engine, _authorization) = prepare(&bucket, &argv, Signs);
    let store = S3 {
        client: engine.client.clone(),
        bucket: "fixture".into(),
        divides: false,
    };
    let slot = engine.source_requests().acquire().await;
    let page = store.page("tree/", false, None, None);
    let mut listing = Box::pin(engine.pending_listings.run(slot, page));
    std::future::poll_fn(|cx| {
        assert!(listing.as_mut().poll(cx).is_pending());
        if bucket.in_flight.load(Relaxed) == 1 {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    drop(listing);
    assert_eq!(engine.source_requests().in_flight(), 1);
    let _next = tokio::time::timeout(SECOND, engine.source_requests().acquire())
        .await
        .unwrap();
    assert_eq!(bucket.in_flight.load(Relaxed), 0);
}

#[tokio::test(start_paused = true)]
async fn signed_lookups_start_with_their_own_request_count() {
    // A previous batch may have needed only one slot. Lookups start
    // with room for their own batch, within the user's ceiling.
    let temp = crate::test_support::tempdir().unwrap();
    let into = temp.path().join("into");
    let argv = [
        "cp",
        "--from",
        "s3://fixture",
        "--srcs-in",
        "tree",
        "--resource-limits=s3-requests=12",
        "--into",
        into.to_str().unwrap(),
    ];
    let bucket = Arc::new(Bucket::holding(24));
    let (engine, _authorization) = prepare(&bucket, &argv, Signs);
    let plan = engine.download_plan("", None, None).await.unwrap();
    let (ready, signed) = mpsc::channel(plan.jobs.len());
    engine.tuning.configure(1, 1, false);
    engine.authorize_downloads(plan.jobs, ready).await.unwrap();
    assert_eq!(signed.len(), 24);
    assert_eq!(bucket.most.load(Relaxed), 12);
}

/// The user can fix more requests than files can be open.
#[tokio::test(start_paused = true)]
async fn lookups_leave_room_for_other_files() {
    use crate::process::CommandExt as _;
    const CHILD_ENV: &str = "SYQ_TEST_SIGNED_LOOKUPS_LOW_FD_CHILD";
    const TEST: &str = "s3::transfer::authorization::tests::lookups_leave_room_for_other_files";
    if std::env::var_os(CHILD_ENV).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture"])
            .env(CHILD_ENV, "1")
            .status_guarded()
            .unwrap();
        assert!(status.success());
        return;
    }
    let mut limit = crate::fsops::nofile_limits().unwrap();
    (limit.rlim_cur, limit.rlim_max) = (256, 256);
    crate::fsops::set_nofile_limits(&limit).unwrap();
    let temp = crate::test_support::tempdir().unwrap();
    let into = temp.path().join("into");
    let argv = ["cp", "--from", "s3://fixture", "--srcs-in", "tree"];
    let tuning = ["--performance-tuning", "s3-requests=250"];
    let argv = [&argv[..], &tuning, &["--into", into.to_str().unwrap()]].concat();
    let bucket = Arc::new(Bucket::holding(400));
    let (_, _, result) = copy(&bucket, &argv, Signs).await;
    result.unwrap();
    assert_eq!(copied(&into), 400);
    assert_eq!(bucket.most.load(Relaxed), 64);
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
        let (engine, authorization, result) = copy(&bucket, &argv, Signs).await;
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

fn mode(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// The marker may ask for fewer permissions than new directories usually get.
#[tokio::test(start_paused = true)]
async fn a_new_directory_stays_private_if_its_marker_cannot_be_read() {
    for signs in [Unasked, Signs] {
        for prune in [None, Some("--prune"), Some("--prune-before")] {
            let temp = crate::test_support::tempdir().unwrap();
            let into = temp.path().join("into");
            let mut argv = vec!["cp", "--from", "s3://fixture", "--srcs-in", "tree"];
            argv.extend(["--into", into.to_str().unwrap()]);
            argv.extend(prune);
            let bucket = Arc::new(Bucket {
                others: vec!["tree/a/", "tree/a/file", "tree/b/", "tree/b/file"],
                gone: Some("tree/a/".into()),
                ..Bucket::holding(0)
            });
            let (engine, authorization, result) = copy(&bucket, &argv, signs).await;
            result.unwrap();
            assert_eq!(engine.progress.errors.load(Relaxed), 1);
            // Markers are only looked up.
            let signed = authorization.signed_so_far();
            let read = |r: &&Unsigned| r.method == "GET" && !r.key.is_empty();
            let read: Vec<_> = signed.iter().filter(read).map(|r| &r.key[..]).collect();
            assert!(matches!(signs, Unasked) || read == ["tree/a/file", "tree/b/file"]);
            for directory in ["a", "b"] {
                let file = std::fs::read(into.join(directory).join("file"));
                assert_eq!(file.unwrap(), BODY.as_bytes());
            }
            let usual = temp.path().join("usual");
            std::fs::create_dir(&usual).unwrap();
            assert_eq!(mode(&into.join("a")), 0o700, "{prune:?}");
            assert_eq!(mode(&into.join("b")), mode(&usual), "{prune:?}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn pruning_before_a_signed_download_waits_for_every_signature() {
    let temp = crate::test_support::tempdir().unwrap();
    let into = temp.path().join("into");
    for (signs, fails) in [
        (Refuses("tree/00399"), true),
        (Leaves("tree/00399"), true),
        (Signs, false),
    ] {
        std::fs::create_dir_all(&into).unwrap();
        std::fs::write(into.join("extra"), BODY).unwrap();
        let argv = ["cp", "--from", "s3://fixture", "--srcs-in", "tree"];
        let argv = [
            &argv[..],
            &["--prune-before", "--into", into.to_str().unwrap()],
        ]
        .concat();
        let bucket = Arc::new(Bucket::holding(400));
        let (_, _, result) = copy(&bucket, &argv, signs).await;
        assert_eq!(result.is_err(), fails);
        assert_eq!(into.join("extra").exists(), fails);
        assert_eq!(copied(&into), if fails { 1 } else { 400 });
        assert_eq!(bucket.sent("GET").len(), if fails { 0 } else { 400 });
    }
}

#[tokio::test(start_paused = true)]
async fn a_copy_ends_when_the_rest_cannot_be_signed() {
    for (signs, message) in [
        (Refuses("tree/02000"), "outside the approved paths"),
        (Leaves("tree/02000"), "disconnected during preparation"),
    ] {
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
        let (_, authorization, result) = copy(&bucket, &argv, signs).await;
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains(message), "{error}");
        // What was signed for before may have been copied, and nothing else.
        let signed = authorization.signed_so_far();
        let gets = signed.iter().filter(|r| r.method == "GET");
        let gets: std::collections::BTreeSet<_> = gets.map(|r| r.key.clone()).collect();
        let read = bucket.sent("GET");
        assert!(read.len() < 3000 && !gets.contains("tree/02000"));
        assert!(read.keys().all(|key| gets.contains(key)));
    }
}

/// Not even for a large object that it was already allowed to read.
#[tokio::test(start_paused = true)]
async fn a_copy_that_cannot_go_on_does_not_wait_for_objects_under_way() {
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
    let bucket = Arc::new(Bucket {
        others: vec!["tree/.a/", "tree/.a/file", "tree/.slow"],
        slow: Some("tree/.slow"),
        ..Bucket::holding(3000)
    });
    let started = tokio::time::Instant::now();
    let (engine, _, result) = copy(&bucket, &argv, Refuses("tree/02000")).await;
    let error = format!("{:#}", result.unwrap_err());
    assert!(error.contains("outside the approved paths"), "{error}");
    assert!(started.elapsed() < 10 * SECOND, "{:?}", started.elapsed());
    assert!(bucket.sent("GET").contains_key("tree/.slow"));
    // The refusal is the one error. What was cut short is copied next time.
    assert_eq!(engine.progress.errors.load(Relaxed), 0);
    assert!(!into.join(".slow").exists());
    // A directory that is there has its permissions: the next copy would
    // leave them as they are.
    let usual = temp.path().join("usual");
    std::fs::create_dir(&usual).unwrap();
    assert_eq!(mode(&into.join(".a")), mode(&usual));
}

#[tokio::test(start_paused = true)]
async fn an_interrupted_copy_ends_while_objects_are_looked_up_and_copied() {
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
    let bucket = Arc::new(Bucket {
        interrupt: Some(2500),
        ..Bucket::holding(3000)
    });
    let (_, authorization, result) = copy(&bucket, &argv, Signs).await;
    let error = format!("{:#}", result.unwrap_err());
    assert!(error.contains("cancelled"), "{error}");
    // Nobody is told that the signing machine is no longer needed.
    let more = Unsigned::new("HEAD", "tree/more");
    authorization.authorize(vec![more]).unwrap();
    let (looked_up, read) = (bucket.sent("HEAD").len(), bucket.sent("GET").len());
    assert!(looked_up < 3000 && read > 0, "{looked_up}, {read}");
}

/// The lookups of a large plan are signed in groups. A refusal of a later one
/// does not wait for the results of the first.
#[tokio::test(start_paused = true)]
async fn a_refused_lookup_ends_the_copy_while_others_are_under_way() {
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
    let bucket = Arc::new(Bucket {
        slow_lookup: Some("tree/00000"),
        ..Bucket::holding(EXCHANGE_REQUESTS + 1)
    });
    let started = tokio::time::Instant::now();
    let (_, _, result) = copy(&bucket, &argv, RefusesLookup("tree/16384")).await;
    let error = format!("{:#}", result.unwrap_err());
    assert!(error.contains("outside the approved paths"), "{error}");
    assert!(started.elapsed() < 10 * SECOND, "{:?}", started.elapsed());
    assert_eq!(copied(&into), 0);
}

#[tokio::test(start_paused = true)]
async fn an_object_looked_up_by_its_name_is_not_looked_up_again() {
    for version in [None, Some("chosen")] {
        let temp = crate::test_support::tempdir().unwrap();
        let file = temp.path().join("file");
        let mut argv = vec!["cp", "--from", "s3://fixture", "tree/00000", "--as"];
        argv.push(file.to_str().unwrap());
        argv.extend(version.iter().flat_map(|v| ["--s3-version-id", v]));
        let bucket = Arc::new(Bucket::holding(1));
        let (_, authorization, result) = copy(&bucket, &argv, Signs).await;
        result.unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), BODY.as_bytes());
        assert_eq!(bucket.sent("HEAD").len(), 1);
        // The version read is the one looked up, which is the one asked for.
        let looked_up = bucket.versions.lock().unwrap()["tree/00000"].clone();
        assert!(version.is_none_or(|version| version == looked_up));
        assert_eq!(bucket.sent("GET")["tree/00000"], Some(looked_up.clone()));
        for request in authorization.signed_so_far() {
            let pinned = request.query.get("versionId") == Some(&looked_up);
            assert!(pinned || version.is_none() && request.method == "HEAD");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn pruning_first_looks_again_for_an_object_named_by_its_key() {
    for goes in [Some("named"), None] {
        let temp = crate::test_support::tempdir().unwrap();
        let into = temp.path().join("into");
        std::fs::create_dir_all(into.join("tree")).unwrap();
        std::fs::write(into.join("tree/extra"), BODY).unwrap();
        let argv = ["cp", "--from", "s3://fixture", "named", "--src-dir", "tree"];
        let argv = [
            &argv[..],
            &["--prune-before", "--into", into.to_str().unwrap()],
        ]
        .concat();
        let bucket = Arc::new(Bucket {
            goes,
            ..Bucket::holding(3)
        });
        let (engine, _, result) = copy(&bucket, &argv, Signs).await;
        result.unwrap();
        let gone = goes.is_some();
        assert_eq!(engine.progress.errors.load(Relaxed), gone as u64);
        assert_eq!(into.join("tree/extra").exists(), gone);
        assert_eq!(into.join("named").exists(), !gone);
        assert!(into.join("tree/00002").exists());
    }
}
