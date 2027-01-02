use super::*;
use aws_smithy_runtime_api::client::{
    http::{http_client_fn, HttpConnector, HttpConnectorFuture, SharedHttpConnector},
    orchestrator::{HttpRequest, HttpResponse},
};
use aws_smithy_types::body::SdkBody;
use std::sync::{Arc, Mutex};

type RecordedRequest = (String, String, String);

#[derive(Debug, Clone)]
struct Requests(Arc<Mutex<Vec<RecordedRequest>>>);
impl HttpConnector for Requests {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let method = request.method().to_owned();
        let uri = request.uri().to_string();
        let body = String::from_utf8(request.body().bytes().unwrap_or_default().to_vec()).unwrap();
        self.0
            .lock()
            .unwrap()
            .push((method.clone(), uri.clone(), body.clone()));
        HttpConnectorFuture::new(async move {
            let mut response = if method == "HEAD" {
                let key = uri.rsplit('/').next().unwrap();
                let status = match key {
                    "missing" => 404,
                    "denied" => 403,
                    "unavailable" => 503,
                    _ => 200,
                };
                let header = if key == "content-disposition" {
                    "content-disposition"
                } else {
                    "x-amz-meta-label"
                };
                HttpResponse::try_from(
                    http::Response::builder()
                        .status(status)
                        .header(header, http::HeaderValue::from_bytes(b"caf\xe9").unwrap())
                        .body(SdkBody::empty())
                        .unwrap(),
                )
                .unwrap()
            } else if method == "DELETE" {
                let mut response = HttpResponse::new(204.try_into().unwrap(), SdkBody::empty());
                let url = url::Url::parse(&uri).unwrap();
                if let Some((_, id)) = url.query_pairs().find(|(key, _)| key == "versionId") {
                    response
                        .headers_mut()
                        .insert("x-amz-version-id", id.into_owned());
                }
                response
            } else {
                assert_eq!(method, "POST");
                // Accept either a regular or versioned batch and echo its targets.
                let body = format!(
                    "<DeleteResult>{}</DeleteResult>",
                    body.split("<Object>")
                        .skip(1)
                        .map(|entry| format!(
                            "<Deleted>{}</Deleted>",
                            entry.split("</Object>").next().unwrap()
                        ))
                        .collect::<String>()
                );
                HttpResponse::new(200.try_into().unwrap(), SdkBody::from(body))
            };
            let length = response
                .body()
                .bytes()
                .unwrap_or_default()
                .len()
                .to_string();
            response.headers_mut().insert("content-length", length);
            Ok(response)
        })
    }
}

fn client(transport: Requests, endpoint: &str) -> Client {
    Client::from_conf(
        aws_sdk_s3::config::Builder::new()
            .behavior_version_latest()
            .region(aws_sdk_s3::config::Region::new("us-east-1"))
            .credentials_provider(aws_sdk_s3::config::Credentials::new(
                "test", "test", None, None, "fixture",
            ))
            .retry_config(aws_sdk_s3::config::retry::RetryConfig::disabled())
            .endpoint_url(endpoint)
            .force_path_style(true)
            .http_client(http_client_fn(move |_, _| {
                SharedHttpConnector::new(transport.clone())
            }))
            .build(),
    )
}

#[tokio::test]
async fn removal_ignores_unreadable_metadata_only_for_its_existence_check() {
    let requests = Requests(Arc::new(Mutex::new(Vec::new())));
    let client = client(requests, "https://storage.example");
    for key in ["content-disposition", "x-amz-meta-label"] {
        assert!(present(&client, "bucket", key).await.unwrap().is_some());
        // The same client must still reject unreadable metadata on a copy HEAD.
        assert!(client
            .head_object()
            .bucket("bucket")
            .key(key)
            .send()
            .await
            .is_err());
    }
    assert!(present(&client, "bucket", "missing")
        .await
        .unwrap()
        .is_none());
    for key in ["denied", "unavailable"] {
        assert!(present(&client, "bucket", key).await.is_err(), "{key}");
    }
}

#[tokio::test]
async fn tigris_version_deletion_uses_individual_requests_and_other_deletion_stays_batched() {
    for (endpoint, tigris) in [
        ("https://t3.storage.dev", true),
        ("https://fly.storage.tigris.dev", true),
        ("https://region.tigris.dev:9443", true),
        ("https://T3.STORAGE.DEV", true),
        ("https://s3.us-east-1.amazonaws.com", false),
        ("https://storage.example", false),
        ("https://t3.storage.dev.example", false),
        ("https://nottigris.dev", false),
        ("https://storage.example/t3.storage.dev", false),
    ] {
        for flag in [None, Some("--s3-version-id=v1"), Some("--s3-all-versions")] {
            let mut argv = vec![
                "rm",
                "--on=s3://bucket",
                "object",
                "--s3-endpoint",
                endpoint,
            ];
            argv.extend(flag);
            let args = Args::parse_args(
                &argv
                    .iter()
                    .map(std::ffi::OsString::from)
                    .collect::<Vec<_>>(),
            )
            .unwrap();
            for authorized in [false, true] {
                let requests = Requests(Arc::new(Mutex::new(Vec::new())));
                let client = client(requests.clone(), endpoint);
                let targets: Vec<_> = (1..=if flag == Some("--s3-version-id=v1") {
                    1
                } else {
                    2
                })
                    .map(|n| delete::Target {
                        key: format!("object{n}"),
                        version: flag.map(|_| format!("v{n}")),
                        etag: None,
                    })
                    .collect();
                let deleter = delete::Deleter {
                    client: &client,
                    bucket: "bucket",
                    retries: 2,
                    concurrency: crate::deletion::Concurrency::s3(&args),
                    individual: args
                        .storage
                        .remove
                        .individual_deletes(args.storage.options.as_ref().unwrap(), authorized),
                };
                let mut completed = 0;
                deleter
                    .run(
                        &targets,
                        |target| target.clone(),
                        &|| Ok(()),
                        |_, result| {
                            assert!(result.is_ok(), "{endpoint}, {flag:?}: {result:?}");
                            completed += 1;
                        },
                    )
                    .await
                    .unwrap();
                assert_eq!(completed, targets.len());
                let calls = requests.0.lock().unwrap();
                if authorized || (tigris && flag.is_some()) {
                    assert_eq!(calls.len(), targets.len());
                    for (method, uri, _) in calls.iter() {
                        assert_eq!(method, "DELETE", "{endpoint}, {flag:?}");
                        let url = url::Url::parse(uri).unwrap();
                        let target = targets
                            .iter()
                            .find(|t| url.path().ends_with(&t.key))
                            .unwrap();
                        let version = url
                            .query_pairs()
                            .find(|(key, _)| key == "versionId")
                            .map(|(_, value)| value.into_owned());
                        assert_eq!(version, target.version);
                    }
                } else {
                    assert_eq!(calls.len(), 1);
                    assert_eq!(calls[0].0, "POST", "{endpoint}, {flag:?}");
                    assert!(calls[0].1.contains("?delete"));
                    for target in &targets {
                        assert!(calls[0].2.contains(&format!("<Key>{}</Key>", target.key)));
                        if let Some(version) = &target.version {
                            assert!(calls[0]
                                .2
                                .contains(&format!("<VersionId>{version}</VersionId>")));
                        }
                    }
                }
            }
        }
    }
}

/// A bucket that answers a HEAD or a listing after a while.
#[derive(Debug, Default)]
struct Bucket {
    keys: std::collections::BTreeSet<String>,
    /// Keys and prefixes answered with this status, this late.
    refused: Vec<(&'static str, u16, u64)>,
    log: Mutex<Vec<String>>,
    /// Requests being answered, and the most there were at once.
    active: std::sync::atomic::AtomicUsize,
    most: std::sync::atomic::AtomicUsize,
}
const ANSWER: u64 = 100;

impl Bucket {
    fn holding(keys: impl IntoIterator<Item = String>) -> Self {
        Self {
            keys: keys.into_iter().collect(),
            ..Default::default()
        }
    }
    fn answer(&self, method: &str, uri: &str) -> (u16, String) {
        let url = url::Url::parse(uri).unwrap();
        let query: std::collections::HashMap<_, _> = url.query_pairs().collect();
        let key = url.path().strip_prefix("/bucket").unwrap();
        let key = key.trim_start_matches('/').to_owned();
        let name = query.get("prefix").map_or(key, |p| p.to_string());
        self.log.lock().unwrap().push(format!("{method} {name}"));
        if let Some((_, status, _)) = self.refused.iter().find(|(k, ..)| *k == name) {
            return (*status, String::new());
        }
        let keys = &self.keys;
        if method == "HEAD" {
            return (if keys.contains(&name) { 200 } else { 404 }, String::new());
        }
        assert_eq!(method, "GET", "planning only reads");
        let found = keys.iter().filter(|key| key.starts_with(&name));
        let found = found.map(|key| {
            if query.contains_key("versions") {
                format!("<Version><Key>{key}</Key><VersionId>v</VersionId></Version>")
            } else {
                format!("<Contents><Key>{key}</Key><Size>1</Size></Contents>")
            }
        });
        let root = if query.contains_key("versions") {
            "ListVersionsResult"
        } else {
            "ListBucketResult"
        };
        let found = found.collect::<String>();
        (
            200,
            format!("<{root}><IsTruncated>false</IsTruncated>{found}</{root}>"),
        )
    }
}

#[derive(Debug, Clone)]
struct Serve(Arc<Bucket>);
impl HttpConnector for Serve {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let bucket = self.0.clone();
        let (method, uri) = (request.method().to_owned(), request.uri().to_string());
        HttpConnectorFuture::new(async move {
            let active = bucket.active.fetch_add(1, Relaxed) + 1;
            bucket.most.fetch_max(active, Relaxed);
            let late = bucket.refused.iter().find(|(key, ..)| uri.contains(key));
            let wait = late.map_or(ANSWER, |(_, _, wait)| *wait);
            tokio::time::sleep(std::time::Duration::from_millis(wait)).await;
            bucket.active.fetch_sub(1, Relaxed);
            let (status, body) = bucket.answer(&method, &uri);
            Ok(HttpResponse::new(
                status.try_into().unwrap(),
                SdkBody::from(body),
            ))
        })
    }
}

/// What planning `selectors` gives: the selected keys with the selector that
/// chose each, or the error, and the result records.
async fn planned(
    bucket: &Arc<Bucket>,
    selectors: &[&str],
    adjust: impl FnOnce(&mut Args),
) -> (Result<Vec<(String, u64)>>, Vec<serde_json::Value>) {
    planned_with(bucket, selectors, adjust, None).await
}

/// As [`planned`], with requests that `signed` signs, if given.
async fn planned_with(
    bucket: &Arc<Bucket>,
    selectors: &[&str],
    adjust: impl FnOnce(&mut Args),
    signed: Option<&Arc<Authorization>>,
) -> (Result<Vec<(String, u64)>>, Vec<serde_json::Value>) {
    let endpoint = "https://storage.example";
    let temp = crate::test_support::tempdir().unwrap();
    let results = temp.path().join("results");
    let mut argv: Vec<std::ffi::OsString> = ["rm", "--on=s3://bucket", "--s3-endpoint", endpoint]
        .iter()
        .chain(selectors)
        .map(Into::into)
        .collect();
    argv.extend(["--results".into(), results.clone().into()]);
    let mut args = Args::parse_args(&argv).unwrap();
    adjust(&mut args);
    let progress = Progress::new(false, false, args.output.width);
    progress.set_results(crate::results::start(&args, RunMode::Rm).unwrap().unwrap());
    let mut summary = RmResultRecord {
        status: crate::results::Status::Success,
        exit_code: 0,
        dry_run: true,
        selectors_total: args.native.locations.len() as u64,
        selectors_resolved: 0,
        selectors_missing: 0,
        entries_planned: 0,
        entries_removed: 0,
        entries_already_absent: 0,
        entries_failed: 0,
        errors: 0,
        elapsed_ms: 0,
    };
    let bucket = bucket.clone();
    let service = http_client_fn(move |_, _| SharedHttpConnector::new(Serve(bucket.clone())));
    let service = match signed {
        Some(signed) => crate::s3::authorization::http_client(service, signed.clone()),
        None => service,
    };
    let client = Client::from_conf(
        client(Requests(Default::default()), endpoint)
            .config()
            .to_builder()
            .http_client(service)
            .build(),
    );
    let control = Default::default();
    let lookup = Lookup::new(&args, &client, Some(endpoint), &control, signed).unwrap();
    let entries = plan(&lookup, &progress, &mut summary).await;
    let records = std::fs::read_to_string(results).unwrap();
    (
        entries.map(|entries| entries.into_iter().map(|e| (e.key, e.selector)).collect()),
        records
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|record| record["type"] == "selection_result")
            .collect(),
    )
}

#[tokio::test(start_paused = true)]
async fn selectors_are_looked_up_side_by_side_within_the_request_limit() {
    let keys: Vec<_> = (0..100).map(|i| format!("k{i:03}")).collect();
    let files: Vec<_> = (0..30).map(|i| format!("tree{i:02}/file")).collect();
    let bucket = || Arc::new(Bucket::holding([keys.clone(), files.clone()].concat()));
    let trees: Vec<_> = (0..30).map(|i| format!("--src-dir=tree{i:02}")).collect();
    let selectors: Vec<&str> = keys.iter().chain(&trees).map(String::as_str).collect();
    let expected: Vec<_> = keys.iter().chain(&files).cloned().zip(0..).collect();
    let fixed: fn(&mut Args) = |args| {
        args.transfer.tuning_options = Some("s3-requests=4".parse().unwrap());
    };
    let ceiling: fn(&mut Args) = |args| {
        args.transfer.resource_limits = Some("s3-requests=3".parse().unwrap());
    };
    for (all_versions, limit, most) in [
        (false, None, 32..=256),
        (true, None, 32..=256),
        (false, Some(fixed), 4..=4),
        (true, Some(fixed), 4..=4),
        (false, Some(ceiling), 3..=3),
    ] {
        let bucket = bucket();
        let started = tokio::time::Instant::now();
        let (entries, records) = planned(&bucket, &selectors, |args| {
            args.storage.remove.s3_all_versions = all_versions;
            if let Some(limit) = limit {
                limit(args);
            }
        })
        .await;
        assert_eq!(entries.unwrap(), expected);
        assert!(most.contains(&bucket.most.load(Relaxed)), "{bucket:?}");
        let requests = bucket.log.lock().unwrap().len();
        assert_eq!(requests, selectors.len());
        let rounds = requests.div_ceil(*most.start()) as u64;
        assert!(started.elapsed().as_millis() as u64 <= ANSWER * (rounds + 1));
        let recorded = records.iter().map(|r| r["selector"].as_u64().unwrap());
        assert!(recorded.eq(0..selectors.len() as u64), "{records:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn the_first_selector_that_fails_gives_the_error_however_late() {
    let refused = [
        ("late", 403, 10 * ANSWER),
        ("early", 409, 1),
        ("tree/", 410, 1),
    ];
    let bucket = Arc::new(Bucket {
        refused: refused.into(),
        ..Bucket::holding(["a", "b"].map(String::from))
    });
    let selectors = ["a", "missing", "late", "early", "--src-dir=tree", "b"];
    let (result, records) = planned(&bucket, &selectors, |_| ()).await;
    let error = format!("{:#}", result.unwrap_err());
    assert!(error.contains("403"), "{error}");
    let recorded: Vec<_> = records
        .iter()
        .map(|record| record["status"].as_str().unwrap())
        .collect();
    assert_eq!(recorded, ["resolved", "missing"]);
}

#[tokio::test(start_paused = true)]
async fn the_lookups_of_named_keys_are_signed_together() {
    let keys: Vec<_> = (0..300).map(|i| format!("k{i:03}")).collect();
    let selectors: Vec<&str> = keys.iter().map(String::as_str).collect();
    let args = [
        "rm",
        "--on=s3://bucket",
        "--s3-endpoint=https://storage.example",
    ];
    let args: Vec<_> = args.iter().chain(&selectors).map(Into::into).collect();
    let args = Args::parse_args(&args).unwrap();
    let options = args.storage.options.as_ref().unwrap();
    let request = crate::s3::authorization::request_for(&args, options).unwrap();
    let signer = crate::s3::authorization::Signer::fixture(request);
    let configuration = signer.configuration.clone();
    let (local, mut remote) = std::os::unix::net::UnixStream::pair().unwrap();
    std::thread::spawn(move || {
        crate::destination::storage::serve_signing(&mut remote, &signer, || false)
    });
    let signed = Arc::new(Authorization::new("bucket".into(), configuration, local));
    // One of the keys is missing, which takes a listing to find out.
    let bucket = Arc::new(Bucket::holding(keys[1..].iter().cloned()));
    let (entries, records) = planned_with(&bucket, &selectors, |_| (), Some(&signed)).await;
    assert_eq!(entries.unwrap().len(), 299);
    assert_eq!(records.len(), 300);
    let requests = signed.signed_so_far();
    let heads = requests.iter().filter(|r| r.method == "HEAD");
    assert_eq!((heads.count(), requests.len()), (300, 301));
    assert_eq!(signed.exchanges_so_far(), 2);
}
