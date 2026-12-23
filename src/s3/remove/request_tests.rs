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
        assert!(present(&client, "bucket", key).await.unwrap());
        // The same client must still reject unreadable metadata on a copy HEAD.
        assert!(client
            .head_object()
            .bucket("bucket")
            .key(key)
            .send()
            .await
            .is_err());
    }
    assert!(!present(&client, "bucket", "missing").await.unwrap());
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
    keys: Mutex<std::collections::BTreeSet<String>>,
    /// Keys and prefixes answered with this status, this late.
    refused: Vec<(&'static str, u16, u64)>,
    /// Versions in the order of a listing: key, version and whether it is a
    /// delete marker. Without any, each key has the version `v`.
    history: Vec<(String, String, bool)>,
    /// The status of a listing by directory, if it is refused.
    delimiter: Option<u16>,
    /// The only prefix that a policy allows listing, if there is one.
    allowed: Option<&'static str>,
    /// What listings by directory leave out.
    omitted: Vec<String>,
    /// A listing by directory comes from before versioning was suspended and
    /// a deletion replaced each version `null` with a delete marker.
    suspended: bool,
    log: Mutex<Vec<String>>,
    /// Requests being answered, and the most there were at once.
    active: std::sync::atomic::AtomicUsize,
    most: std::sync::atomic::AtomicUsize,
}
const ANSWER: u64 = 100;

impl Bucket {
    fn holding(keys: impl IntoIterator<Item = String>) -> Self {
        Self {
            keys: Mutex::new(keys.into_iter().collect()),
            ..Default::default()
        }
    }
    fn count(&self, kind: &str) -> usize {
        let log = self.log.lock().unwrap();
        log.iter().filter(|r| r.starts_with(kind)).count()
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
        let keys = self.keys.lock().unwrap();
        if method == "HEAD" {
            return (if keys.contains(&name) { 200 } else { 404 }, String::new());
        }
        assert_eq!(method, "GET", "planning only reads");
        if query.contains_key("versions") {
            let field = |field: &str| query.get(field).map(|value| value.to_string());
            assert_eq!(field("max-keys").as_deref(), Some("1000"));
            if let Some(status) = self.delimiter.filter(|_| query.contains_key("delimiter")) {
                return (status, String::new());
            }
            if self.allowed.is_some_and(|allowed| allowed != name) {
                return (403, String::new());
            }
            let every = keys.iter().map(|key| (key.clone(), "v".to_owned(), false));
            let mut history = match &self.history[..] {
                [] => every.collect(),
                history => history.to_vec(),
            };
            if self.suspended && query.contains_key("delimiter") {
                for (_, version, marker) in &mut history {
                    *marker &= version != "null";
                }
            }
            let mut page = versions_page(&history, &name, field);
            for part in &self.omitted {
                if query.contains_key("delimiter") {
                    page = page.replace(part, "");
                }
            }
            return (200, page);
        }
        let found = keys.iter().filter(|key| key.starts_with(&name));
        let found = found
            .map(|key| format!("<Contents><Key>{key}</Key><Size>1</Size></Contents>"))
            .collect::<String>();
        (
            200,
            format!("<ListBucketResult><IsTruncated>false</IsTruncated>{found}</ListBucketResult>"),
        )
    }
}

/// A page of at most 1000 versions and common prefixes of `history`.
fn versions_page(
    history: &[(String, String, bool)],
    prefix: &str,
    field: impl Fn(&str) -> Option<String>,
) -> String {
    let directory = |key: &str| {
        let rest = key[prefix.len()..].find('/')?;
        field("delimiter").map(|_| key[..=prefix.len() + rest].to_owned())
    };
    // A page goes on after a version, or after a common prefix.
    let after = field("key-marker").map(|key| {
        let version = field("version-id-marker");
        let last = history.iter().rposition(|(k, v, _)| match &version {
            Some(version) => *k == key && v == version,
            None => k.starts_with(&key),
        });
        last.unwrap() + 1
    });
    let mut items = 0;
    let mut last: Option<(String, Option<&str>)> = None;
    let mut found = String::new();
    let mut more = false;
    for (key, version, marker) in &history[after.unwrap_or(0)..] {
        if !key.starts_with(prefix) {
            continue;
        }
        let directory = directory(key);
        if let (Some(directory), Some((last, None))) = (&directory, &last) {
            if directory == last {
                continue;
            }
        }
        if items == 1000 {
            more = true;
            break;
        }
        items += 1;
        if let Some(directory) = directory {
            found += &format!("<CommonPrefixes><Prefix>{directory}</Prefix></CommonPrefixes>");
            last = Some((directory, None));
        } else {
            let tag = if *marker { "DeleteMarker" } else { "Version" };
            found += &format!("<{tag}><Key>{key}</Key><VersionId>{version}</VersionId></{tag}>");
            last = Some((key.clone(), Some(version)));
        }
    }
    let mut next = String::new();
    if let Some((key, version)) = last.filter(|_| more) {
        next += &format!("<NextKeyMarker>{key}</NextKeyMarker>");
        if let Some(version) = version {
            next += &format!("<NextVersionIdMarker>{version}</NextVersionIdMarker>");
        }
    }
    format!(
        "<ListVersionsResult><IsTruncated>{more}</IsTruncated>{next}{found}</ListVersionsResult>"
    )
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
    listed: Option<&HashSet<String>>,
    adjust: impl FnOnce(&mut Args),
) -> (Result<Vec<(String, u64)>>, Vec<serde_json::Value>) {
    let (entries, records) = planned_entries(bucket, selectors, listed, adjust).await;
    let selected = |entries: Vec<Entry>| entries.into_iter().map(|e| (e.key, e.selector));
    (entries.map(|e| selected(e).collect()), records)
}

async fn planned_entries(
    bucket: &Arc<Bucket>,
    selectors: &[&str],
    listed: Option<&HashSet<String>>,
    adjust: impl FnOnce(&mut Args),
) -> (Result<Vec<Entry>>, Vec<serde_json::Value>) {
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
    let client = Client::from_conf(
        client(Requests(Default::default()), endpoint)
            .config()
            .to_builder()
            .http_client(http_client_fn(move |_, _| {
                SharedHttpConnector::new(Serve(bucket.clone()))
            }))
            .build(),
    );
    let lookup = Lookup::new(&args, &client, Some(endpoint), listed).unwrap();
    let entries = plan(&lookup, &progress, &mut summary).await;
    let records = std::fs::read_to_string(results).unwrap();
    (
        entries,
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
        let (entries, records) = planned(&bucket, &selectors, None, |args| {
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
    let (result, records) = planned(&bucket, &selectors, None, |_| ()).await;
    let error = format!("{:#}", result.unwrap_err());
    assert!(error.contains("403"), "{error}");
    let recorded: Vec<_> = records
        .iter()
        .map(|record| record["status"].as_str().unwrap())
        .collect();
    assert_eq!(recorded, ["resolved", "missing"]);
}

/// The copy of a move may take hours. What it leaves to look up again is what
/// may hold something new.
#[tokio::test(start_paused = true)]
async fn a_move_looks_up_only_what_its_copy_could_add_to() {
    let listed = ["named", "tree/", "tree/a"].map(String::from);
    let bucket = Arc::new(Bucket::holding(listed.clone()));
    let selectors = ["named", "absent", "--src-dir=tree"];
    let (before, _) = planned(&bucket, &selectors, None, |_| ()).await;
    let listed: HashSet<_> = listed.into();
    let selected = before.unwrap().into_iter().map(|(key, _)| key);
    assert_eq!(selected.collect::<HashSet<_>>(), listed);

    let added = ["named/beneath", "absent", "tree/new"].map(String::from);
    bucket.keys.lock().unwrap().extend(added);
    bucket.log.lock().unwrap().clear();
    let (after, _) = planned(&bucket, &selectors, Some(&listed), |_| ()).await;
    assert_eq!(bucket.count("HEAD named"), 0);
    assert_eq!(bucket.count("HEAD absent"), 1);
    assert_eq!(bucket.count("GET tree/"), 1);
    let entries = after.unwrap().into_iter().map(|(key, selector)| Entry {
        key,
        version: None,
        marker: false,
        selector,
    });
    let (remove, new) = split_listed(entries.collect(), &listed);
    let remove: Vec<_> = remove.into_iter().map(|entry| entry.key).collect();
    assert_eq!(remove, ["named", "tree/a"]);
    assert_eq!(new, ["absent", "tree/new"]);
}

/// Every version is found once however the prefix is divided, also where a
/// directory holds only delete markers, or one key fills several pages.
#[tokio::test(start_paused = true)]
async fn version_histories_are_listed_by_directory_and_whole() {
    let mut history = Vec::new();
    let mut add = |key: String, version: usize, marker| {
        history.push((key, format!("v{version}"), marker));
    };
    add("tree-other/file".into(), 0, false);
    add("tree/".into(), 0, false);
    for directory in 0..8 {
        for i in 0..1500 {
            let (key, version) = match directory {
                2 => ("many".to_owned(), i),
                _ => (format!("k{:04}", i / 3), i % 3),
            };
            let marker = directory == 5 || (directory != 2 && i % 3 == 0);
            add(format!("tree/d{directory}/{key}"), version, marker);
        }
    }
    add("tree/last".into(), 1, true);
    add("tree/last".into(), 0, false);
    let expected: Vec<_> = history[1..].to_vec();
    let one: fn(&mut Args) = |args| {
        args.transfer.tuning_options = Some("s3-requests=1".parse().unwrap());
    };
    let pages = expected.len().div_ceil(1000);
    // A policy may refuse the directories, or a service the delimiter.
    for (limit, allowed, delimiter, most, requests) in [
        (None, None, None, 8, 8 * 2 + 2),
        (Some(one), None, None, 1, pages),
        (None, Some("tree/"), None, 8, pages + 2 + 8),
        (None, None, Some(501), 2, pages + 1),
        (None, None, Some(403), 2, pages + 1),
    ] {
        let bucket = Arc::new(Bucket {
            history: history.clone(),
            allowed,
            delimiter,
            ..Default::default()
        });
        let (entries, _) = planned_entries(&bucket, &["--src-dir=tree"], None, |args| {
            args.storage.remove.s3_all_versions = true;
            if let Some(limit) = limit {
                limit(args);
            }
        })
        .await;
        let entries: Vec<_> = entries
            .unwrap()
            .into_iter()
            .map(|entry| (entry.key, entry.version.unwrap(), entry.marker))
            .collect();
        // Delete markers go last. Each kind keeps the order of the listing.
        let (markers, data): (Vec<_>, Vec<_>) = expected.iter().cloned().partition(|e| e.2);
        assert!(
            entries == [data, markers].concat(),
            "{allowed:?} {delimiter:?}"
        );
        let sent = bucket.log.lock().unwrap().len();
        assert!(
            sent <= requests,
            "{sent} requests, {allowed:?} {delimiter:?}"
        );
        assert!(bucket.most.load(Relaxed) <= most);
        if limit.is_none() && allowed.is_none() && delimiter.is_none() {
            assert_eq!(bucket.most.load(Relaxed), most);
        }
    }
}

/// The keys, versions and kinds that purging `tree/` selects, and the bucket.
async fn purged(bucket: Bucket) -> (Vec<(String, String, bool)>, Arc<Bucket>) {
    let bucket = Arc::new(bucket);
    let purge = |args: &mut Args| args.storage.remove.s3_all_versions = true;
    let (entries, _) = planned_entries(&bucket, &["--src-dir=tree"], None, purge).await;
    let entries = entries.unwrap().into_iter();
    let entries = entries.map(|entry| (entry.key, entry.version.unwrap(), entry.marker));
    (entries.collect(), bucket)
}

/// Directories are listed whole or not at all. With too many to list each by
/// itself, the listing goes on one page after another.
#[tokio::test(start_paused = true)]
async fn version_histories_are_listed_by_whole_directories_only() {
    for (directories, versions, side_by_side) in [(40, 1000, true), (90, 400, false)] {
        let mut history = Vec::new();
        for directory in 0..directories {
            for i in 0..versions {
                let key = format!("tree/d{directory:02}/k{:03}", i / 2);
                history.push((key, format!("v{}", i % 2), i % 2 == 0));
            }
        }
        // Objects beside the directories, whose names start alike.
        for object in ["tree/d1", "tree/d15", "tree/d1x", "tree/d8"] {
            for (version, marker) in [("v2", true), ("v1", false), ("v0", false)] {
                history.push((object.to_owned(), version.to_owned(), marker));
            }
        }
        history.sort_by(|a, b| a.0.cmp(&b.0));
        let pages = history.len().div_ceil(1000);
        let (markers, data): (Vec<_>, Vec<_>) = history.iter().cloned().partition(|entry| entry.2);
        let (entries, bucket) = purged(Bucket {
            history,
            ..Default::default()
        })
        .await;
        assert!(entries == [data, markers].concat());
        let log = bucket.log.lock().unwrap();
        assert!(log.iter().all(|request| request.ends_with('/')), "{log:?}");
        if side_by_side {
            assert_eq!(log.len(), 2 + directories);
            assert!(bucket.most.load(Relaxed) > 8, "{:?}", bucket.most);
        } else {
            // The page by directory was in vain.
            assert_eq!(log.len(), pages + 1);
        }
    }
}

/// A listing by directory that shows itself incomplete is not relied on.
#[tokio::test(start_paused = true)]
async fn version_histories_are_complete_where_listings_by_directory_are_not() {
    let files = |directory: &'static str| {
        (0..1500).map(move |i| (format!("tree/{directory}/k{i:04}"), "v".to_owned(), false))
    };
    let object =
        |key: &str| ["new", "old"].map(|version| (key.to_owned(), version.to_owned(), false));
    let mut history = object("tree/0").to_vec();
    history.extend(files("a").chain(files("b")).chain(files("c")));
    history.extend(object("tree/z"));
    let older = |key| format!("<Version><Key>{key}</Key><VersionId>old</VersionId></Version>");
    for omitted in [
        // The name of a directory that the first page does not show.
        vec!["<Prefix>tree/c/</Prefix>".to_owned()],
        // Older versions, of which the first page shows one.
        vec![older("tree/0"), older("tree/z")],
    ] {
        let (entries, bucket) = purged(Bucket {
            history: history.clone(),
            omitted,
            ..Default::default()
        })
        .await;
        assert!(entries == history);
        // The page by directory was in vain.
        assert_eq!(bucket.log.lock().unwrap().len(), 5 + 1);
    }
}

/// While versioning is suspended, a deletion replaces the version `null` with
/// a delete marker. A purge that saw both treats it as the marker it is now.
#[tokio::test(start_paused = true)]
async fn a_version_that_became_a_delete_marker_goes_with_the_markers() {
    let files = (0..1500).map(|i| (format!("tree/a/k{i:04}"), "v".to_owned(), false));
    let mut history: Vec<_> = files.collect();
    let old = ("tree/last".to_owned(), "old".to_owned(), false);
    let marker = ("tree/last".to_owned(), "null".to_owned(), true);
    history.extend([marker.clone(), old.clone()]);
    // One directory is not worth dividing, so the listing goes on after the
    // one by directory, which still showed a version.
    let (entries, bucket) = purged(Bucket {
        history: history.clone(),
        suspended: true,
        ..Default::default()
    })
    .await;
    assert_eq!(bucket.log.lock().unwrap().len(), 3);
    history.truncate(1500);
    history.extend([old, marker]);
    assert!(entries == history);
}
