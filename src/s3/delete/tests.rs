use super::*;
use aws_smithy_runtime_api::client::{
    http::{http_client_fn, HttpConnector, HttpConnectorFuture, SharedHttpConnector},
    orchestrator::{HttpRequest, HttpResponse},
};
use aws_smithy_types::body::SdkBody;
use std::sync::{
    atomic::{AtomicUsize, Ordering::Relaxed},
    Arc,
};

#[derive(Debug, Default)]
struct Counts {
    active: AtomicUsize,
    peak: AtomicUsize,
    calls: AtomicUsize,
}

#[derive(Clone, Debug)]
struct Delayed(Arc<Counts>, Option<usize>);
impl HttpConnector for Delayed {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        assert_eq!(request.method(), "DELETE");
        let url = url::Url::parse(request.uri()).unwrap();
        let version = url
            .query_pairs()
            .find(|(k, _)| k == "versionId")
            .unwrap()
            .1
            .into_owned();
        let counts = self.0.clone();
        let saturation = self.1;
        HttpConnectorFuture::new(async move {
            let active = counts.active.fetch_add(1, Relaxed) + 1;
            counts.peak.fetch_max(active, Relaxed);
            counts.calls.fetch_add(1, Relaxed);
            let slowdown =
                saturation.map_or(1.0, |cap| (active as f64 / cap as f64).max(1.0).powi(2));
            tokio::time::sleep(std::time::Duration::from_secs_f64(0.020 * slowdown)).await;
            counts.active.fetch_sub(1, Relaxed);
            let mut response = HttpResponse::new(204.try_into().unwrap(), SdkBody::empty());
            response.headers_mut().insert("x-amz-version-id", version);
            response.headers_mut().insert("content-length", "0");
            Ok(response)
        })
    }
}

fn client(counts: Arc<Counts>) -> Client {
    client_with_saturation(counts, None)
}

fn client_with_saturation(counts: Arc<Counts>, saturation: Option<usize>) -> Client {
    let transport = Delayed(counts, saturation);
    Client::from_conf(
        aws_sdk_s3::config::Builder::new()
            .behavior_version_latest()
            .region(aws_sdk_s3::config::Region::new("us-east-1"))
            .credentials_provider(aws_sdk_s3::config::Credentials::new(
                "test", "test", None, None, "fixture",
            ))
            .retry_config(aws_sdk_s3::config::retry::RetryConfig::disabled())
            .endpoint_url("http://localhost")
            .force_path_style(true)
            .http_client(http_client_fn(move |_, _| {
                SharedHttpConnector::new(transport.clone())
            }))
            .build(),
    )
}

fn identify(n: &usize) -> Target {
    Target {
        key: format!("key{n}"),
        version: Some(format!("v{n}")),
        etag: None,
    }
}

#[tokio::test(start_paused = true)]
async fn deletion_adapts_to_latency_without_losing_or_duplicating_outcomes() {
    let mut times = Vec::new();
    for automatic in [false, true] {
        let counts = Arc::new(Counts::default());
        let client = client(counts.clone());
        let deleter = Deleter {
            client: &client,
            bucket: "bucket",
            individual: true,
            retries: 2,
            concurrency: crate::deletion::Concurrency {
                initial: 10,
                maximum: 64,
                automatic,
            },
        };
        let items: Vec<_> = (0..4000).collect();
        let mut seen = vec![false; items.len()];
        let started = tokio::time::Instant::now();
        deleter
            .run(
                &items,
                identify,
                || Ok(()),
                |n, result| {
                    assert!(result.is_ok(), "{result:?}");
                    assert!(!std::mem::replace(&mut seen[*n], true));
                },
            )
            .await
            .unwrap();
        times.push(started.elapsed().as_secs_f64());
        assert!(seen.into_iter().all(|seen| seen));
        assert_eq!(counts.calls.load(Relaxed), items.len());
        assert_eq!(counts.active.load(Relaxed), 0);
        let peak = counts.peak.load(Relaxed);
        if automatic {
            assert!(peak > 10, "peak: {peak}");
        } else {
            assert_eq!(peak, 10);
        }
        assert!(peak <= 64);
        eprintln!(
            "20ms individual deletes: automatic={automatic}, seconds={:.3}, peak={peak}",
            times.last().unwrap()
        );
    }
    assert!(times[1] < times[0] * 0.7, "fixed/automatic: {times:?}");
}

#[tokio::test(start_paused = true)]
async fn cancellation_drains_started_deletions_without_admitting_more() {
    let counts = Arc::new(Counts::default());
    let client = client(counts.clone());
    let deleter = Deleter {
        client: &client,
        bucket: "bucket",
        individual: true,
        retries: 2,
        concurrency: crate::deletion::Concurrency {
            initial: 8,
            maximum: 8,
            automatic: false,
        },
    };
    let checked = AtomicUsize::new(0);
    let mut finished = Vec::new();
    let error = deleter
        .run(
            &(0..100).collect::<Vec<_>>(),
            identify,
            || {
                anyhow::ensure!(checked.fetch_add(1, Relaxed) < 31, "cancelled");
                Ok(())
            },
            |n, result| {
                assert!(result.is_ok());
                finished.push(*n);
            },
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("cancelled"));
    finished.sort_unstable();
    assert_eq!(finished, (0..31).collect::<Vec<_>>());
    assert_eq!(counts.calls.load(Relaxed), 31);
    assert_eq!(counts.active.load(Relaxed), 0);
}

#[tokio::test(start_paused = true)]
async fn deletion_backoff_recovers_from_request_contention() {
    let mut times = Vec::new();
    for automatic in [false, true] {
        let counts = Arc::new(Counts::default());
        let client = client_with_saturation(counts.clone(), Some(16));
        let deleter = Deleter {
            client: &client,
            bucket: "bucket",
            individual: true,
            retries: 2,
            concurrency: crate::deletion::Concurrency {
                initial: 32,
                maximum: 128,
                automatic,
            },
        };
        let started = tokio::time::Instant::now();
        let mut finished = 0;
        deleter
            .run(
                &(0..16000).collect::<Vec<_>>(),
                identify,
                || Ok(()),
                |_, result| {
                    assert!(result.is_ok());
                    finished += 1;
                },
            )
            .await
            .unwrap();
        times.push(started.elapsed().as_secs_f64());
        assert_eq!(finished, 16000);
        assert_eq!(counts.active.load(Relaxed), 0);
    }
    eprintln!("contended individual deletes, fixed/automatic seconds: {times:?}");
    assert!(times[1] < times[0] * 0.85, "fixed/automatic: {times:?}");
}

type RequestedVersions = Vec<(String, String)>;

#[derive(Clone, Debug)]
struct BulkResponses {
    calls: Arc<std::sync::Mutex<Vec<RequestedVersions>>>,
    transport_failure: bool,
}

impl HttpConnector for BulkResponses {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        assert_eq!(request.method(), "POST");
        use base64::Engine;
        use md5::{Digest, Md5};
        let body = std::str::from_utf8(request.body().bytes().unwrap()).unwrap();
        let md5 = base64::engine::general_purpose::STANDARD.encode(Md5::digest(body));
        assert_eq!(request.headers().get("content-md5"), Some(md5.as_str()));
        let value = |object: &str, tag: &str| {
            object
                .split_once(&format!("<{tag}>"))
                .unwrap()
                .1
                .split_once(&format!("</{tag}>"))
                .unwrap()
                .0
                .to_owned()
        };
        let objects: Vec<_> = body
            .split("<Object>")
            .skip(1)
            .map(|object| (value(object, "Key"), value(object, "VersionId")))
            .collect();
        let mut calls = self.calls.lock().unwrap();
        calls.push(objects.clone());
        let attempt = calls.len();
        let mut xml = String::from("<DeleteResult>");
        for (key, version) in objects {
            let code = match key.as_str() {
                "denied" => Some("AccessDenied"),
                "busy" => Some("SlowDown"),
                "unavailable" => Some("ServiceUnavailable"),
                "internal" if attempt == 1 => Some("InternalError"),
                "once" if version == "v1" && attempt == 1 => Some("SlowDown"),
                _ => None,
            };
            if let Some(code) = code {
                xml.push_str(&format!("<Error><Key>{key}</Key><VersionId>{version}</VersionId><Code>{code}</Code></Error>"));
            } else {
                xml.push_str(&format!(
                    "<Deleted><Key>{key}</Key><VersionId>{version}</VersionId></Deleted>"
                ));
            }
        }
        xml.push_str("</DeleteResult>");
        let status = if self.transport_failure { 503 } else { 200 };
        if self.transport_failure {
            xml = "<Error><Code>SlowDown</Code></Error>".into();
        }
        HttpConnectorFuture::new(async move {
            Ok(HttpResponse::new(
                status.try_into().unwrap(),
                SdkBody::from(xml),
            ))
        })
    }
}

fn bulk_client(transport: impl HttpConnector + Clone + 'static) -> Client {
    Client::from_conf(
        aws_sdk_s3::config::Builder::new()
            .behavior_version_latest()
            .region(aws_sdk_s3::config::Region::new("us-east-1"))
            .credentials_provider(aws_sdk_s3::config::Credentials::new(
                "test", "test", None, None, "fixture",
            ))
            .retry_config(aws_sdk_s3::config::retry::RetryConfig::disabled())
            .endpoint_url("http://localhost")
            .force_path_style(true)
            .http_client(http_client_fn(move |_, _| {
                SharedHttpConnector::new(transport.clone())
            }))
            .build(),
    )
}

#[tokio::test(start_paused = true)]
async fn bulk_retries_only_transient_failed_versions_and_bounds_attempts() {
    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let client = bulk_client(BulkResponses {
        calls: calls.clone(),
        transport_failure: false,
    });
    let deleter = Deleter {
        client: &client,
        bucket: "bucket",
        individual: false,
        retries: 2,
        concurrency: crate::deletion::Concurrency::filesystem(1),
    };
    let items: Vec<_> = [
        ("good", "v1"),
        ("once", "v1"),
        ("once", "v2"),
        ("denied", "v1"),
        ("busy", "v1"),
        ("internal", "v1"),
        ("unavailable", "v1"),
    ]
    .into_iter()
    .map(|(key, version)| Target {
        key: key.into(),
        version: Some(version.into()),
        etag: None,
    })
    .collect();
    let mut outcomes = Vec::new();
    deleter
        .run(
            &items,
            Clone::clone,
            || Ok(()),
            |target, outcome| {
                outcomes.push((target.clone(), outcome));
            },
        )
        .await
        .unwrap();
    assert_eq!(outcomes.len(), items.len());
    assert_eq!(
        outcomes
            .iter()
            .map(|(target, _)| target)
            .collect::<Vec<_>>(),
        items.iter().collect::<Vec<_>>()
    );
    assert_eq!(outcomes[0].1.as_ref().unwrap(), &1);
    assert_eq!(outcomes[1].1.as_ref().unwrap(), &2);
    assert_eq!(outcomes[2].1.as_ref().unwrap(), &1);
    let denied = outcomes[3].1.as_ref().unwrap_err();
    assert_eq!((denied.attempts, denied.retryable), (1, "no"));
    let busy = outcomes[4].1.as_ref().unwrap_err();
    assert_eq!((busy.attempts, busy.retryable), (3, "yes"));
    assert_eq!(outcomes[5].1.as_ref().unwrap(), &2);
    let unavailable = outcomes[6].1.as_ref().unwrap_err();
    assert_eq!((unavailable.attempts, unavailable.retryable), (3, "yes"));
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 3);
    assert_eq!(
        calls[0],
        items
            .iter()
            .map(|target| (target.key.clone(), target.version.clone().unwrap()))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        calls[1],
        vec![
            ("once".into(), "v1".into()),
            ("busy".into(), "v1".into()),
            ("internal".into(), "v1".into()),
            ("unavailable".into(), "v1".into()),
        ]
    );
    assert_eq!(
        calls[2],
        vec![
            ("busy".into(), "v1".into()),
            ("unavailable".into(), "v1".into())
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn bulk_retry_backoff_observes_cancellation_and_does_not_repeat_transport_errors() {
    for transport_failure in [false, true] {
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let client = bulk_client(BulkResponses {
            calls: calls.clone(),
            transport_failure,
        });
        let deleter = Deleter {
            client: &client,
            bucket: "bucket",
            individual: false,
            retries: 2,
            concurrency: crate::deletion::Concurrency::filesystem(1),
        };
        let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let signal = cancelled.clone();
        let task = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            signal.store(true, Relaxed);
        });
        let mut outcomes = Vec::new();
        let result = deleter
            .run(
                &[Target {
                    key: "busy".into(),
                    version: Some("v1".into()),
                    etag: None,
                }],
                Clone::clone,
                || {
                    anyhow::ensure!(!cancelled.load(Relaxed), "cancelled");
                    Ok(())
                },
                |_, outcome| outcomes.push(outcome),
            )
            .await;
        assert_eq!(result.is_err(), !transport_failure);
        assert_eq!(calls.lock().unwrap().len(), 1);
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].as_ref().unwrap_err().attempts, 1);
        task.await.unwrap();
    }
}

/// Deletes an object only if it has the ETag that was asked for, in batches as AWS does
/// or one at a time as others do, too. Another program is at one object at first.
#[derive(Clone, Debug)]
struct Conditional(Arc<std::sync::Mutex<Vec<String>>>);
impl HttpConnector for Conditional {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let single = request.method() == "DELETE";
        let keys: Vec<String> = if single {
            assert_eq!(request.headers().get("if-match"), Some("\"first\""));
            let key = request.uri().split(['/', '?']).nth(4).unwrap();
            vec![key.to_owned()]
        } else {
            let body = std::str::from_utf8(request.body().bytes().unwrap()).unwrap();
            let objects = body.split("<Object>").skip(1);
            let key = |object: &str| {
                assert!(
                    object.contains("<ETag>&quot;first&quot;</ETag>"),
                    "{object}"
                );
                let key = object.split_once("<Key>").unwrap().1;
                key.split_once('<').unwrap().0.to_owned()
            };
            objects.map(key).collect()
        };
        let mut asked = self.0.lock().unwrap();
        let mut xml = String::new();
        let mut status = 204;
        for key in keys {
            let again = asked.contains(&key);
            let error = match key.as_str() {
                "replaced" => Some((412, "PreconditionFailed")),
                "gone" => Some((404, "NoSuchKey")),
                "contested" if !again => Some((409, "ConditionalRequestConflict")),
                "contested" => Some((412, "PreconditionFailed")),
                _ => None,
            };
            xml.push_str(&match error {
                Some((code, name)) if single => {
                    status = code;
                    format!("<Error><Code>{name}</Code></Error>")
                }
                Some((_, name)) => format!("<Error><Key>{key}</Key><Code>{name}</Code></Error>"),
                None => format!("<Deleted><Key>{key}</Key></Deleted>"),
            });
            asked.push(key);
        }
        if !single {
            status = 200;
            xml = format!("<DeleteResult>{xml}</DeleteResult>");
        } else if status == 204 {
            xml.clear();
        }
        HttpConnectorFuture::new(async move {
            let body = SdkBody::from(xml);
            Ok(HttpResponse::new(status.try_into().unwrap(), body))
        })
    }
}

#[tokio::test(start_paused = true)]
async fn deletions_with_etags_leave_replaced_objects_and_do_not_miss_those_that_are_gone() {
    for individual in [false, true] {
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let deleter = Deleter {
            client: &bulk_client(Conditional(asked.clone())),
            bucket: "bucket",
            individual,
            retries: 2,
            concurrency: crate::deletion::Concurrency {
                initial: 1,
                maximum: 1,
                automatic: false,
            },
        };
        let items = ["same", "replaced", "gone", "contested"];
        let identify = |key: &&str| Target {
            key: key.to_string(),
            version: None,
            etag: Some("\"first\"".into()),
        };
        let unconditional = Target {
            etag: None,
            ..identify(&"replaced")
        };
        let code = Some("PreconditionFailed");
        let refused = Failure::new("refused".into(), code, Some(412));
        assert!(!refused.for_deletion_of(&unconditional, code).changed);
        let mut outcomes = Vec::new();
        let note = |key: &&str, outcome: Outcome| {
            outcomes.push((key.to_string(), outcome.map_err(|failure| failure.changed)));
        };
        deleter
            .run(&items, identify, || Ok(()), note)
            .await
            .unwrap();
        outcomes.sort();
        let of = |key: &str, outcome| (key.to_owned(), outcome);
        let expected = [
            of("contested", Err(true)),
            of("gone", Ok(1)),
            of("replaced", Err(true)),
            of("same", Ok(1)),
        ];
        assert_eq!(outcomes, expected, "individual={individual}");
        assert_eq!(asked.lock().unwrap().len(), 5);
    }
}

#[test]
fn only_services_that_check_etags_are_asked_to() {
    for (endpoint, objects, expected) in [
        (None, 2000, Checks::Single),
        (None, 2001, Checks::Batches),
        (
            Some("https://s3.eu-central-1.amazonaws.com"),
            9000,
            Checks::Batches,
        ),
        (Some("https://t3.storage.dev"), 9000, Checks::Single),
        (
            Some("https://account.r2.cloudflarestorage.com"),
            9000,
            Checks::Single,
        ),
        (Some("https://storage.googleapis.com"), 1, Checks::Nothing),
        (
            Some("https://s3.eu-central-003.backblazeb2.com"),
            1,
            Checks::Nothing,
        ),
        (Some("https://storage.example"), 1, Checks::Nothing),
    ] {
        let service = crate::s3::prefix::Service {
            endpoint: endpoint.map(str::to_owned),
            ..Default::default()
        };
        let options = crate::s3::Options::for_bucket("bucket".into(), service);
        let of = |initial, maximum, automatic| {
            let requests = crate::deletion::Concurrency {
                initial,
                maximum,
                automatic,
            };
            Checks::of(&options, objects, &requests)
        };
        assert_eq!(of(10, 256, true), expected, "{endpoint:?}");
        // One at a time takes long if only so few requests may be sent.
        let few = match expected {
            Checks::Single if endpoint.is_none() => Checks::Batches,
            expected => expected,
        };
        assert_eq!(of(4, 4, false), few, "{endpoint:?}");
        assert_eq!(of(4, 4, true), few, "{endpoint:?}");
    }
}

#[tokio::test]
async fn bulk_delete_splits_2500_keys_at_the_service_limit() {
    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let client = bulk_client(BulkResponses {
        calls: calls.clone(),
        transport_failure: false,
    });
    let items = (0..2500).collect::<Vec<_>>();
    let mut keys = Vec::new();
    Deleter {
        client: &client,
        bucket: "bucket",
        individual: false,
        retries: 0,
        concurrency: crate::deletion::Concurrency::filesystem(1),
    }
    .run(
        &items,
        identify,
        || Ok(()),
        |i, outcome| {
            assert_eq!(outcome.unwrap(), 1);
            keys.push(*i);
        },
    )
    .await
    .unwrap();
    assert_eq!(keys, items);
    assert_eq!(
        calls
            .lock()
            .unwrap()
            .iter()
            .map(Vec::len)
            .collect::<Vec<_>>(),
        [1000, 1000, 500]
    );
}

#[derive(Clone, Debug)]
struct Unsupported {
    status: u16,
    requests: Arc<std::sync::Mutex<Vec<String>>>,
}
impl HttpConnector for Unsupported {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let response = if request.method() == "POST" {
            self.requests.lock().unwrap().push("POST".into());
            HttpResponse::new(
                self.status.try_into().unwrap(),
                SdkBody::from("<Error><Code>NotImplemented</Code></Error>"),
            )
        } else {
            assert_eq!(request.method(), "DELETE");
            let url = url::Url::parse(request.uri()).unwrap();
            let version = url
                .query_pairs()
                .find(|(k, _)| k == "versionId")
                .unwrap()
                .1
                .into_owned();
            self.requests
                .lock()
                .unwrap()
                .push(format!("{} {version}", url.path()));
            HttpResponse::new(204.try_into().unwrap(), SdkBody::empty())
        };
        HttpConnectorFuture::new(async move { Ok(response) })
    }
}

#[tokio::test]
async fn only_http_501_falls_back_to_individual_versioned_deletes() {
    for status in [501, 403, 500] {
        let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
        let client = bulk_client(Unsupported {
            status,
            requests: requests.clone(),
        });
        let mut outcomes = Vec::new();
        Deleter {
            client: &client,
            bucket: "bucket",
            individual: false,
            retries: 0,
            concurrency: crate::deletion::Concurrency::filesystem(1),
        }
        .run(
            &[0, 1],
            identify,
            || Ok(()),
            |_, outcome| outcomes.push(outcome.is_ok()),
        )
        .await
        .unwrap();
        assert_eq!(outcomes, [status == 501; 2]);
        let requests = requests.lock().unwrap();
        if status == 501 {
            assert_eq!(
                &requests[..],
                ["POST", "/bucket/key0 v0", "/bucket/key1 v1"]
            );
        } else {
            assert_eq!(&requests[..], ["POST"]);
        }
    }
}

/// Refuses batches, and takes 20 ms for each single deletion.
#[derive(Clone, Debug)]
struct OnlySingle(Delayed, Arc<AtomicUsize>);
impl HttpConnector for OnlySingle {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        if request.method() != "POST" {
            return self.0.call(request);
        }
        self.1.fetch_add(1, Relaxed);
        HttpConnectorFuture::new(async move {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            Ok(HttpResponse::new(501.try_into().unwrap(), SdkBody::empty()))
        })
    }
}

#[tokio::test(start_paused = true)]
async fn refused_batches_are_deleted_one_by_one_as_many_at_a_time_as_the_limit_allows() {
    let items: Vec<_> = (0..3500).collect();
    for (automatic, cancel_after) in [
        (true, None),
        (false, None),
        (false, Some(200)),
        (false, Some(201)),
    ] {
        let (counts, batches) = (Arc::new(Counts::default()), Arc::new(AtomicUsize::new(0)));
        let client = bulk_client(OnlySingle(Delayed(counts.clone(), None), batches.clone()));
        let deleter = Deleter {
            client: &client,
            bucket: "bucket",
            individual: false,
            retries: 2,
            concurrency: crate::deletion::Concurrency {
                initial: 2,
                maximum: if automatic { 64 } else { 2 },
                automatic,
            },
        };
        let mut finished = vec![0; items.len()];
        let done = std::cell::Cell::new(0);
        let mut sent_before = 0;
        let started = tokio::time::Instant::now();
        let result = deleter
            .run(
                &items,
                identify,
                || {
                    anyhow::ensure!(cancel_after.is_none_or(|n| done.get() < n), "cancelled");
                    Ok(())
                },
                |n, result| {
                    assert!(result.is_ok(), "{result:?}");
                    finished[*n] += 1;
                    done.set(done.get() + 1);
                    if Some(done.get()) == cancel_after {
                        sent_before = counts.calls.load(Relaxed);
                    }
                },
            )
            .await;
        // The batches that were under way when the first was refused.
        assert_eq!(batches.load(Relaxed), 2);
        let peak = counts.peak.load(Relaxed);
        assert_eq!(counts.calls.load(Relaxed), done.get());
        if cancel_after.is_some() {
            assert!(result.unwrap_err().to_string().contains("cancelled"));
            // Only what was already sent still finishes.
            assert_eq!(done.get(), sent_before);
            assert!(finished.iter().all(|times| *times <= 1));
            continue;
        }
        result.unwrap();
        assert!(finished.iter().all(|times| *times == 1));
        let rounds = started.elapsed().as_millis() / 20;
        if automatic {
            assert!((17..=64).contains(&peak), "{peak}");
            assert!(rounds < 700, "{rounds}");
        } else {
            assert_eq!(peak, 2);
            assert_eq!(rounds, 1750 + 1);
        }
    }
}

/// Takes a batch, but fails its key `busy`, and refuses the next.
#[derive(Clone, Debug)]
struct OnceTaken(Arc<AtomicUsize>);
impl HttpConnector for OnceTaken {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let first = self.0.fetch_add(1, Relaxed) == 0;
        let (status, body) = match (request.method(), first) {
            ("POST", true) => (
                200,
                "<DeleteResult><Deleted><Key>good</Key></Deleted>\
                 <Error><Key>busy</Key><Code>SlowDown</Code></Error>\
                 <Error><Key>slow</Key><Code>SlowDown</Code></Error></DeleteResult>",
            ),
            ("POST", false) => (501, ""),
            _ => (204, ""),
        };
        HttpConnectorFuture::new(async move {
            Ok(HttpResponse::new(
                status.try_into().unwrap(),
                SdkBody::from(body),
            ))
        })
    }
}

#[tokio::test(start_paused = true)]
async fn a_refused_retry_keeps_what_is_known_of_each_key() {
    let items = ["good", "busy", "slow"].map(|key| Target {
        key: key.into(),
        version: None,
        etag: None,
    });
    for cancelled in [false, true] {
        let calls = Arc::new(AtomicUsize::new(0));
        let client = bulk_client(OnceTaken(calls.clone()));
        let mut outcomes = Vec::new();
        let result = Deleter {
            client: &client,
            bucket: "bucket",
            individual: false,
            retries: 2,
            concurrency: crate::deletion::Concurrency::filesystem(1),
        }
        .run(
            &items,
            Clone::clone,
            || {
                anyhow::ensure!(!cancelled || calls.load(Relaxed) < 2, "cancelled");
                Ok(())
            },
            |target, outcome| {
                let attempts = outcome.as_ref().map_or_else(|error| error.attempts, |n| *n);
                outcomes.push((target.key.clone(), outcome.is_ok(), attempts));
            },
        )
        .await;
        assert_eq!(result.is_err(), cancelled);
        let retried = if cancelled { (false, 1) } else { (true, 2) };
        let expected = [
            ("good".to_owned(), true, 1),
            ("busy".to_owned(), retried.0, retried.1),
            ("slow".to_owned(), retried.0, retried.1),
        ];
        assert_eq!(outcomes, expected);
        assert_eq!(calls.load(Relaxed), if cancelled { 2 } else { 4 });
    }
}

/// Accepts so many deletions at once, and answers each after 30 ms.
#[derive(Clone, Debug)]
struct Busy {
    accepts: usize,
    accepted: Arc<AtomicUsize>,
    refused: Arc<AtomicUsize>,
    most: Arc<AtomicUsize>,
}
impl HttpConnector for Busy {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        assert_eq!(request.method(), "DELETE");
        let service = self.clone();
        HttpConnectorFuture::new(async move {
            let now = service.accepted.fetch_add(1, Relaxed) + 1;
            let accepted = now <= service.accepts;
            if accepted {
                service.most.fetch_max(now, Relaxed);
            } else {
                service.accepted.fetch_sub(1, Relaxed);
                service.refused.fetch_add(1, Relaxed);
            }
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            if accepted {
                service.accepted.fetch_sub(1, Relaxed);
            }
            let status = if accepted { 204 } else { 503 };
            let body = SdkBody::empty();
            Ok(HttpResponse::new(status.try_into().unwrap(), body))
        })
    }
}

#[tokio::test(start_paused = true)]
async fn single_deletions_soon_run_side_by_side_but_not_more_than_the_service_accepts() {
    const DELETIONS: usize = 3000;
    // The request limit leaves room for open files, as in the command.
    crate::raise_nofile();
    for accepts in [usize::MAX, 16] {
        let service = Busy {
            accepts,
            accepted: Arc::default(),
            refused: Arc::default(),
            most: Arc::default(),
        };
        let client = crate::s3::client::throttling_tests::client(service.clone());
        let args = ["rm", "--on=s3://bucket", "key"].map(std::ffi::OsString::from);
        let args = crate::cli::Args::parse_args(&args).unwrap();
        let deleter = Deleter {
            client: &client,
            bucket: "bucket",
            individual: true,
            retries: 10,
            concurrency: crate::deletion::Concurrency::s3(&args),
        };
        let mut deleted = vec![0; DELETIONS];
        let started = tokio::time::Instant::now();
        let items: Vec<_> = (0..DELETIONS).collect();
        let finished = |n: &usize, result: std::result::Result<u64, Failure>| {
            assert!(result.is_ok(), "{result:?}");
            deleted[*n] += 1;
        };
        deleter
            .run(&items, identify, || Ok(()), finished)
            .await
            .unwrap();
        assert!(deleted.iter().all(|times| *times == 1));
        let rounds = started.elapsed().as_millis() as usize / 30;
        let (most, refused) = (service.most.load(Relaxed), service.refused.load(Relaxed));
        if accepts == usize::MAX {
            // Twelve would do if they all began with 256 at once. A low hard
            // limit on open files allows fewer.
            assert!((200..=256).contains(&most), "{most}");
            assert_eq!(refused, 0);
            assert!(rounds < 24, "{rounds}");
        } else {
            assert!(rounds < 2 * DELETIONS / accepts, "{rounds}");
            assert!(refused < DELETIONS / 4, "{refused}");
        }
    }
}

/// Takes a batch but none of its keys, and no batch after that. It goes on
/// refusing to delete `busy`.
#[derive(Clone, Debug, Default)]
struct Throttled {
    batches: Arc<AtomicUsize>,
    deletions: Arc<AtomicUsize>,
}
impl HttpConnector for Throttled {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let (status, body) = if request.method() == "POST" {
            match self.batches.fetch_add(1, Relaxed) {
                0 => (
                    200,
                    "<DeleteResult><Error><Key>busy</Key><Code>SlowDown</Code></Error>\
                     <Error><Key>slow</Key><Code>SlowDown</Code></Error></DeleteResult>",
                ),
                _ => (501, ""),
            }
        } else {
            self.deletions.fetch_add(1, Relaxed);
            let busy = request.uri().contains("busy");
            (if busy { 503 } else { 204 }, "")
        };
        HttpConnectorFuture::new(async move {
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            let status = u16::try_into(status).unwrap();
            Ok(HttpResponse::new(status, SdkBody::from(body)))
        })
    }
}

#[tokio::test(start_paused = true)]
async fn a_key_the_service_keeps_refusing_does_not_hold_up_the_others_of_its_batch() {
    let service = Throttled::default();
    let client = crate::s3::client::throttling_tests::client(service.clone());
    let items = ["busy", "slow"].map(|key| Target {
        key: key.into(),
        version: None,
        etag: None,
    });
    let deleter = Deleter {
        client: &client,
        bucket: "bucket",
        individual: false,
        retries: 10,
        concurrency: crate::deletion::Concurrency {
            initial: 1,
            maximum: 4,
            automatic: true,
        },
    };
    let shared = deleter.share();
    let slot = shared.requests.acquire().await;
    let (outcomes, cancelled) = deleter.batch(&items, &|| Ok(()), &shared, &slot).await;
    assert!(cancelled.is_none());
    let [busy, slow] = &outcomes[..] else {
        panic!("{outcomes:?}");
    };
    // Its first answer came with the batch, then all its attempts were refused.
    let busy = busy.as_ref().unwrap().as_ref().unwrap_err();
    assert_eq!((busy.attempts, busy.retryable), (2, "yes"));
    assert_eq!(*slow.as_ref().unwrap().as_ref().unwrap(), 2);
    assert_eq!(service.batches.load(Relaxed), 2);
    assert_eq!(service.deletions.load(Relaxed), 11 + 1);
    // The refusals lowered the limit, and the slot is free again.
    assert_eq!(shared.requests.limit(), 1);
    drop(slot);
    let next = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        shared.requests.acquire(),
    );
    assert!(next.await.is_ok());
}

/// Ten connections fit even there.
#[tokio::test(start_paused = true)]
async fn deletions_run_side_by_side_where_few_files_can_be_open() {
    use crate::process::CommandExt as _;
    const CHILD_ENV: &str = "SYQ_TEST_S3_DELETION_LOW_FD_CHILD";
    const TEST: &str = "s3::delete::tests::deletions_run_side_by_side_where_few_files_can_be_open";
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
    limit.rlim_cur = 64;
    crate::fsops::set_nofile_limits(&limit).unwrap();
    let counts = Arc::new(Counts::default());
    let client = client(counts.clone());
    let args = ["rm", "--on=s3://bucket", "key"].map(std::ffi::OsString::from);
    let args = crate::cli::Args::parse_args(&args).unwrap();
    let deleter = Deleter {
        client: &client,
        bucket: "bucket",
        individual: true,
        retries: 2,
        concurrency: crate::deletion::Concurrency::s3(&args),
    };
    let items: Vec<_> = (0..200).collect();
    let finished = |_: &usize, result: Outcome| assert!(result.is_ok(), "{result:?}");
    deleter
        .run(&items, identify, || Ok(()), finished)
        .await
        .unwrap();
    assert_eq!(counts.calls.load(Relaxed), items.len());
    assert_eq!(counts.peak.load(Relaxed), 10);
}
