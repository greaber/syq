//! A request that the SDK sends again hands its slot over meanwhile. The end
//! of each attempt reaches the slot through `ObserveOutage`, and the SDK's
//! backoff through `cancel::Sleep`.
use super::*;
use crate::s3::{
    cancel::{Cancellation, Sleep},
    outage::{Outage, LIMIT},
    tuning::{Budget, Peers},
};
use aws_smithy_runtime_api::client::{
    http::{http_client_fn, HttpConnector, HttpConnectorFuture, SharedHttpConnector},
    orchestrator::{HttpRequest, HttpResponse},
};
use aws_smithy_types::body::SdkBody;
use std::{
    pin::Pin,
    sync::{
        atomic::{AtomicUsize, Ordering::Relaxed},
        Arc,
    },
    task::{Context, Poll},
};
use tokio::time::Instant;

const ROUND_TRIP: Duration = Duration::from_millis(25);

/// Accepts so many requests at once, and answers each after a round trip.
#[derive(Debug, Clone, Default)]
struct Limited {
    most: usize,
    refusal: u16,
    retry_after: Option<(&'static str, &'static str)>,
    accepted: Arc<AtomicUsize>,
    refused: Arc<AtomicUsize>,
    /// Requests whose answers have not been read to the end, and their peak.
    open: Arc<AtomicUsize>,
    most_open: Arc<AtomicUsize>,
}
impl HttpConnector for Limited {
    fn call(&self, _: HttpRequest) -> HttpConnectorFuture {
        let service = self.clone();
        let accepted = service.accepted.load(Relaxed) < service.most;
        if accepted {
            service.accepted.fetch_add(1, Relaxed);
        } else {
            service.refused.fetch_add(1, Relaxed);
        }
        let open = service.open.fetch_add(1, Relaxed) + 1;
        service.most_open.fetch_max(open, Relaxed);
        HttpConnectorFuture::new(async move {
            tokio::time::sleep(ROUND_TRIP).await;
            let status = if accepted { 200 } else { service.refusal };
            let mut response = HttpResponse::new(status.try_into().unwrap(), SdkBody::empty());
            if accepted {
                service.accepted.fetch_sub(1, Relaxed);
                service.open.fetch_sub(1, Relaxed);
                return Ok(response);
            }
            if let Some((header, value)) = service.retry_after {
                response.headers_mut().insert(header, value);
            }
            *response.body_mut() = SdkBody::from_body_1_x(Late {
                arrives: Box::pin(tokio::time::sleep(ROUND_TRIP)),
                open: service.open,
            });
            Ok(response)
        })
    }
}
/// The body of a refusal, which takes longer than its headers.
struct Late {
    arrives: Pin<Box<tokio::time::Sleep>>,
    open: Arc<AtomicUsize>,
}
impl http_body::Body for Late {
    type Data = bytes::Bytes;
    type Error = std::io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<http_body::Frame<Self::Data>, Self::Error>>> {
        std::future::Future::poll(self.arrives.as_mut(), cx).map(|()| None)
    }
}
impl Drop for Late {
    fn drop(&mut self) {
        self.open.fetch_sub(1, Relaxed);
    }
}

/// A client for `service`, whose requests give their slots up when refused.
pub(in crate::s3) fn client(service: impl HttpConnector + Clone + 'static) -> Client {
    cancellable(service, Arc::default())
}

/// The same for requests that `cancellation` stops.
pub(in crate::s3) fn cancellable(
    service: impl HttpConnector + Clone + 'static,
    cancellation: Arc<Cancellation>,
) -> Client {
    observed(service, cancellation, Arc::default())
}

/// The same for requests whose failures can stop a batch.
fn observed(
    service: impl HttpConnector + Clone + 'static,
    cancellation: Arc<Cancellation>,
    outage: Arc<Outage>,
) -> Client {
    let transport = http_client_fn(move |_, _| SharedHttpConnector::new(service.clone()));
    Client::from_conf(
        aws_sdk_s3::config::Builder::new()
            .behavior_version_latest()
            .region(Region::new("us-east-1"))
            .credentials_provider(aws_sdk_s3::config::Credentials::new(
                "test", "test", None, None, "fixture",
            ))
            .retry_config(RetryConfig::standard().with_max_attempts(11))
            .retry_partition(crate::s3::retry::partition())
            .retry_classifier(Throttling)
            .retry_classifier(timeouts())
            .sleep_impl(aws_sdk_s3::config::SharedAsyncSleep::new(Sleep(
                cancellation.clone(),
            )))
            .interceptor(ObserveOutage(outage))
            .http_client(crate::s3::cancel::client(transport, cancellation))
            .build(),
    )
}

/// Make `count` requests, each in a slot of `budget`. Returns when each was
/// accepted.
async fn requests(service: &Limited, budget: Budget, count: usize) -> Vec<Duration> {
    let (client, budget) = (client(service.clone()), Arc::new(budget));
    let start = Instant::now();
    let mut tasks = tokio::task::JoinSet::new();
    for key in 0..count {
        let (client, budget) = (client.clone(), budget.clone());
        tasks.spawn(async move {
            let slot = budget.acquire().await;
            let head = client.head_object().bucket("bucket").key(key.to_string());
            slot.run(head.send()).await.unwrap();
            start.elapsed()
        });
    }
    let mut times = tasks.join_all().await;
    times.sort();
    times
}

#[tokio::test(start_paused = true)]
async fn requests_the_sdk_retries_take_turns() {
    let service = Limited {
        most: 4,
        refusal: 429,
        ..Default::default()
    };
    let times = requests(&service, Budget::new(None, None), 64).await;
    // Sixteen round trips would do. The longest of 28 backoffs of up to a
    // second alone would take twice as long.
    assert!(*times.last().unwrap() < 2 * 16 * ROUND_TRIP, "{times:?}");
    // The first 32 arrive at once. Few are refused after that.
    let refused = service.refused.load(Relaxed);
    assert!((28..60).contains(&refused), "{refused}");
}

/// A service that refuses some requests may accept others. One that fails is down.
#[tokio::test(start_paused = true)]
async fn only_failures_that_are_no_refusals_stop_a_batch_at_once() {
    for (refusal, stops) in [(429, false), (503, false), (500, true)] {
        let service = Limited {
            refusal,
            ..Default::default()
        };
        let outage = Arc::new(Outage::new(10));
        let client = observed(service, Arc::default(), outage.clone());
        let fail = async || {
            let head = client.head_object().bucket("bucket").key("key");
            let once = aws_sdk_s3::config::Builder::new().retry_config(RetryConfig::disabled());
            assert!(head.customize().config_override(once).send().await.is_err());
        };
        let stopped = async || {
            let stops = tokio::time::timeout(Duration::from_secs(1), outage.stopped());
            stops.await.is_ok()
        };
        for _ in 0..LIMIT {
            fail().await;
        }
        assert_eq!(stopped().await, stops, "{refusal}");
        if !stops {
            // Only for so long.
            tokio::time::sleep(Duration::from_secs(65)).await;
            fail().await;
            assert!(stopped().await, "{refusal}");
        }
    }
}

/// A service may limit some kinds of requests only.
#[tokio::test(start_paused = true)]
async fn a_slot_knows_what_its_request_does() {
    let client = client(Limited {
        refusal: 503,
        ..Default::default()
    });
    let slot = Arc::new(Budget::new(None, None)).acquire().await;
    macro_rules! kind {
        ($operation:ident) => {{
            let request = client.$operation().bucket("bucket").key("key");
            let once = aws_sdk_s3::config::Builder::new().retry_config(RetryConfig::disabled());
            let request = request.customize().config_override(once);
            assert!(slot.run(request.send()).await.is_err());
            slot.kind()
        }};
    }
    assert_eq!(kind!(head_object), "Head");
    assert_eq!(kind!(get_object), "Get");
    assert_eq!(kind!(put_object), "Put");
    assert_eq!(kind!(create_multipart_upload), "Post");
    assert_eq!(kind!(delete_object), "Delete");
}

#[tokio::test(start_paused = true)]
async fn a_request_waits_as_long_as_the_service_asks() {
    let (usual, amazon) = (("retry-after", "3"), ("x-amz-retry-after", "3000"));
    // The SDK itself takes its cue from the first header only with HTTP 429.
    for (refusal, header) in [(429, usual), (503, usual), (503, amazon), (408, amazon)] {
        let service = Limited {
            most: 4,
            refusal,
            retry_after: Some(header),
            ..Default::default()
        };
        let times = requests(&service, Budget::new(None, None), 8).await;
        assert!(times[3] < 2 * ROUND_TRIP, "{refusal} {times:?}");
        assert!(times[4] >= Duration::from_secs(3), "{refusal} {times:?}");
        assert!(times[7] < Duration::from_secs(5), "{refusal} {times:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_refused_request_keeps_its_slot_until_its_answer_is_read() {
    let service = Limited {
        most: 1,
        refusal: 503,
        ..Default::default()
    };
    requests(&service, Budget::new(None, Some(2)), 12).await;
    assert!(service.refused.load(Relaxed) > 0);
    assert_eq!(service.most_open.load(Relaxed), 2);
}

/// Refuses to complete uploads at first. The answer to the first one after two
/// seconds begins with 200 and ends with an error. It accepts them from six seconds
/// on.
#[derive(Clone, Debug)]
struct Completes {
    start: Instant,
    /// When each request arrived, and whether the answer was that error.
    asked: Arc<std::sync::Mutex<Vec<(Duration, bool)>>>,
}
impl HttpConnector for Completes {
    fn call(&self, _: HttpRequest) -> HttpConnectorFuture {
        let at = self.start.elapsed();
        let mut asked = self.asked.lock().unwrap();
        let fails_late = at >= Duration::from_secs(2) && !asked.iter().any(|(_, late)| *late);
        asked.push((at, fails_late));
        let (status, body) = if fails_late {
            (200, "<Error><Code>InternalError</Code></Error>")
        } else if at < Duration::from_secs(6) {
            (503, "<Error><Code>SlowDown</Code></Error>")
        } else {
            (200, "<CompleteMultipartUploadResult/>")
        };
        let status = u16::try_into(status).unwrap();
        HttpConnectorFuture::ready(Ok(HttpResponse::new(status, SdkBody::from(body))))
    }
}

impl Completes {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            asked: Arc::default(),
        }
    }
    /// Complete 32 uploads. Returns how many could be.
    async fn uploads(&self, cancellation: Arc<Cancellation>) -> usize {
        let (client, uploads) = (cancellable(self.clone(), cancellation), Peers::new(10));
        let complete = |key: usize| {
            let request = client.complete_multipart_upload();
            let request = request
                .bucket("bucket")
                .key(key.to_string())
                .upload_id("id");
            uploads.run(request.send())
        };
        let done = futures_util::future::join_all((0..32).map(complete)).await;
        done.iter().filter(|result| result.is_ok()).count()
    }
}

#[tokio::test(start_paused = true)]
async fn an_error_after_200_does_not_take_other_uploads_along() {
    let service = Completes::new();
    assert_eq!(service.uploads(Arc::default()).await, 32);
    let asked = service.asked.lock().unwrap();
    let at_once = |at: Duration| asked.iter().filter(|(time, _)| *time == at).count();
    // After that error, all others still wait, and after the first success, none.
    let (error, _) = asked.iter().find(|(_, late)| *late).unwrap();
    let (first, _) = asked.iter().find(|(at, _)| at.as_secs() >= 6).unwrap();
    assert!(at_once(*error) < 4, "{asked:?}");
    assert!(at_once(*first) > 20, "{asked:?}");
}

#[tokio::test(start_paused = true)]
async fn cancellation_ends_the_wait_for_other_uploads() {
    let (service, cancellation) = (Completes::new(), Arc::<Cancellation>::default());
    let cancel = async {
        tokio::time::sleep(Duration::from_secs(4)).await;
        cancellation.cancel();
    };
    let ((), done) = tokio::join!(cancel, service.uploads(cancellation.clone()));
    assert_eq!((done, service.start.elapsed().as_secs()), (0, 4));
}
