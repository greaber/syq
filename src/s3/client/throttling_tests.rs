//! A request that the SDK sends again hands its slot over meanwhile. Its
//! response reaches the slot through `ObserveOutage`, and the SDK's backoff
//! through `cancel::Sleep`.
use super::*;
use crate::s3::{
    cancel::{Cancellation, Sleep},
    tuning::Budget,
};
use aws_smithy_runtime_api::client::{
    http::{http_client_fn, HttpConnector, HttpConnectorFuture, SharedHttpConnector},
    orchestrator::{HttpRequest, HttpResponse},
};
use aws_smithy_types::body::SdkBody;
use std::sync::{
    atomic::{AtomicUsize, Ordering::Relaxed},
    Arc,
};
use tokio::time::Instant;

const ROUND_TRIP: Duration = Duration::from_millis(25);

/// Accepts four requests at once, and answers each after a round trip.
#[derive(Debug, Clone, Default)]
struct Limited {
    retry_after: Option<&'static str>,
    busy: Arc<AtomicUsize>,
    refused: Arc<AtomicUsize>,
}
impl HttpConnector for Limited {
    fn call(&self, _: HttpRequest) -> HttpConnectorFuture {
        let service = self.clone();
        let accepted = service.busy.load(Relaxed) < 4;
        if accepted {
            service.busy.fetch_add(1, Relaxed);
        } else {
            service.refused.fetch_add(1, Relaxed);
        }
        HttpConnectorFuture::new(async move {
            tokio::time::sleep(ROUND_TRIP).await;
            // A HEAD response has no error code, but this status has one meaning.
            let status: u16 = if accepted { 200 } else { 429 };
            let mut response = HttpResponse::new(status.try_into().unwrap(), SdkBody::empty());
            if accepted {
                service.busy.fetch_sub(1, Relaxed);
            } else if let Some(seconds) = service.retry_after {
                response.headers_mut().insert("retry-after", seconds);
            }
            Ok(response)
        })
    }
}

/// Make `count` requests, each in a slot of one budget. Returns when each
/// was accepted.
async fn requests(service: &Limited, count: usize) -> Vec<Duration> {
    let connector = service.clone();
    let client = Client::from_conf(
        aws_sdk_s3::config::Builder::new()
            .behavior_version_latest()
            .region(Region::new("us-east-1"))
            .credentials_provider(aws_sdk_s3::config::Credentials::new(
                "test", "test", None, None, "fixture",
            ))
            .retry_config(RetryConfig::standard().with_max_attempts(11))
            .retry_partition(crate::s3::retry::partition())
            .retry_classifier(Throttling)
            .sleep_impl(aws_sdk_s3::config::SharedAsyncSleep::new(Sleep(Arc::<
                Cancellation,
            >::default(
            ))))
            .interceptor(ObserveOutage(Arc::default()))
            .http_client(http_client_fn(move |_, _| {
                SharedHttpConnector::new(connector.clone())
            }))
            .build(),
    );
    let budget = Arc::new(Budget::new(None, None));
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
    let service = Limited::default();
    let times = requests(&service, 64).await;
    // Sixteen round trips would do. The longest of 28 backoffs of up to a
    // second alone would take twice as long.
    assert!(*times.last().unwrap() < 2 * 16 * ROUND_TRIP, "{times:?}");
    // The first 32 arrive at once. Few are refused after that.
    let refused = service.refused.load(Relaxed);
    assert!((28..60).contains(&refused), "{refused}");
}

#[tokio::test(start_paused = true)]
async fn a_request_waits_as_long_as_the_service_asks() {
    let service = Limited {
        retry_after: Some("3"),
        ..Default::default()
    };
    let times = requests(&service, 8).await;
    assert!(times[3] < 2 * ROUND_TRIP, "{times:?}");
    assert!(times[4] >= Duration::from_secs(3), "{times:?}");
    assert!(times[7] < Duration::from_secs(5), "{times:?}");
}
