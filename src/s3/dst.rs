use super::{checksum::Algorithm, outage::Outage, tuning::Budget, upload_send::Upload};
use crate::dst::{run, Events, Sim};
use aws_sdk_s3::{
    error::{ErrorMetadata, SdkError},
    operation::put_object::PutObjectError,
};
use aws_smithy_runtime_api::{client::orchestrator::HttpResponse, http::StatusCode};
use aws_smithy_types::body::SdkBody;
use futures_util::FutureExt;
use std::{
    cell::Cell,
    future::ready,
    sync::{atomic::AtomicBool, Arc},
    task::Poll,
    time::Duration,
};

#[test]
fn throttle_and_recover() {
    run("s3::dst::throttle_and_recover", |sim| {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap()
            .block_on(service(sim));
    });
}

// Saturate the real admission queue with independently timed requests. A pending
// acquire is expected exactly when the requests we still own fill the limit.
async fn load(sim: &mut Sim, budget: &Arc<Budget>, total: usize, stalls: bool) -> usize {
    let mut pending = Events::new();
    let mut admitted = 0;
    let mut peak = budget.limit();
    for _ in 0..total {
        while admitted < total {
            let limit = budget.limit();
            assert!((1..=budget.capacity()).contains(&limit));
            peak = peak.max(limit);
            let permit = budget.acquire().now_or_never();
            assert_eq!(
                permit.is_some(),
                pending.len() < limit,
                "admission at {limit}"
            );
            let Some(permit) = permit else { break };
            let latency = if stalls && sim.rng.below(5) == 0 {
                250 + sim.rng.below(2000)
            } else {
                10 + sim.rng.below(4)
            };
            sim.event(format_args!(
                "admit {admitted} limit={limit} latency={latency}"
            ));
            pending.push(sim.now + latency, (admitted, permit));
            admitted += 1;
        }
        let (due, (id, mut permit)) = pending.pop().expect("pending requests");
        tokio::time::advance(Duration::from_millis(due - sim.now)).await;
        sim.advance_to(due);
        sim.event(format_args!("complete {id}"));
        permit.completed(4096);
    }
    assert_eq!(pending.len(), 0);
    peak
}

async fn service(sim: &mut Sim) {
    let ceiling = 8 + sim.rng.below(12) as usize;
    let budget = Arc::new(Budget::new(None, Some(ceiling)));
    budget.configure(ceiling, ceiling, false);
    assert_eq!(budget.capacity(), ceiling);
    let outage = Outage::default();
    outage.slow_down(&budget);
    load(sim, &budget, 80, true).await;

    // All slots are occupied when the service starts refusing requests. Some
    // have stalled. The two that answer keep their places across their retries.
    let before = budget.limit();
    assert!(before >= 2);
    let mut held: Vec<_> = (0..before)
        .map(|_| budget.acquire().now_or_never().unwrap())
        .collect();
    let mut lowest = before;
    for exhaust in [true, false] {
        let retries = 1 + sim.rng.below(5) as u32;
        let failures = if exhaust {
            retries + 1
        } else {
            1 + sim.rng.below(u64::from(retries)) as u32
        };
        let codes: Vec<_> = (0..failures)
            .map(|i| if (i % 2 == 0) == exhaust { 503 } else { 429 })
            .collect();
        let attempts = Cell::new(0);
        let flag = AtomicBool::new(false);
        let upload = Upload {
            key: "object",
            part: None,
            algorithm: Algorithm::None,
            checksum: None,
            retries,
            content_md5: &flag,
            outage: Some(&outage),
            parts: None,
            cancel: None,
        };
        let mut send = std::pin::pin!(upload.send(async { unreachable!() }, |_| {
            let n = attempts.get();
            attempts.set(n + 1);
            // Deliver the signal the client's response interceptor passes to Outage.
            let reply = if let Some(&code) = codes.get(n) {
                outage.throttled();
                let error =
                    PutObjectError::generic(ErrorMetadata::builder().code("SlowDown").build());
                let response =
                    HttpResponse::new(StatusCode::try_from(code).unwrap(), SdkBody::empty());
                Err(SdkError::service_error(error, response))
            } else {
                Ok(())
            };
            ready(Ok(reply))
        }));
        for n in 0..=retries {
            sim.event(format_args!(
                "attempt {n}/{retries} status={:?}",
                codes.get(n as usize)
            ));
            let result = futures_util::poll!(&mut send);
            assert_eq!(attempts.get(), n as usize + 1);
            let limit = budget.limit();
            assert!((1..=ceiling).contains(&limit));
            lowest = lowest.min(limit);
            if n == retries || n == failures {
                let Poll::Ready(result) = result else {
                    panic!("retry did not terminate")
                };
                assert_eq!(result.unwrap().is_err(), exhaust);
                break;
            }
            assert!(result.is_pending());
            assert!(held.len() >= limit && budget.acquire().now_or_never().is_none());
            // Production retry jitter is at most 20 seconds. Poll only at the
            // next service tick, so entropy cannot select the event order.
            tokio::time::advance(Duration::from_secs(21)).await;
            sim.advance_to(sim.now + 21_000);
        }
        drop(held.pop().unwrap());
    }
    assert!(lowest < before);
    drop(held);
    let after_burst = budget.limit();
    sim.event(format_args!("healthy service, request limit {after_burst}"));
    let recovered = load(sim, &budget, 512, false).await;
    assert!(
        recovered > after_burst,
        "request limit stayed at {after_burst} after recovery"
    );
}
