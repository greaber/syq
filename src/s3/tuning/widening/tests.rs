use super::*;
use crate::s3::tuning::{tests::answer, INITIAL_REQUESTS};
use futures_util::FutureExt as _;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

const ROUND: Duration = Duration::from_millis(25);

/// A batch whose connections send `megabits` per second from `from` milliseconds on, and how
/// many requests it may have in flight after a second.
async fn limit(
    megabits: u64,
    from: u64,
    ceiling: Option<usize>,
    with: impl Fn(&Arc<Budget>),
) -> usize {
    let budget = Arc::new(Budget::new(None, ceiling));
    budget.configure(INITIAL_REQUESTS, 256, false);
    let sent = Arc::new(AtomicU64::new(7 << 30));
    let counter = sent.clone();
    budget.widen_if_fast(150, ROUND, move || counter.load(Relaxed));
    with(&budget);
    for ms in 0..1000 {
        tokio::time::sleep(Duration::from_millis(1)).await;
        if ms >= from {
            sent.fetch_add(megabits * 125, Relaxed);
        }
    }
    budget.limit()
}

#[tokio::test(start_paused = true)]
async fn only_a_fast_path_gets_more_requests_at_once() {
    let as_usual = |_: &Arc<Budget>| ();
    // The files may take a while to read before anything is sent.
    for from in [0, 400] {
        assert_eq!(limit(5000, from, None, as_usual).await, 150);
        assert_eq!(limit(1500, from, None, as_usual).await, 150);
        assert_eq!(limit(500, from, None, as_usual).await, INITIAL_REQUESTS);
    }
    assert_eq!(limit(5000, 0, Some(100), as_usual).await, 100);
    assert_eq!(limit(5000, 0, Some(20), as_usual).await, 20);
}

/// What the connections send counts for the batch that has just started, and no longer once
/// another has.
#[tokio::test(start_paused = true)]
async fn another_batch_starts_as_it_should() {
    let other = |budget: &Arc<Budget>| budget.configure(40, 256, false);
    assert_eq!(limit(5000, 0, None, other).await, 40);
}

/// If the service refuses requests meanwhile, it gets no more of them.
#[tokio::test(start_paused = true)]
async fn refusals_count_more_than_a_fast_path() {
    let refuses = |budget: &Arc<Budget>| {
        let permit = budget.acquire().now_or_never().unwrap();
        answer(&permit, 503);
    };
    assert!(limit(5000, 0, None, refuses).await <= INITIAL_REQUESTS);
}
