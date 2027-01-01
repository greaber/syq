use super::*;
use crate::s3::tuning::{tests::answer, INITIAL_REQUESTS};
use futures_util::FutureExt as _;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// How many requests a batch of large files may have in flight if its connections move
/// `megabits` per second from `from` milliseconds on, in bursts for a second.
async fn limit(
    megabits: u64,
    from: u64,
    (fixed, ceiling): (Option<usize>, Option<usize>),
    with: impl Fn(&Arc<Budget>),
) -> usize {
    let budget = Arc::new(Budget::new(fixed, ceiling));
    budget.configure(INITIAL_REQUESTS, 256, false);
    let moved = Arc::new(AtomicU64::new(7 << 30));
    let counter = moved.clone();
    budget.widen_if(moves_fast(8 << 20, move || counter.load(Relaxed)), 150);
    with(&budget);
    for ms in 0..from + 1000 {
        tokio::time::sleep(Duration::from_millis(1)).await;
        if ms >= from && ms % 50 < 15 {
            moved.fetch_add(megabits * 125, Relaxed);
        }
    }
    budget.limit()
}

#[tokio::test(start_paused = true)]
async fn only_a_fast_path_gets_more_requests_at_once() {
    let as_usual = |_: &Arc<Budget>| ();
    // The files may take a while to read before anything is sent.
    for from in [0, 400, 7000] {
        assert_eq!(limit(5000, from, (None, None), as_usual).await, 150);
        assert_eq!(limit(1200, from, (None, None), as_usual).await, 150);
        assert_eq!(
            limit(900, from, (None, None), as_usual).await,
            INITIAL_REQUESTS
        );
    }
    assert_eq!(limit(5000, 0, (None, Some(100)), as_usual).await, 100);
    assert_eq!(limit(5000, 0, (None, Some(20)), as_usual).await, 20);
    assert_eq!(limit(5000, 0, (Some(8), None), as_usual).await, 8);
}

/// What the connections move counts for the batch that has just started, and no longer once
/// another has.
#[tokio::test(start_paused = true)]
async fn another_batch_starts_as_it_should() {
    let other = |budget: &Arc<Budget>| budget.configure(40, 256, false);
    assert_eq!(limit(5000, 0, (None, None), other).await, 40);
}

/// If the service refuses requests meanwhile, it gets no more of them.
#[tokio::test(start_paused = true)]
async fn refusals_count_more_than_a_fast_path() {
    let refuses = |budget: &Arc<Budget>| {
        let permit = budget.acquire().now_or_never().unwrap();
        answer(&permit, 503);
    };
    assert!(limit(5000, 0, (None, None), refuses).await <= INITIAL_REQUESTS);
}
