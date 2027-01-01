use super::*;
use futures_util::FutureExt as _;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

const LIMIT: usize = 4;

/// Take as many slots as there are.
fn fill(budget: &Arc<Budget>) -> Vec<super::super::Permit> {
    std::iter::from_fn(|| budget.acquire().now_or_never()).collect()
}

/// So many uploads that wait make room for as many others, up to the limit again and to what
/// the files that can be open allow.
#[tokio::test(start_paused = true)]
async fn uploads_that_wait_make_room() {
    for (waiting, most, more) in [(0, 9, 0), (3, 9, 3), (9, 9, LIMIT), (3, 2, 2)] {
        let budget = Arc::new(Budget::new(None, None));
        budget.configure(LIMIT, 256, false);
        let uploads = Arc::new(AtomicUsize::new(0));
        let count = uploads.clone();
        budget.leave_out(move || count.load(Relaxed), most);
        let mut sending = fill(&budget);
        assert_eq!((sending.len(), budget.waiting()), (LIMIT, 0));
        uploads.store(waiting, Relaxed);
        let case = format!("{waiting} of at most {most}");
        // Whoever waits for a slot gets one.
        let next = tokio::time::timeout(4 * LOOK, budget.acquire()).await;
        assert_eq!(next.is_ok(), more > 0, "{case}");
        sending.extend(next.ok());
        sending.extend(fill(&budget));
        assert_eq!(
            (sending.len(), budget.waiting()),
            (LIMIT + more, more),
            "{case}"
        );
        assert_eq!(budget.room(), LIMIT + more, "{case}");
        // They have their answers, and the limit holds again.
        uploads.store(0, Relaxed);
        tokio::time::sleep(2 * LOOK).await;
        sending.truncate(LIMIT);
        assert!(budget.acquire().now_or_never().is_none(), "{case}");
        sending.pop();
        assert!(budget.acquire().now_or_never().is_some(), "{case}");
    }
}

/// A batch that was not told to leaves none out, whatever the one before it did. Nor does any
/// while the service refuses requests.
#[tokio::test(start_paused = true)]
async fn they_count_in_other_batches_and_while_requests_are_refused() {
    let budget = Arc::new(Budget::new(None, None));
    budget.configure(LIMIT, 256, false);
    budget.leave_out(|| 2, 9);
    tokio::time::sleep(2 * LOOK).await;
    assert_eq!(budget.waiting(), 2);
    let sent = budget.acquire().await;
    let refused = sent.run(async {
        super::super::attempted(Some(503), Duration::ZERO);
    });
    refused.await;
    assert_eq!(budget.waiting(), 0);
    budget.configure(LIMIT, 256, false);
    tokio::time::sleep(2 * LOOK).await;
    assert_eq!(budget.waiting(), 0);
}
