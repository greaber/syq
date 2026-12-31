//! When a pooled connection becomes free while hyper is opening a new
//! one, the request takes the free one. Hyper finishes opening the other
//! in the background. On a long path many small requests can do this
//! before even the first new connection is ready.
use super::{BoxError, CaptureConnection};
use std::{
    future::Future,
    sync::{
        atomic::{AtomicIsize, Ordering::Relaxed},
        Arc,
    },
    time::Duration,
};

/// Connections opening in the background less requests waiting for one.
/// A connection may finish before the request stops waiting.
#[derive(Clone)]
pub(super) struct Wait {
    spare: Arc<AtomicIsize>,
    round: Duration,
}

impl Wait {
    #[cfg(test)]
    pub(super) fn available(&self) -> isize {
        self.spare.load(Relaxed)
    }

    pub(super) fn new(round: Duration) -> Self {
        Self {
            spare: Arc::default(),
            round: round.min(Duration::from_secs(1)),
        }
    }
}

tokio::task_local! {
    /// Hyper asks the connector for a URI without passing the request.
    static REQUEST: (Option<Wait>, CaptureConnection);
}
/// Get the `response` to a request on the connection that `capture` tells. The request
/// may `wait` for one that is still being opened for another.
pub(super) async fn request<F: Future>(
    wait: Option<Wait>,
    capture: CaptureConnection,
    response: F,
) -> F::Output {
    REQUEST.scope((wait, capture), response).await
}
/// Tells when the request that asks for a connection has taken one from the pool, which
/// leaves the one that is being opened for it in the background.
pub(super) fn taken() -> Option<super::ports::Instead> {
    let request = REQUEST.try_with(|(_, request)| request.clone()).ok()?;
    // As in `open`.
    let before = request.connection_metadata().is_some();
    Some(Arc::new(move || {
        let mut request = request.clone();
        Box::pin(async move {
            if before || request.wait_for_connection_metadata().await.is_none() {
                std::future::pending::<()>().await;
            }
        })
    }))
}
pub(super) fn took_another() -> BoxError {
    std::io::Error::other("request took a pooled connection").into()
}

/// Undo the count on cancellation and timeout too.
struct Count<'a>(&'a AtomicIsize, isize);
impl Drop for Count<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(self.1, Relaxed);
    }
}

pub(super) async fn open<T>(
    connect: impl Future<Output = Result<T, BoxError>>,
    started: bool,
) -> Result<T, BoxError> {
    let Ok((Some(wait), mut request)) = REQUEST.try_with(Clone::clone) else {
        return connect.await;
    };
    // Hyper can retry after a pooled connection failed before sending
    // anything. Its capture then describes the previous attempt.
    if request.connection_metadata().is_some() {
        return connect.await;
    }
    let reused = async {
        let connected = request.wait_for_connection_metadata().await.is_some();
        if !connected {
            std::future::pending::<()>().await;
        }
    };
    tokio::pin!(reused);
    let spare = &wait.spare;
    if !started
        && spare
            .fetch_update(Relaxed, Relaxed, |n| (n > 0).then_some(n - 1))
            .is_ok()
    {
        let _waiting = Count(spare, -1);
        tokio::select! {
            biased;
            // Only a background opening can see the request take a
            // connection. There is no socket to finish opening yet.
            _ = &mut reused => return Err(took_another()),
            _ = tokio::time::sleep(wait.round) => {}
        }
    }
    tokio::pin!(connect);
    tokio::select! {
        biased;
        result = &mut connect => result,
        _ = reused => {
            spare.fetch_add(1, Relaxed);
            let _opening = Count(spare, 1);
            connect.await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s3::client::transport::capture_connection;
    use tokio::time::Instant;

    #[test]
    fn a_source_listing_keeps_the_destination_pool_separate() {
        let ahead = Arc::new(super::super::Ahead::default());
        let dst = "https://dst.example/".parse().unwrap();
        let src = "https://src.example/".parse().unwrap();
        // The destination region probe, then the source listing.
        assert!(ahead.asked(&dst).is_none());
        ahead.connected(&dst, Duration::from_millis(90));
        ahead.wait_for_pool(true);
        assert!(ahead.asked(&src).is_none());
        ahead.connected(&src, Duration::from_millis(150));
        let dest = ahead.asked(&dst).unwrap();
        dest.spare.store(1, Relaxed);
        let copy = ahead
            .asked(&"https://dst.example/key".parse().unwrap())
            .unwrap();
        assert_eq!(
            (copy.round, copy.available()),
            (Duration::from_millis(90), 1)
        );
        let list = ahead.asked(&src).unwrap();
        assert_eq!(
            (list.round, list.available()),
            (Duration::from_millis(150), 0)
        );
        assert!(ahead
            .asked(&"http://dst.example/key".parse().unwrap())
            .is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn one_stalled_opening_delays_one_request_for_at_most_a_round() {
        for round in [Duration::from_millis(150), Duration::from_secs(5)] {
            let openings = Wait::new(round);
            openings.spare.store(1, Relaxed);
            let capture = capture_connection(&mut http::Request::new(()));
            let next = |started| {
                let connection = open(async { Ok(()) }, started);
                request(Some(openings.clone()), capture.clone(), connection)
            };
            let start = Instant::now();
            // Take a connection opened ahead immediately, even with a spare.
            next(true).await.unwrap();
            assert_eq!(start.elapsed(), Duration::ZERO);
            {
                let mut waiting = std::pin::pin!(next(false));
                assert!(futures_util::poll!(&mut waiting).is_pending());
                assert_eq!(openings.available(), 0);
                next(false).await.unwrap();
                assert_eq!(start.elapsed(), Duration::ZERO);
            }
            // Cancellation returns the turn. Even a very slow connection
            // must leave time for the request to open its own.
            assert_eq!(openings.available(), 1);
            next(false).await.unwrap();
            assert_eq!(start.elapsed(), round.min(Duration::from_secs(1)));
            assert_eq!(openings.available(), 1);
        }
    }
}
