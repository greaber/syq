//! When a pooled connection becomes free while hyper is opening a new
//! one, the request takes the free one. Hyper finishes opening the other
//! in the background. On a long path many small requests can do this
//! before even the first new connection is ready.
use super::{ports, BoxError, CaptureConnection};
use std::{
    future::Future,
    sync::{
        atomic::{AtomicBool, AtomicIsize, AtomicU64, Ordering::Relaxed},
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
    /// How many milliseconds it takes now to open a connection, with TLS. Requests can wait for
    /// up to twice as long, and not only for a round trip.
    took: Arc<AtomicU64>,
    longer: bool,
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
            took: Arc::default(),
            longer: false,
        }
    }
    pub(super) fn longer(mut self, longer: bool) -> Self {
        self.longer = longer;
        self
    }
    /// A connection took so long to open. One that is stuck must not hold all others up, so this
    /// goes up to twice as long as before at most.
    fn opened(&self, took: Duration) {
        let (took, before) = (took.as_millis() as u64, self.took.load(Relaxed));
        let most = if before == 0 { took } else { 2 * before };
        self.took.store(took.min(most), Relaxed);
    }
    /// The longest that a request waits for a connection that is being opened for another one.
    fn longest(&self) -> Duration {
        let took = Duration::from_millis(self.took.load(Relaxed));
        match self.longer {
            true => (2 * took).clamp(self.round, Duration::from_secs(1)),
            false => self.round,
        }
    }
}

tokio::task_local! {
    /// Hyper asks the connector for a URI without passing the request.
    static REQUEST: Asks;
}
/// A request that asks for a connection.
#[derive(Clone)]
pub(super) struct Asks {
    /// It may wait for one that is still being opened for another.
    pub wait: Option<Wait>,
    /// Tells which one it got.
    pub capture: CaptureConnection,
    /// If there is no port for one, it waits. This tells that it had to, and while it does
    /// if somebody wants to know. Without it, the request fails.
    pub patience: Option<(Arc<AtomicBool>, Option<ports::Waits>)>,
}
impl Asks {
    pub async fn request<F: Future>(self, response: F) -> F::Output {
        REQUEST.scope(self, response).await
    }
}
/// How the request that asks for a connection waits for a port.
pub(super) fn patience() -> Option<ports::Patience> {
    let asks = REQUEST.try_with(Clone::clone).ok()?;
    let (held, waits) = asks.patience?;
    // Hyper tries again if a connection from the pool failed before anything was sent. Whoever
    // looks at the wait has something else to use then, but could no longer tell whether the
    // request has been sent. So it had better fail.
    if waits.is_some() && asks.capture.connection_metadata().is_some() {
        return None;
    }
    Some(ports::Patience::new(asks.capture, held, waits))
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
    let Ok(Asks {
        wait: Some(wait),
        capture: mut request,
        ..
    }) = REQUEST.try_with(Clone::clone)
    else {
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
            _ = tokio::time::sleep(wait.longest()) => {}
        }
    }
    let connect = async {
        let began = tokio::time::Instant::now();
        let opened = connect.await?;
        if !started {
            wait.opened(began.elapsed());
        }
        Ok(opened)
    };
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

    /// Opening takes longer with TLS, or if the machine is busy. Then a request that waits for
    /// another connection no longer than a round trip would only add one.
    #[tokio::test(start_paused = true)]
    async fn a_request_may_wait_as_long_as_opening_takes() {
        let round = Duration::from_millis(20);
        for (longer, took, waits) in [
            (false, 90, round),
            (true, 0, round),
            (true, 90, Duration::from_millis(180)),
            (true, 5000, Duration::from_secs(1)),
        ] {
            let openings = Wait::new(round).longer(longer);
            let next = || {
                let opens = async {
                    tokio::time::sleep(Duration::from_millis(took)).await;
                    Ok(())
                };
                let asks = Asks {
                    wait: Some(openings.clone()),
                    capture: capture_connection(&mut http::Request::new(())),
                    patience: None,
                };
                asks.request(open(opens, false))
            };
            next().await.unwrap();
            openings.spare.store(1, Relaxed);
            let start = Instant::now();
            next().await.unwrap();
            let waited = start.elapsed() - Duration::from_millis(took);
            assert_eq!(waited, waits, "{longer} {took}");
        }
        // One may take much longer than the others.
        let openings = Wait::new(round).longer(true);
        let longest = [40, 3000, 50, 90, 300, 300].map(|millis| {
            openings.opened(Duration::from_millis(millis));
            openings.longest().as_millis()
        });
        assert_eq!(longest, [80, 160, 100, 180, 360, 600]);
    }

    #[tokio::test(start_paused = true)]
    async fn one_stalled_opening_delays_one_request_for_at_most_a_round() {
        for round in [Duration::from_millis(150), Duration::from_secs(5)] {
            let openings = Wait::new(round);
            openings.spare.store(1, Relaxed);
            let capture = capture_connection(&mut http::Request::new(()));
            let next = |started| {
                let connection = open(async { Ok(()) }, started);
                let asks = Asks {
                    wait: Some(openings.clone()),
                    capture: capture.clone(),
                    patience: None,
                };
                asks.request(connection)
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
