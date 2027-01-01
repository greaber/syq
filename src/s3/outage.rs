//! Stop a batch when S3 stops answering, instead of spending every object's
//! retries on a service that is down.
use std::{
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
        Mutex,
    },
    time::Duration,
};
use tokio::time::Instant;

/// Requests that fail after their retries without an answer from the service,
/// with none answered in between, before a batch stops. A partial outage or
/// throttling that still lets some requests through never reaches this. Nor
/// does one object, whose parts may all fail for a reason of its own: see
/// [`Parts`]. Nor do objects that the service refuses while it accepts others: see
/// [`patience`].
pub(crate) const LIMIT: u32 = 8;

/// If the service refuses requests (HTTP 429 or 503), rather than fail or be out of
/// reach, it must not have answered any for this long either: the time that one
/// backs off for on average before it runs out of `retries`. It may refuse only some
/// objects, and eight of them can fail between two answers for others that take
/// long. Or a quota for each minute is used up.
fn patience(retries: u32) -> Duration {
    // The SDK waits for a random part of 1, 2, 4 seconds and so on, 20 at most.
    let most = |retry: u32| 2f64.powi(retry.min(8) as i32).min(20.0);
    Duration::from_secs_f64((0..retries).map(most).sum::<f64>() / 2.0)
}

#[derive(Debug, Default)]
pub(crate) struct Outage {
    streak: Mutex<Streak>,
    patience: Duration,
    stopped: AtomicBool,
    notify: tokio::sync::Notify,
}

/// The failures since a request was last answered.
#[derive(Debug)]
struct Streak {
    failures: u32,
    /// The object they are all parts of, if they are and it is unanswered.
    object: Option<u64>,
    /// Whether the service has refused a request since, and when it last answered
    /// one, or the batch began.
    refused: bool,
    since: Instant,
}
impl Default for Streak {
    fn default() -> Self {
        Self {
            failures: 0,
            object: None,
            refused: false,
            since: Instant::now(),
        }
    }
}

/// The parts of one object. The service may be unable to read or store that
/// object alone, so until it has answered one of them, their failures stop
/// nothing by themselves. They do as soon as anything else fails too.
#[derive(Debug)]
pub(crate) struct Parts {
    id: u64,
    answered: AtomicBool,
}
impl Default for Parts {
    fn default() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self {
            id: NEXT.fetch_add(1, Relaxed),
            answered: AtomicBool::new(false),
        }
    }
}
impl Parts {
    pub(crate) fn answered(&self) {
        self.answered.store(true, Relaxed);
    }
}

impl Outage {
    /// For a batch whose requests are sent again up to `retries` times.
    pub(crate) fn new(retries: u32) -> Self {
        Self {
            patience: patience(retries),
            ..Self::default()
        }
    }

    /// One that stops nothing before [`Self::start`], for a batch that plans
    /// first with requests whose failure ends it or does not matter.
    pub(crate) fn not_started(retries: u32) -> Self {
        Self {
            stopped: AtomicBool::new(true),
            ..Self::new(retries)
        }
    }

    /// Stop the batch from now on. What failed before does not count.
    pub(crate) fn start(&self) {
        *self.streak() = Streak::default();
        self.stopped.store(false, Relaxed);
    }

    /// The service answered, even with an error such as 404 or 403.
    pub(crate) fn responded(&self) {
        *self.streak() = Streak::default();
    }

    /// The service refused a request, which may be sent again.
    pub(crate) fn refused(&self) {
        self.streak().refused = true;
    }

    /// How long the service has answered nothing, if it refused requests in that time.
    pub(crate) fn refused_for(&self) -> Option<Duration> {
        let streak = self.streak();
        streak.refused.then(|| streak.since.elapsed())
    }

    fn streak(&self) -> std::sync::MutexGuard<'_, Streak> {
        // A streak holds no invariant a panic could break.
        self.streak.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Report a failed request: `retryable` when its retry policy would have
    /// tried it again, so it ran out of retries rather than got an answer.
    pub(crate) fn failed(&self, retryable: bool) {
        self.part_failed(None, retryable);
    }

    /// A request failed on errors its retries are meant for, such as no
    /// connection, a timeout, a server error, or throttling, until it gave up.
    pub(crate) fn exhausted(&self) {
        self.failed(true);
    }

    /// As [`Self::failed`], for a part of an object that has several.
    pub(crate) fn part_failed(&self, parts: Option<&Parts>, retryable: bool) {
        if !retryable {
            return self.responded();
        }
        let object = parts
            .filter(|parts| !parts.answered.load(Relaxed))
            .map(|parts| parts.id);
        let stop = {
            let mut streak = self.streak();
            if streak.failures == 0 {
                streak.object = object;
            } else if streak.object != object {
                streak.object = None;
            }
            streak.failures = streak.failures.saturating_add(1);
            let many = streak.failures >= LIMIT && streak.object.is_none();
            many && (!streak.refused || streak.since.elapsed() >= self.patience)
        };
        if stop && !self.stopped.swap(true, Relaxed) {
            // The batch has one waiter; a stored permit covers a later wait.
            self.notify.notify_one();
        }
    }

    /// Completes once the batch should stop.
    pub(crate) async fn stopped(&self) {
        self.notify.notified().await;
    }

    pub(crate) fn message() -> String {
        format!(
            "{LIMIT} S3 requests in a row failed after all their retries, each with no connection, a timeout, or a server error or throttling response; stopping because the service appears unavailable. Rerun the command to continue"
        )
    }
}

/// HTTP statuses that mean "try again later" rather than an answer.
pub(crate) fn transient_status(status: u16) -> bool {
    matches!(status, 408 | 429 | 500 | 502 | 503 | 504)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_objects_parts_stop_nothing_by_themselves_until_one_is_answered() {
        let fail = |outage: &Outage, parts: Option<&Parts>, count| {
            for _ in 0..count {
                outage.part_failed(parts, true);
            }
            outage.stopped.load(Relaxed)
        };
        let object = Parts::default();
        // However many parts of one object fail, it takes something else: a
        // part of another object, or any other request, before or after.
        let outage = Outage::default();
        assert!(!fail(&outage, Some(&object), 3 * LIMIT));
        assert!(fail(&outage, Some(&Parts::default()), 1));
        let outage = Outage::default();
        assert!(!fail(&outage, None, 1));
        assert!(!fail(&outage, Some(&object), LIMIT - 2));
        assert!(fail(&outage, Some(&object), 1));
        // Every failure since the last answer counts, however many parts of
        // the object had failed before it.
        let outage = Outage::default();
        assert!(!fail(&outage, Some(&object), 3 * LIMIT));
        outage.responded();
        assert!(!fail(&outage, Some(&object), LIMIT - 1));
        assert!(fail(&outage, None, 1));
        // A refusal is an answer, whichever part it is for.
        let outage = Outage::default();
        assert!(!fail(&outage, Some(&object), LIMIT));
        outage.part_failed(Some(&object), false);
        assert!(!fail(&outage, None, LIMIT - 1));
        assert!(fail(&outage, None, 1));
        // The service goes away while it is serving an object.
        let outage = Outage::default();
        assert!(!fail(&outage, Some(&object), LIMIT));
        object.answered();
        assert!(fail(&outage, Some(&object), 1));
    }

    /// The service may refuse some objects while it works on others.
    #[tokio::test(start_paused = true)]
    async fn refused_objects_stop_a_batch_only_after_a_time_without_an_answer() {
        let seconds = [0, 1, 3, 10].map(|retries| patience(retries).as_secs_f64());
        assert_eq!(seconds, [0.0, 0.5, 3.5, 65.5]);
        let fail = |outage: &Outage| {
            (0..LIMIT).for_each(|_| outage.exhausted());
            outage.stopped.load(Relaxed)
        };
        let outage = Outage::new(10);
        let (short, rest) = (Duration::from_millis(1), patience(10));
        for answered in [true, false] {
            outage.refused();
            for wait in [Duration::ZERO, rest - short] {
                tokio::time::sleep(wait).await;
                assert!(!fail(&outage));
            }
            if answered {
                outage.responded();
            }
        }
        tokio::time::sleep(short).await;
        assert!(fail(&outage));
        // Planning before the start may take as long.
        let outage = Outage::not_started(10);
        tokio::time::sleep(rest).await;
        outage.start();
        outage.refused();
        assert!(!fail(&outage));
        // Without a refusal since the last answer, there is nothing to wait for.
        outage.responded();
        assert!(fail(&outage));
    }

    #[tokio::test]
    async fn failures_before_the_start_stop_nothing_then_or_later() {
        let outage = Outage::not_started(0);
        let stops = || tokio::time::timeout(std::time::Duration::from_millis(50), outage.stopped());
        for _ in 0..2 * LIMIT {
            outage.exhausted();
        }
        assert!(stops().await.is_err());
        outage.start();
        for _ in 0..LIMIT - 1 {
            outage.exhausted();
        }
        assert!(stops().await.is_err());
        outage.exhausted();
        assert!(stops().await.is_ok());
    }

    #[tokio::test]
    async fn stops_only_after_consecutive_exhausted_requests() {
        let outage = Outage::default();
        for _ in 0..LIMIT - 1 {
            outage.exhausted();
        }
        outage.responded();
        for _ in 0..LIMIT - 1 {
            outage.exhausted();
        }
        assert!(!outage.stopped.load(Relaxed));
        outage.exhausted();
        assert!(outage.stopped.load(Relaxed));
        // The permit is kept for a waiter that arrives later.
        tokio::time::timeout(std::time::Duration::from_secs(1), outage.stopped())
            .await
            .unwrap();
        // Later failures do not notify again.
        outage.exhausted();
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), outage.stopped())
                .await
                .is_err()
        );
    }
}
