//! Stop a batch when S3 stops answering, instead of spending every object's
//! retries on a service that is down.
use std::sync::{
    atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed},
    Arc, OnceLock, Weak,
};

/// Requests that fail after their retries without an answer from the service,
/// with none answered in between, before a batch stops. A partial outage or
/// throttling that still lets some requests through never reaches this.
pub(crate) const LIMIT: u32 = 8;

#[derive(Debug, Default)]
pub(crate) struct Outage {
    failures: AtomicU32,
    stopped: AtomicBool,
    notify: tokio::sync::Notify,
    throttled: AtomicU64,
    requests: Requests,
}

/// The request limit to lower as each throttling response arrives.
#[derive(Default)]
struct Requests(OnceLock<Weak<super::tuning::Budget>>);
impl std::fmt::Debug for Requests {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.get().is_some() {
            "Requests(set)"
        } else {
            "Requests(unset)"
        })
    }
}

/// How the parts of one object count towards the stop. An object that the
/// service cannot read or store fails every one of them, which says no more
/// about the service than one failure does. Once a part was answered the
/// object is being served, and each part that fails after that counts.
#[derive(Debug, Default)]
pub(crate) struct Parts {
    answered: AtomicBool,
    counted: AtomicBool,
}
impl Parts {
    pub(crate) fn answered(&self) {
        self.answered.store(true, Relaxed);
    }
    fn counts(&self) -> bool {
        self.answered.load(Relaxed) || !self.counted.swap(true, Relaxed)
    }
}

impl Outage {
    /// The service answered, even with an error such as 404 or 403.
    pub(crate) fn responded(&self) {
        self.failures.store(0, Relaxed);
    }

    /// Report a failed request: `retryable` when its retry policy would have
    /// tried it again, so it ran out of retries rather than got an answer.
    pub(crate) fn failed(&self, retryable: bool) {
        if retryable {
            self.exhausted();
        } else {
            self.responded();
        }
    }

    /// As [`Self::failed`], for a part of an object that has several.
    pub(crate) fn part_failed(&self, parts: Option<&Parts>, retryable: bool) {
        if !retryable || parts.is_none_or(Parts::counts) {
            self.failed(retryable);
        }
    }

    /// A request failed on errors its retries are meant for, such as no
    /// connection, a timeout, a server error, or throttling, until it gave up.
    pub(crate) fn exhausted(&self) {
        if self.failures.fetch_add(1, Relaxed) + 1 >= LIMIT && !self.stopped.swap(true, Relaxed) {
            // The batch has one waiter; a stored permit covers a later wait.
            self.notify.notify_one();
        }
    }

    /// A response asked the client to slow down, whether or not the request
    /// was then retried.
    pub(crate) fn throttled(&self) {
        self.throttled.fetch_add(1, Relaxed);
        if let Some(requests) = self.requests.0.get().and_then(Weak::upgrade) {
            requests.throttled();
        }
    }

    /// Lower `requests` as each throttling response arrives, rather than when
    /// its request, which may be retried first, finishes.
    pub(super) fn slow_down(&self, requests: &Arc<super::tuning::Budget>) {
        let _ = self.requests.0.set(Arc::downgrade(requests));
    }

    /// How many responses have asked that so far.
    #[cfg(test)]
    pub(crate) fn throttled_responses(&self) -> u64 {
        self.throttled.load(Relaxed)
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
    fn an_objects_parts_count_once_until_one_is_answered() {
        let outage = Outage::default();
        let failures = || outage.failures.load(Relaxed);
        // Every part of two objects fails: two failures.
        for object in [Parts::default(), Parts::default()] {
            for _ in 0..2 * LIMIT {
                outage.part_failed(Some(&object), true);
            }
        }
        assert_eq!(failures(), 2);
        // The service goes away while it is serving an object.
        let served = Parts::default();
        outage.part_failed(Some(&served), true);
        served.answered();
        for _ in 0..LIMIT - 4 {
            outage.part_failed(Some(&served), true);
        }
        assert_eq!(failures(), LIMIT - 1);
        assert!(!outage.stopped.load(Relaxed));
        // A refusal is an answer, whichever part it is for.
        outage.part_failed(Some(&Parts::default()), false);
        assert_eq!(failures(), 0);
        for _ in 0..LIMIT {
            outage.part_failed(None, true);
        }
        assert!(outage.stopped.load(Relaxed));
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
