//! When refused requests go again that take no slots.
//!
//! The requests that complete the multipart uploads of files take none. There is one
//! for each file, and a service may refuse them for some seconds although it accepts
//! parts all the while. After that, each file would still wait for the end of its
//! own backoff, of up to 20 seconds.
//!
//! So such a request goes again as soon as the service has accepted another one that
//! was sent after this one was refused. It does so only once. A service that takes
//! just a few at once or per second refuses most of those that go together then, and
//! each refusal costs one of the few retries. The last attempt makes up for the time
//! that this one saved, so that no request gives up sooner than it would have alone.
use std::{cell::Cell, future::Future, pin::Pin, time::Duration};
use tokio::{sync::watch, time::Instant};

/// Requests of one kind.
pub(in crate::s3) struct Peers {
    /// When the last one was sent that the service accepted.
    accepted: watch::Sender<Option<Instant>>,
    /// How often each is sent again at most.
    retries: u32,
}

tokio::task_local! {
    /// The one for which the current task makes an SDK call.
    static CURRENT: Peer;
}
struct Peer {
    accepted: watch::Sender<Option<Instant>>,
    /// When it was last sent, and when it was refused since.
    sent: Cell<Instant>,
    refused: Cell<Option<Instant>>,
    /// How many retries are left after the next one.
    retries: Cell<u32>,
    /// How much time it saved when it went early.
    saved: Cell<Option<Duration>>,
}

impl Peers {
    pub fn new(retries: u32) -> Self {
        Self {
            accepted: watch::Sender::new(None),
            retries,
        }
    }
    /// Make `call`, an SDK call for one of these requests.
    pub fn run<F: Future>(&self, call: F) -> impl Future<Output = F::Output> + use<F> {
        let peer = Peer {
            accepted: self.accepted.clone(),
            sent: Cell::new(Instant::now()),
            refused: Cell::new(None),
            retries: Cell::new(self.retries),
            saved: Cell::new(None),
        };
        CURRENT.scope(peer, call)
    }
    /// Note how an attempt at the current request ended, if it is one of these. The
    /// service `accepted` it, or `refused` it and asked it to wait so long, if at
    /// all, or it failed for another reason.
    pub fn attempted(accepted: bool, refused: Option<Duration>) {
        let _ = CURRENT.try_with(|peer| {
            peer.retries.set(peer.retries.get().saturating_sub(1));
            // If the service named a time to wait, it knows best.
            let early = refused.is_some_and(|wait| wait.is_zero());
            peer.refused.set(early.then(Instant::now));
            if !accepted {
                return;
            }
            let sent = Some(peer.sent.get());
            peer.accepted.send_if_modified(|last| {
                let later = sent > *last;
                if later {
                    *last = sent;
                }
                later
            });
        });
    }
    /// Wait `delay` before the SDK sends the current request again, or less, or
    /// longer if it is the last time. `None` if it is none of these.
    pub fn back_off(delay: Duration) -> Option<Pin<Box<dyn Future<Output = ()> + Send + Sync>>> {
        let (until, accepted) = CURRENT
            .try_with(|peer| {
                let until = Instant::now() + delay;
                // The SDK also sleeps for its timeouts, during an attempt. It was not
                // refused then, and nothing is owed any more.
                let refused = peer.refused.take();
                if peer.retries.get() == 0 {
                    return (until + peer.saved.take().unwrap_or_default(), None);
                }
                let refused = refused.filter(|_| peer.saved.get().is_none());
                let accepted = refused.map(|refused| (refused, peer.accepted.subscribe()));
                (until, accepted)
            })
            .ok()?;
        Some(Box::pin(async move {
            let sleep = tokio::time::sleep_until(until);
            if let Some((refused, mut accepted)) = accepted {
                tokio::select! {
                    biased;
                    () = sleep => {}
                    Ok(_) = accepted.wait_for(|sent| *sent > Some(refused)) => {
                        // The timer may be a little late. Then it saved nothing.
                        let saved = until.saturating_duration_since(Instant::now());
                        let saved = Some(saved).filter(|saved| !saved.is_zero());
                        let _ = CURRENT.try_with(|peer| peer.saved.set(saved));
                    }
                }
            } else {
                sleep.await;
            }
            let _ = CURRENT.try_with(|peer| peer.sent.set(Instant::now()));
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::super::back_off;
    use super::*;
    use futures_util::future::join_all;

    /// A request that is sent first at `at`, in seconds, waits as long as `backoff`
    /// before each retry, and takes some time once it is accepted.
    #[derive(Clone, Copy)]
    struct Request {
        at: f64,
        backoff: f64,
        takes: f64,
    }
    fn request(at: f64, backoff: f64, takes: f64) -> Request {
        Request { at, backoff, takes }
    }
    fn accepted() {
        Peers::attempted(true, None);
    }
    fn refused() {
        Peers::attempted(false, Some(Duration::ZERO));
    }
    fn failed() {
        Peers::attempted(false, None);
    }
    fn seconds(seconds: f64) -> Duration {
        Duration::from_secs_f64(seconds)
    }
    /// Seconds since `start`, to a tenth.
    fn since(start: Instant) -> f64 {
        (start.elapsed().as_secs_f64() * 10.0).round() / 10.0
    }
    /// Make `requests` with up to so many `retries`. The service accepts one if
    /// `accepts` says so for its place among them and the time. It refuses the others
    /// at once, and may ask them to `wait`. Returns when each was done, and how often
    /// it was sent.
    async fn send(
        retries: u32,
        requests: &[Request],
        wait: f64,
        accepts: impl Fn(usize, f64) -> bool,
    ) -> Vec<(f64, u32)> {
        let peers = Peers::new(retries);
        let start = Instant::now();
        let (peers, accepts) = (&peers, &accepts);
        let send = |(place, request): (usize, &Request)| {
            let Request { at, backoff, takes } = *request;
            async move {
                tokio::time::sleep(seconds(at)).await;
                let call = async {
                    for sent in 1.. {
                        if accepts(place, since(start)) {
                            tokio::time::sleep(seconds(takes)).await;
                            accepted();
                            return (since(start), sent);
                        }
                        Peers::attempted(false, Some(seconds(wait)));
                        assert!(sent <= retries, "gave up at {}", since(start));
                        back_off(seconds(backoff)).await;
                    }
                    unreachable!()
                };
                peers.run(call).await
            }
        };
        join_all(requests.iter().enumerate().map(send)).await
    }

    #[tokio::test(start_paused = true)]
    async fn the_others_follow_the_first_that_is_accepted_again() {
        let requests = [
            request(0.0, 3.0, 1.0),
            request(0.0, 20.0, 1.0),
            request(1.0, 20.0, 1.0),
        ];
        let done = send(10, &requests, 0.0, |_, at| at >= 2.0).await;
        assert_eq!(done, [(4.0, 2), (5.0, 2), (5.0, 2)]);
    }

    #[tokio::test(start_paused = true)]
    async fn one_sent_before_the_refusal_says_nothing() {
        // The first takes four seconds, and is done while the service refuses all.
        let requests = [request(0.0, 0.0, 4.0), request(2.0, 9.0, 1.0)];
        let done = send(10, &requests, 0.0, |_, at| !(1.0..10.0).contains(&at)).await;
        assert_eq!(done, [(4.0, 1), (12.0, 2)]);
    }

    #[tokio::test(start_paused = true)]
    async fn of_two_accepted_at_once_the_one_sent_later_counts() {
        let requests = [
            request(3.0, 0.0, 1.0),
            request(1.0, 0.0, 3.0),
            request(2.0, 9.0, 1.0),
        ];
        let done = send(10, &requests, 0.0, |place, at| place < 2 || at >= 4.0).await;
        assert_eq!(done, [(4.0, 1), (4.0, 1), (5.0, 2)]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_goes_early_only_once() {
        // The service refuses the first for a reason of its own.
        let others = [1.0, 2.0, 3.0, 8.0].map(|at| request(at, 0.0, 0.5));
        let requests = [&[request(0.0, 5.0, 1.0)], &others[..]].concat();
        let done = send(10, &requests, 0.0, |place, at| place > 0 || at >= 11.0).await;
        // At 0, 1.5, 6.5 and 11.5 seconds.
        assert_eq!(done[0], (12.5, 4));
    }

    #[tokio::test(start_paused = true)]
    async fn a_wait_that_has_just_ended_is_not_an_early_try() {
        // One is accepted just as the backoffs of the others end. The service refuses
        // those again. So they still go early once it accepts another one.
        let accepted = [request(2.0, 0.0, 0.0), request(2.5, 0.0, 0.5)];
        let requests = [&accepted[..], &[request(0.0, 2.0, 1.0); 20]].concat();
        let accepts = |place, at| place < 2 || at >= 2.9;
        let done = send(10, &requests, 0.0, accepts).await;
        assert!(done[2..].iter().all(|done| *done == (4.0, 3)), "{done:?}");
    }

    /// Timers go off up to a millisecond late.
    #[tokio::test(start_paused = true)]
    async fn one_accepted_after_the_wait_has_ended_is_not_an_early_try() {
        let peers = Peers::new(10);
        let this = peers.run(async {
            refused();
            back_off(Duration::from_micros(1200)).await;
            CURRENT.with(|peer| peer.saved.get())
        });
        tokio::pin!(this);
        assert!(futures_util::poll!(&mut this).is_pending());
        tokio::time::advance(Duration::from_micros(1500)).await;
        assert!(futures_util::poll!(&mut this).is_pending());
        peers.run(async { accepted() }).await;
        assert_eq!(this.await, None);
    }

    /// An attempt that failed for another reason has cost a retry as well.
    #[tokio::test(start_paused = true)]
    async fn the_last_attempt_after_another_error_waits_out_its_backoff() {
        let peers = Peers::new(2);
        let start = Instant::now();
        let other = async {
            tokio::time::sleep(seconds(5.0)).await;
            let call = async { accepted() };
            peers.run(call).await;
        };
        let this = peers.run(async {
            failed();
            back_off(seconds(4.0)).await;
            refused();
            back_off(seconds(4.0)).await;
            assert_eq!(since(start), 8.0);
        });
        tokio::join!(other, this);
    }

    #[tokio::test(start_paused = true)]
    async fn the_last_attempt_is_never_earlier_than_without_others() {
        let requests = [request(0.0, 5.0, 1.0), request(1.0, 0.0, 1.0)];
        // It waits for the end of its backoff, or goes again after two seconds, and
        // makes up for that with the last backoff, or need not.
        for (retries, done) in [(1, (6.0, 2)), (2, (11.0, 3)), (3, (8.0, 3))] {
            let accepts = |place, at| place > 0 || at >= 4.0;
            assert_eq!(send(retries, &requests, 0.0, accepts).await[0], done);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn none_goes_early_if_the_service_named_a_time_to_wait() {
        let requests = [request(0.0, 5.0, 1.0), request(1.0, 0.0, 1.0)];
        let done = send(10, &requests, 3.0, |place, at| place > 0 || at >= 4.0).await;
        assert_eq!(done[0], (6.0, 2));
    }

    /// Neither the SDK's timeouts, for which it sleeps as well, nor waits after
    /// other errors.
    #[tokio::test(start_paused = true)]
    async fn only_waits_after_refusals_are_cut_short() {
        let peers = Peers::new(10);
        let start = Instant::now();
        let others = async {
            for _ in 0..20 {
                tokio::time::sleep(seconds(1.0)).await;
                peers.run(async { accepted() }).await;
            }
        };
        let this = peers.run(async {
            refused();
            back_off(seconds(0.5)).await;
            assert_eq!(since(start), 0.5);
            // A timeout for the next attempt, which fails for another reason.
            back_off(seconds(3.0)).await;
            assert_eq!(since(start), 3.5);
            failed();
            back_off(seconds(3.0)).await;
            assert_eq!(since(start), 6.5);
            refused();
            back_off(seconds(3.0)).await;
            assert_eq!(since(start), 7.0);
        });
        tokio::join!(others, this);
    }
}
