//! Asking again for the last objects of a copy.
//!
//! When many connections open at the same time, and on a bad line at any time, some packets get
//! lost. A service sends an answer again after 0.2 seconds, and then waits twice as long each time.
//! Now and then, one never answers. Others fill that time as long as there are more files. At the
//! end, though, the copy would wait for a few small ones alone. The same request over another
//! connection is mostly answered at once. Both only read, so it does not matter which of them is.
//! The other one is given up.
//!
//! Help for a download whose contents come too slowly is elsewhere (`relief`).
use super::{Budget, Permit};
use std::{future::Future, sync::Arc, time::Duration};
use tokio::time::Instant;

/// One goes again if it takes so many times as long as half of the last answers did at most, and
/// at least this. An answer that was lost once comes after twice that.
const LONGER: u32 = 3;
const LEAST: Duration = Duration::from_millis(100);
/// How often to look whether others need the slots. It is the end if nobody has for as long.
const LOOK: Duration = Duration::from_millis(20);
/// So many of the last answers tell what is usual, and so many at least.
const RECENT: usize = 64;
const ENOUGH: usize = 16;
/// So many may go again, and one more for each so many answers.
const SOME: usize = 32;
const SHARE: usize = 8;

#[derive(Default)]
pub(super) struct Again {
    /// How long the last answers took.
    took: Vec<Duration>,
    answers: usize,
    again: usize,
    /// When a new request was last sent.
    sent: Option<Instant>,
}
impl Again {
    pub fn sent(&mut self, now: Instant) {
        self.sent = Some(now);
    }
    fn answered(&mut self, took: Duration) {
        match self.took.len() < RECENT {
            true => self.took.push(took),
            false => self.took[self.answers % RECENT] = took,
        }
        self.answers += 1;
    }
    /// Whether one that has `waited` so long may go again.
    fn is_late(&self, waited: Duration) -> bool {
        let mut took = self.took.clone();
        let middle = took.len() / 2;
        took.len() >= ENOUGH
            && self.again < SOME + self.answers / SHARE
            && waited >= LONGER * *took.select_nth_unstable(middle).1
    }
}

impl Permit {
    /// Send a request that only reads, and the same one again if it takes long while the copy has
    /// nothing else to do. Returns the slot of the one that was answered.
    pub async fn ask<T, E, F>(self, send: impl Fn() -> F) -> (Self, Result<T, E>)
    where
        F: Future<Output = Result<T, E>>,
    {
        match self.ask_twice(&send).await {
            (None, result) => (self, result),
            (Some(other), result) => {
                self.unused();
                (other, result)
            }
        }
    }
    async fn ask_twice<T, E, F>(&self, send: impl Fn() -> F) -> (Option<Self>, Result<T, E>)
    where
        F: Future<Output = Result<T, E>>,
    {
        let (budget, began) = (&self.turn.budget, Instant::now());
        let first = self.run(send());
        tokio::pin!(first);
        let mut look = LEAST;
        let mut other = loop {
            tokio::select! {
                biased;
                result = &mut first => {
                    if result.is_ok() {
                        budget.state.lock().unwrap().again.answered(began.elapsed());
                    }
                    return (None, result);
                }
                () = tokio::time::sleep(look) => {}
            }
            look = LOOK;
            // One that has failed goes again by itself.
            if self.turn.place.lock().unwrap().retries < budget.retries {
                continue;
            }
            if let Some(other) = budget.asks_again(began.elapsed()) {
                break other;
            }
        };
        let (by_other, result) = {
            let mut second = Box::pin(async {
                other.turn.enter_shared().await;
                other.run(send()).await
            });
            tokio::select! {
                biased;
                result = &mut first => match result {
                    Ok(_) => (false, result),
                    Err(_) => (true, second.await),
                },
                result = &mut second => match result {
                    Ok(_) => (true, result),
                    Err(_) => (false, first.await),
                },
            }
        };
        crate::s3::diagnostics::record(serde_json::json!({
            "phase": "asked_again",
            "answered": if by_other { "second" } else { "first" },
            "elapsed_s": began.elapsed().as_secs_f64(),
        }));
        other.unused = !by_other;
        (by_other.then_some(other), result)
    }
}
impl Budget {
    /// A slot for the same request again after it has `waited` so long, if nobody else has needed
    /// one for a moment.
    fn asks_again(self: &Arc<Self>, waited: Duration) -> Option<Permit> {
        // Where the copy is paced, or the user wants no retries, every request stays alone.
        self.job.get()?;
        let mut state = self.state.lock().unwrap();
        let (now, sent) = (Instant::now(), state.again.sent);
        let free = state.refused == 0 && sent.is_none_or(|sent| now >= sent + LOOK);
        if !(free && state.again.is_late(waited) && state.admits(now)) {
            return None;
        }
        state.again.again += 1;
        state.advance(now);
        let mut other = self.admit(&mut state, now);
        other.unused = true;
        // More of them may go at the same time.
        state.again.sent = sent;
        Some(other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    const USUAL: Duration = Duration::from_millis(30);

    /// A copy with up to `limit` requests at once whose first ones were answered as usual.
    async fn copy(limit: usize) -> Arc<Budget> {
        let budget = Arc::new(Budget::new(Some(limit), None));
        budget.follow(Arc::default(), || (1, 1));
        for _ in 0..ENOUGH {
            let answer = || async {
                tokio::time::sleep(USUAL).await;
                Ok::<_, ()>(())
            };
            let (slot, _) = budget.acquire().await.ask(answer).await;
            drop(slot);
        }
        budget
    }
    /// Ask once, where the first request is answered after so long, and the next ones as usual.
    /// Returns how many there were, and how long it took.
    async fn ask(budget: &Arc<Budget>, first: Result<Duration, Duration>) -> (usize, Duration) {
        let (sent, began) = (Cell::new(0), Instant::now());
        let answer = || {
            sent.set(sent.get() + 1);
            let (takes, result) = match (sent.get(), first) {
                (1, Ok(takes)) => (takes, Ok(1)),
                (1, Err(takes)) => (takes, Err(1)),
                (n, _) => (USUAL, Ok(n)),
            };
            async move {
                tokio::time::sleep(takes).await;
                result
            }
        };
        let (slot, result) = budget.acquire().await.ask(answer).await;
        assert!(result.is_ok());
        assert!(!slot.unused);
        drop(slot);
        assert_eq!(budget.state.lock().unwrap().active, 0);
        (sent.get(), began.elapsed())
    }

    #[tokio::test(start_paused = true)]
    async fn asks_again_at_the_end_of_a_copy() {
        let budget = copy(8).await;
        // As usual, or not much longer.
        assert_eq!(ask(&budget, Ok(USUAL)).await, (1, USUAL));
        assert_eq!(ask(&budget, Ok(3 * USUAL)).await, (1, 3 * USUAL));
        // The answer got lost, or never comes.
        let hour = Duration::from_secs(3600);
        for first in [Ok(hour), Err(hour)] {
            let (sent, took) = ask(&budget, first).await;
            assert_eq!(sent, 2);
            assert!(took < LEAST + 2 * USUAL, "{took:?}");
        }
        // One that fails before that goes again by itself, after a pause.
        let slot = budget.acquire().await;
        let sent = Cell::new(0);
        let (_, result) = slot
            .ask(|| {
                sent.set(sent.get() + 1);
                async {
                    super::super::attempted(Some(500), Duration::ZERO);
                    tokio::time::sleep(hour).await;
                    Ok::<_, ()>(())
                }
            })
            .await;
        assert_eq!((result, sent.get()), (Ok(()), 1));
        // It comes after all, or fails while the other one is under way.
        let soon = LEAST + USUAL / 2;
        assert_eq!(ask(&budget, Ok(soon)).await, (2, soon));
        assert!(ask(&budget, Err(soon)).await.1 < LEAST + 2 * USUAL);
    }

    #[tokio::test(start_paused = true)]
    async fn others_come_first() {
        let second = Duration::from_secs(1);
        // All slots are taken.
        let budget = copy(1).await;
        assert_eq!(ask(&budget, Ok(second)).await, (1, second));
        // The copy goes on.
        let budget = copy(8).await;
        let others = async {
            loop {
                let slot = budget.acquire().await;
                tokio::time::sleep(LOOK / 2).await;
                drop(slot);
            }
        };
        tokio::select! {
            asked = ask_beside(&budget, second) => assert_eq!(asked, 1),
            () = others => {}
        }
    }
    async fn ask_beside(budget: &Arc<Budget>, takes: Duration) -> usize {
        let sent = Cell::new(0);
        let answer = || {
            sent.set(sent.get() + 1);
            async move {
                tokio::time::sleep(takes).await;
                Ok::<_, ()>(())
            }
        };
        budget.acquire().await.ask(answer).await.1.unwrap();
        sent.get()
    }

    #[tokio::test(start_paused = true)]
    async fn only_so_many_go_again() {
        let budget = copy(1000).await;
        let long = Duration::from_secs(10);
        let mut again = 0;
        for _ in 0..2 * SOME {
            // Those are not among the answers that tell what is usual.
            let sent = Cell::new(0);
            let answer = || {
                sent.set(sent.get() + 1);
                let takes = if sent.get() == 1 { long } else { USUAL };
                async move {
                    tokio::time::sleep(takes).await;
                    Ok::<_, ()>(())
                }
            };
            budget.acquire().await.ask(answer).await.1.unwrap();
            again += sent.get() - 1;
        }
        // The last ones were answered after all, which allows few more.
        assert!((SOME..SOME + SHARE).contains(&again), "{again}");
    }
}
