//! How many parts of files are sent at once, by how fast their storage is.
//!
//! A large file is read while it is sent, so its open requests take turns to
//! read. With slow storage and many requests, each one brings nothing for a
//! long time between its chunks, and services close a silent connection, some
//! of them after 20 seconds. So the first chunk of a part is read before its
//! request is opened. That takes about as long as every open request waits
//! for its next chunk, and decides whether more parts may join them. Storage
//! that reads 100 MB a second can supply more than 100 parts.
use anyhow::Result;
use std::{
    future::Future,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
    time::Duration,
};
use tokio::sync::{Semaphore, SemaphorePermit};

/// Parts that start before a read has shown how fast the storage is.
const START: usize = 4;
/// A part that waited less for its first chunk lets one more part join.
const QUICK: Duration = Duration::from_secs(2);
/// One that waited longer than this lets another part end before it joins.
const SLOW: Duration = Duration::from_secs(5);

/// The turns of all parts of a copy that read files.
pub(super) struct Supply {
    free: Semaphore,
    /// How many turns there are, taken or free.
    turns: AtomicUsize,
}

impl Default for Supply {
    fn default() -> Self {
        Self {
            free: Semaphore::new(START),
            turns: AtomicUsize::new(START),
        }
    }
}

impl Supply {
    /// A turn to send a part, whose first chunk `read` gets from the storage.
    /// More turns join only while there are fewer than `most`.
    pub async fn turn(
        &self,
        read: impl Future<Output = Result<()>>,
        most: impl Fn() -> usize,
    ) -> Result<SemaphorePermit<'_>> {
        let turn = self.free.acquire().await?;
        let asked = tokio::time::Instant::now();
        read.await?;
        let waited = asked.elapsed();
        if waited < QUICK && self.change(|turns| (turns < most()).then_some(turns + 1)) {
            self.free.add_permits(1);
        } else if waited > SLOW && self.change(|turns| (turns > 1).then(|| turns - 1)) {
            turn.forget();
            return Ok(self.free.acquire().await?);
        }
        Ok(turn)
    }
    fn change(&self, to: impl Fn(usize) -> Option<usize>) -> bool {
        self.turns.fetch_update(Relaxed, Relaxed, to).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use tokio::time::{sleep, Instant};

    const CHUNKS: usize = 16;

    /// What the open requests of an upload in parts went through.
    #[derive(Default)]
    struct Requests {
        open: Cell<usize>,
        most: Cell<usize>,
        /// When the last one was opened.
        opened: Cell<Duration>,
        /// The longest that one brought nothing, for each part in the order
        /// in which they ended.
        silent: std::cell::RefCell<Vec<Duration>>,
    }

    /// Send `parts` from storage that reads one chunk at a time, for as long
    /// as `chunk` says. A connection takes 10 ms for each.
    async fn upload(parts: usize, limit: usize, chunk: impl Fn() -> Duration) -> Requests {
        let (supply, storage) = (Supply::default(), tokio::sync::Mutex::new(()));
        let read = || async {
            let asked = Instant::now();
            let _one = storage.lock().await;
            let time = chunk();
            if !time.is_zero() {
                sleep(time).await;
            }
            asked.elapsed()
        };
        let (requests, started) = (Requests::default(), Instant::now());
        let (seen, supply, read) = (&requests, &supply, &read);
        futures_util::future::join_all((0..parts).map(|_| async move {
            let first = async {
                read().await;
                Ok(())
            };
            let _turn = supply.turn(first, || limit).await.unwrap();
            seen.open.set(seen.open.get() + 1);
            seen.most.set(seen.most.get().max(seen.open.get()));
            seen.opened.set(started.elapsed());
            let mut silent = Duration::ZERO;
            for _ in 1..CHUNKS {
                sleep(Duration::from_millis(10)).await;
                silent = silent.max(read().await);
            }
            seen.open.set(seen.open.get() - 1);
            seen.silent.borrow_mut().push(silent);
        }))
        .await;
        requests
    }

    #[tokio::test(start_paused = true)]
    async fn slow_storage_is_kept_busy_without_a_silent_request() {
        // From 250 to 0.3 MB a second. At 3 MB or less, each of 64 parts at
        // once would be silent for 22 seconds or more.
        for ms in [4, 350, 1050, 3500] {
            let (chunk, started) = (Duration::from_millis(ms), Instant::now());
            let requests = upload(64, 64, || chunk).await;
            let silent = *requests.silent.borrow().iter().max().unwrap();
            assert!(silent < Duration::from_secs(15), "{ms} ms: {silent:?}");
            let least = chunk * (64 * CHUNKS) as u32;
            let took = started.elapsed();
            assert!(took < least * 101 / 100, "{ms} ms: {took:?} of {least:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn fast_storage_supplies_as_many_parts_as_there_may_be_at_once() {
        for limit in [2, 64, 256] {
            let requests = upload(600, limit, || Duration::ZERO).await;
            assert_eq!(requests.most.get(), limit.max(START));
        }
        // None of them waits for another one.
        let requests = upload(64, 64, || Duration::ZERO).await;
        assert_eq!(requests.opened.get(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn storage_that_slows_down_gets_fewer_parts_to_supply() {
        let reads = Cell::new(0);
        // Quick until 64 parts are open, then 1 MB a second.
        let requests = upload(300, 64, || {
            reads.set(reads.get() + 1);
            Duration::from_millis(if reads.get() < 1000 { 1 } else { 1050 })
        })
        .await;
        assert_eq!(requests.most.get(), 64);
        let silent = requests.silent.borrow();
        assert!(silent.iter().max().unwrap() > &Duration::from_secs(60));
        let later = silent[150..].iter().max().unwrap();
        assert!(later < &Duration::from_secs(15), "{later:?}");
    }
}
