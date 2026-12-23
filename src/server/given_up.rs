//! Worker connections that the client has given up.
//!
//! When a connection breaks, the client does the work it has no answer for again, over
//! other connections. This process may not know of the break yet, and still has what
//! arrived before it. On slow storage, a write can take longer than the others take to
//! finish the file. It would then put old bytes into the finished file, or at least
//! give it a wrong modification time. So before the client asks for anything else, it
//! names the connections it gave up (`Request::GaveUp`): the server waits for what
//! they are changing, and changes nothing more for them.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// Whether the client gave the connection up. Locked while a request takes effect.
type GivenUp = Arc<Mutex<bool>>;

/// By the copy they serve (`FsOps::stage_scope`) and their numbers.
static WORKERS: Mutex<BTreeMap<(u64, u64), GivenUp>> = Mutex::new(BTreeMap::new());

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A worker connection while it is served.
pub(super) struct Worker {
    key: (u64, u64),
    given_up: GivenUp,
}

impl Worker {
    pub(super) fn new(copy: u64, number: u64) -> Self {
        let (key, given_up) = ((copy, number), GivenUp::default());
        lock(&WORKERS).insert(key, given_up.clone());
        Self { key, given_up }
    }

    /// What the client calls it.
    pub(super) fn number(&self) -> u64 {
        self.key.1
    }

    /// Hold the result while a request takes effect. None once the client has given the
    /// connection up: then none may.
    pub(super) fn turn(&self) -> Option<MutexGuard<'_, bool>> {
        Some(lock(&self.given_up)).filter(|given_up| !**given_up)
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        lock(&WORKERS).remove(&self.key);
    }
}

/// Wait for what these connections of a copy are changing, and let them change nothing
/// more. Those that have ended are not known any more.
pub(super) fn give_up(copy: u64, numbers: &[u64]) {
    for number in numbers {
        let worker = lock(&WORKERS).get(&(copy, *number)).cloned();
        if let Some(given_up) = worker {
            *lock(&given_up) = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    use std::time::Duration;

    #[test]
    fn a_given_up_worker_ends_its_change_and_makes_no_other() {
        let (slow, other) = (Worker::new(7, 1), Worker::new(7, 2));
        let same_number = Worker::new(8, 1);
        let changed = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let turn = slow.turn().unwrap();
            let waiting = scope.spawn(|| {
                give_up(7, &[3, 1]);
                assert!(changed.load(SeqCst), "did not wait");
            });
            std::thread::sleep(Duration::from_millis(50));
            assert!(!waiting.is_finished());
            changed.store(true, SeqCst);
            drop(turn);
        });
        assert!(slow.turn().is_none());
        // Neither others of the copy nor other copies are affected.
        assert!(other.turn().is_some() && same_number.turn().is_some());
    }
}
