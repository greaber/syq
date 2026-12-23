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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

#[derive(Default)]
struct State {
    given_up: AtomicBool,
    /// Locked while a request takes effect.
    changing: Mutex<()>,
}

/// By the copy they serve (`FsOps::stage_scope`) and their numbers.
static WORKERS: Mutex<BTreeMap<(u64, u64), Arc<State>>> = Mutex::new(BTreeMap::new());

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A worker connection while it is served.
pub(super) struct Worker {
    key: (u64, u64),
    state: Arc<State>,
}

impl Worker {
    pub(super) fn new(copy: u64, number: u64) -> Self {
        let (key, state) = ((copy, number), Arc::<State>::default());
        lock(&WORKERS).insert(key, state.clone());
        Self { key, state }
    }

    /// What the client calls it.
    pub(super) fn number(&self) -> u64 {
        self.key.1
    }

    /// Hold the result while a request takes effect. None once the client has given the
    /// connection up: then none may.
    pub(super) fn turn(&self) -> Option<MutexGuard<'_, ()>> {
        let turn = lock(&self.state.changing);
        (!self.state.given_up.load(Ordering::SeqCst)).then_some(turn)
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
        if let Some(state) = worker {
            // Say so first, or it could go on with one request after another.
            state.given_up.store(true, Ordering::SeqCst);
            drop(lock(&state.changing));
        }
    }
}

/// Whether a connection was given up, while it is served.
#[cfg(test)]
pub(super) fn is_given_up(number: u64) -> bool {
    let given_up = |state: &State| state.given_up.load(Ordering::SeqCst);
    let workers = lock(&WORKERS);
    let mut found = workers.iter().filter(|(key, _)| key.1 == number);
    found.any(|(_, state)| given_up(state))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_given_up_worker_ends_its_change_and_makes_no_other() {
        let (slow, other) = (Worker::new(7, 1001), Worker::new(7, 1002));
        let other_copy = Worker::new(8, 1001);
        let changed = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let turn = slow.turn().unwrap();
            let waiting = scope.spawn(|| {
                give_up(7, &[1003, 1001]);
                assert!(changed.load(Ordering::SeqCst), "did not wait");
            });
            while !is_given_up(slow.number()) {
                std::thread::yield_now();
            }
            assert!(!waiting.is_finished());
            changed.store(true, Ordering::SeqCst);
            drop(turn);
            // It comes before the one that waits, and may still not go on.
            assert!(slow.turn().is_none());
        });
        // Neither others of the copy nor other copies are affected.
        assert!(other.turn().is_some() && other_copy.turn().is_some());
    }
}
