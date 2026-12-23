//! Worker connections that the client has given up.
//!
//! When a connection breaks, the client does again, over others, what it has no
//! answer for. This process may not know of the break yet, and still have what
//! arrived before it. On slow storage a write can take longer than the others
//! take to finish the file. It would then put old bytes into the finished file,
//! or at least give it a wrong modification time. So before the client asks for
//! anything else, it names the connections it gave up (`Request::GaveUp`). The
//! server waits for the request that each is carrying out, and carries out no
//! other for them.

use crate::fsops::{FsOps, Stop};
use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

type Workers = BTreeMap<(u64, u64), Stop>;

/// By the copy they serve (`FsOps::stage_scope`) and their numbers.
static WORKERS: Mutex<Workers> = Mutex::new(Workers::new());

fn workers() -> MutexGuard<'static, Workers> {
    WORKERS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A worker connection while it is served. Drop it after its `FsOps`, whose end
/// can still remove a file.
pub(super) struct Worker {
    key: (u64, u64),
    stop: Stop,
}

impl Worker {
    pub(super) fn new(ops: &FsOps) -> Self {
        let (key, stop) = ((ops.stage_scope(), ops.stage_connection()), ops.stop());
        workers().insert(key, stop.clone());
        Self { key, stop }
    }

    /// What the client calls it.
    pub(super) fn number(&self) -> u64 {
        self.key.1
    }

    /// Hold the result while a request is carried out. None once the client has
    /// given the connection up: then none may be.
    pub(super) fn turn(&self) -> Option<MutexGuard<'_, ()>> {
        self.stop.turn()
    }

    /// Whether a request ended early because of that. It gets no answer.
    pub(super) fn cut_short(&self) -> bool {
        self.stop.cut_short()
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        workers().remove(&self.key);
    }
}

/// Wait for the requests that these connections of a copy are carrying out, and
/// let them carry out no other. Those that have ended are not known any more.
pub(super) fn give_up(copy: u64, numbers: &[u64]) {
    let served: Vec<_> = {
        let workers = workers();
        let served = numbers.iter().map(|number| workers.get(&(copy, *number)));
        served.flatten().cloned().collect()
    };
    // Say so first, or they could go on with one request after another.
    served.iter().for_each(Stop::set);
    #[cfg(debug_assertions)]
    let _ = crate::fsops::record_test_event(
        "SYQ_TEST_HANDED_WORKER_EVENTS",
        format_args!("gave up {numbers:?}"),
    );
    served.iter().for_each(Stop::wait);
}

/// Whether a connection was given up, while it is served.
#[cfg(test)]
pub(super) fn is_given_up(number: u64) -> bool {
    let workers = workers();
    let mut found = workers.iter().filter(|(key, _)| key.1 == number);
    found.any(|(_, stop)| stop.is_set())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn a_given_up_worker_ends_its_request_and_begins_no_other() {
        let serve = |copy| {
            let mut ops = FsOps::new();
            ops.set_stage_scope(copy);
            (Worker::new(&ops), ops)
        };
        let ((slow, ops), (other, _)) = (serve(7), serve(7));
        let number = slow.number();
        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let turn = slow.turn().unwrap();
            // Another copy cannot give it up.
            give_up(8, &[number]);
            let waiting = scope.spawn(|| {
                give_up(7, &[u64::MAX, number]);
                assert!(done.load(Ordering::SeqCst), "did not wait");
            });
            while !is_given_up(number) {
                std::thread::yield_now();
            }
            assert!(ops.stop().is_set() && !waiting.is_finished());
            done.store(true, Ordering::SeqCst);
            drop(turn);
            // It comes before the one that waits, and may still not go on.
            assert!(slow.turn().is_none());
        });
        assert!(other.turn().is_some());
    }
}
