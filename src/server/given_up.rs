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
//!
//! A client can begin to use a connection before the server has answered its Hello,
//! and give it up then. Its first requests can still be on their way here. So the
//! client numbers its connections itself, and one that it has given up is refused if
//! it arrives later.

use crate::fsops::{FsOps, Stop};
use anyhow::{bail, ensure, Result};
use std::collections::btree_map::{BTreeMap, Entry};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// A copy's connections by the numbers that the client gave them. None for those
/// that it gave up while they were not served, whether not yet or not any more.
type Connections = BTreeMap<u64, Option<Stop>>;

/// By the copy they serve (`FsOps::stage_scope`).
static COPIES: Mutex<BTreeMap<u64, Connections>> = Mutex::new(BTreeMap::new());

/// Far more than a copy gives up. Another client must not fill the memory.
const MOST: usize = 1 << 16;

fn copies() -> MutexGuard<'static, BTreeMap<u64, Connections>> {
    COPIES.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A worker connection while it is served. Drop it after its `FsOps`, whose end
/// can still remove a file.
pub(super) struct Worker {
    copy: u64,
    number: u64,
    stop: Stop,
}

impl Worker {
    /// The one that the client calls `number`. Fails if it has given that up.
    pub(super) fn new(ops: &FsOps, number: u64) -> Result<Self> {
        let (copy, stop) = (ops.stage_scope(), ops.stop());
        match copies().entry(copy).or_default().entry(number) {
            Entry::Vacant(entry) => entry.insert(Some(stop.clone())),
            Entry::Occupied(entry) if entry.get().is_none() => {
                bail!("the client gave this connection up before it was served")
            }
            Entry::Occupied(_) => bail!("another connection has the number {number}"),
        };
        Ok(Self { copy, number, stop })
    }

    /// Hold the result while a request is carried out. None once the client has
    /// given the connection up: then none may be.
    pub(super) fn turn(&self) -> Option<MutexGuard<'_, ()>> {
        self.stop.turn()
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        if let Some(connections) = copies().get_mut(&self.copy) {
            connections.remove(&self.number);
        }
    }
}

/// Wait for the requests that these connections of a copy are carrying out, and
/// let them carry out no other. Those that are not served will not be.
pub(super) fn give_up(copy: u64, numbers: &[u64]) -> Result<()> {
    let served = {
        let mut copies = copies();
        let connections = copies.entry(copy).or_default();
        ensure!(
            connections.len() + numbers.len() <= MOST,
            "the client gave up too many connections"
        );
        let mut served = Vec::new();
        for number in numbers {
            served.extend(connections.entry(*number).or_default().clone());
        }
        served
    };
    // Say so first, or they could go on with one request after another.
    served.iter().for_each(Stop::set);
    #[cfg(debug_assertions)]
    let _ = crate::fsops::record_test_event(
        "SYQ_TEST_HANDED_WORKER_EVENTS",
        format_args!("gave up {numbers:?}"),
    );
    served.iter().for_each(Stop::wait);
    Ok(())
}

/// A copy is over, and no connection of it can arrive any more.
pub(crate) fn forget(copy: u64) {
    copies().remove(&copy);
}

/// Whether a connection was given up, while it is served.
#[cfg(test)]
pub(super) fn is_given_up(number: u64) -> bool {
    let copies = copies();
    let mut found = copies
        .values()
        .filter_map(|copy| copy.get(&number)?.as_ref());
    found.any(Stop::is_set)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn serve(copy: u64, number: u64) -> Result<(Worker, FsOps)> {
        let mut ops = FsOps::new();
        ops.set_stage_scope(copy);
        Ok((Worker::new(&ops, number)?, ops))
    }

    #[test]
    fn a_given_up_worker_ends_its_request_and_begins_no_other() {
        let ((slow, ops), (other, _)) = (serve(7, 1).unwrap(), serve(7, 2).unwrap());
        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let turn = slow.turn().unwrap();
            // Another copy cannot give it up.
            give_up(8, &[1]).unwrap();
            let waiting = scope.spawn(|| {
                give_up(7, &[u64::MAX, 1]).unwrap();
                assert!(done.load(Ordering::SeqCst), "did not wait");
            });
            while !is_given_up(1) {
                std::thread::yield_now();
            }
            assert!(ops.stop().is_set() && !waiting.is_finished());
            done.store(true, Ordering::SeqCst);
            drop(turn);
            // It comes before the one that waits, and may still not go on.
            assert!(slow.turn().is_none());
        });
        assert!(other.turn().is_some());
        [7, 8].into_iter().for_each(forget);
    }

    #[test]
    fn a_connection_that_was_given_up_is_not_served_later() {
        give_up(9, &[1, 3]).unwrap();
        for number in [1, 3] {
            assert!(serve(9, number).is_err());
        }
        // Another connection, and another copy, have to do with neither.
        let two = serve(9, 2).unwrap();
        serve(10, 1).unwrap();
        // Each has its own number.
        assert!(serve(9, 2).is_err());
        assert!(two.0.turn().is_some());
        drop(two);
        // It may come late to be told as well.
        give_up(9, &[2]).unwrap();
        assert!(serve(9, 2).is_err());
        forget(9);
        serve(9, 1).unwrap();
        [9, 10].into_iter().for_each(forget);
    }

    #[test]
    fn a_client_cannot_have_any_number_of_them_remembered() {
        let numbers: Vec<_> = (0..MOST as u64).collect();
        give_up(11, &numbers).unwrap();
        assert!(give_up(11, &[u64::MAX]).is_err());
        forget(11);
        assert!(give_up(11, &[&numbers[..], &[u64::MAX]].concat()).is_err());
        assert!(copies()[&11].is_empty());
        forget(11);
    }
}
