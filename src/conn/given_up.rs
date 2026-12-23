//! Worker connections to a receiver that were given up. Whatever they were asked for
//! and did not answer is done again over other connections, but the receiver may still
//! have it, or be busy with it. So each of the others first names those that were given
//! up (`Request::GaveUp`), and the receiver changes nothing more for them.

use crate::proto::Request;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// The ones to one receiver, by the numbers it gave them.
#[derive(Debug, Default)]
pub(crate) struct GivenUp {
    numbers: Mutex<Vec<u64>>,
    count: AtomicUsize,
}

/// One connection's part in that.
#[derive(Default)]
pub(super) struct Membership {
    shared: Arc<GivenUp>,
    /// None for one whose work others cannot take over.
    number: Option<u64>,
    /// How many of them were named over this connection.
    named: usize,
}

impl Membership {
    pub(super) fn new(shared: &Arc<GivenUp>) -> Self {
        Self {
            shared: shared.clone(),
            ..Self::default()
        }
    }

    pub(super) fn set_number(&mut self, number: Option<u64>) {
        self.number = number;
    }

    /// Give this connection up, before others can take over its work.
    pub(super) fn give_up(&self) {
        let Some(number) = self.number else { return };
        let mut numbers = self.shared.numbers.lock().unwrap();
        if !numbers.contains(&number) {
            numbers.push(number);
            self.shared.count.store(numbers.len(), Ordering::Release);
        }
    }

    /// What the receiver must hear over this connection before its next request.
    pub(super) fn news(&mut self) -> Option<Request> {
        if self.shared.count.load(Ordering::Acquire) == self.named {
            return None;
        }
        let numbers = self.shared.numbers.lock().unwrap();
        let news = numbers[self.named..].to_vec();
        self.named = numbers.len();
        Some(Request::GaveUp(news))
    }
}
