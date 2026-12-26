//! Worker connections to a receiver that were given up. What they were asked for
//! and did not answer is done again over others, but the receiver may still have
//! it, or be busy with it. So each of the others first names those that were
//! given up (`Request::GaveUp`), and the receiver changes nothing more for them.

use crate::proto::Request;
use std::io::Read;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};

/// The number of the next connection that can be given up.
pub(super) fn next_number() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// The ones to one receiver, by their numbers.
#[derive(Debug, Default)]
pub(crate) struct GivenUp {
    numbers: Mutex<Vec<u64>>,
    count: AtomicUsize,
    /// Held while the copy's control connection to that server is open.
    control: Mutex<Weak<()>>,
}

impl GivenUp {
    /// Whether there was a control connection to that server, and it has ended.
    pub(super) fn has_lost_control(&self) -> bool {
        let control = self.control.lock().unwrap();
        control.strong_count() == 0 && !control.ptr_eq(&Weak::new())
    }

    /// `input` of the control connection. Its reader drops it as that ends.
    pub(super) fn control_input(&self, input: impl Read + Send + 'static) -> Box<dyn Read + Send> {
        let open = Arc::new(());
        *self.control.lock().unwrap() = Arc::downgrade(&open);
        Box::new(ControlInput(input, open))
    }
}

struct ControlInput<R>(R, #[allow(dead_code)] Arc<()>);

impl<R: Read> Read for ControlInput<R> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(bytes)
    }
}

/// A connection to a receiver whose work others can take over.
#[derive(Clone)]
pub(crate) struct Replaced {
    given_up: Arc<GivenUp>,
    number: u64,
}

impl Replaced {
    fn give_up(&self) {
        let mut numbers = self.given_up.numbers.lock().unwrap();
        if !numbers.contains(&self.number) {
            numbers.push(self.number);
            self.given_up.count.store(numbers.len(), Ordering::Release);
        }
    }
}

/// One connection's part in that.
#[derive(Default)]
pub(super) struct Membership {
    pub(super) retire_udp: bool,
    given_up: Arc<GivenUp>,
    /// How many of them were named over this connection.
    named: usize,
    /// This connection, if it goes to a receiver and is not the control.
    itself: Option<Replaced>,
    /// The one to the receiver that is of no use without this one.
    partner: Option<Replaced>,
    /// This is the connection that the copy started with, so nothing replaces it.
    is_control: bool,
}

impl Membership {
    pub(super) fn new(given_up: &Arc<GivenUp>) -> Self {
        Self {
            given_up: given_up.clone(),
            ..Self::default()
        }
    }

    pub(super) fn set_number(&mut self, number: Option<u64>) {
        let given_up = &self.given_up;
        self.itself = number.map(|number| Replaced {
            given_up: given_up.clone(),
            number,
        });
    }

    pub(super) fn set_control(&mut self) {
        self.is_control = true;
    }

    pub(super) fn is_control(&self) -> bool {
        self.is_control
    }

    pub(super) fn number(&self) -> Option<u64> {
        self.itself.as_ref().map(|itself| itself.number)
    }

    pub(super) fn itself(&self) -> Option<Replaced> {
        self.itself.clone()
    }

    pub(super) fn set_partner(&mut self, partner: Option<Replaced>) {
        self.partner = partner;
    }

    /// Whether the control connection to that server is open, and so the
    /// helper there that it started.
    pub(super) fn control_is_open(&self) -> bool {
        self.given_up.control.lock().unwrap().strong_count() > 0
    }

    /// This connection failed. Say so before anybody can take over its work.
    pub(super) fn failed(&self) {
        let both = self.itself.iter().chain(&self.partner);
        both.for_each(Replaced::give_up);
    }

    /// Whether this copy gave the connection up, so that the receiver ends it.
    pub(super) fn is_given_up(&self) -> bool {
        self.itself.as_ref().is_some_and(|itself| {
            let numbers = itself.given_up.numbers.lock().unwrap();
            numbers.contains(&itself.number)
        })
    }

    /// What the receiver must hear over this connection before its next request.
    pub(super) fn news(&mut self) -> Option<Request> {
        if self.given_up.count.load(Ordering::Acquire) == self.named {
            return None;
        }
        let numbers = self.given_up.numbers.lock().unwrap();
        let news = numbers[self.named..].to_vec();
        self.named = numbers.len();
        Some(Request::GaveUp(news))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_connection_can_be_given_up_with_its_partner() {
        let given_up = Arc::new(GivenUp::default());
        let member = |number| {
            let mut member = Membership::new(&given_up);
            member.set_number(number);
            member
        };
        let (mut source, receiver, other) = (member(None), member(Some(1)), member(Some(2)));
        source.set_partner(receiver.itself());
        assert!(!receiver.is_given_up());
        source.failed();
        assert!(receiver.is_given_up());
        assert!(!source.is_given_up() && !other.is_given_up());
    }
}
