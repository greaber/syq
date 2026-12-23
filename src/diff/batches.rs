//! A channel whose items are sent on in batches. How many of them may wait does
//! not depend on how full those are.
use anyhow::{ensure, Result};
use std::sync::{mpsc, Arc, Condvar, Mutex};

/// The most items in a batch.
const BATCH: usize = 256;

#[derive(Default)]
struct Waiting {
    items: Mutex<(usize, bool)>,
    changed: Condvar,
}

/// A channel with room for so many items.
pub(super) fn channel<T>(room: usize) -> (Sender<T>, Receiver<T>) {
    let (send, receive) = mpsc::channel();
    let waiting = Arc::<Waiting>::default();
    let sender = Sender {
        send,
        batch: Vec::new(),
        room,
        waiting: waiting.clone(),
    };
    let receiver = Receiver {
        receive,
        batch: Vec::new().into_iter(),
        taken: 0,
        waiting,
    };
    (sender, receiver)
}

pub(super) struct Sender<T> {
    send: mpsc::Sender<Vec<T>>,
    batch: Vec<T>,
    room: usize,
    waiting: Arc<Waiting>,
}

impl<T> Sender<T> {
    /// Returns whether the batch is full, and to be flushed.
    pub(super) fn push(&mut self, item: T) -> bool {
        self.batch.push(item);
        self.batch.len() >= BATCH
    }
    /// Send on what was pushed, once there is room.
    pub(super) fn flush(&mut self) -> Result<()> {
        self.send(true).map(drop)
    }
    /// Send on what was pushed if there is room, and return whether there was.
    pub(super) fn try_flush(&mut self) -> Result<bool> {
        self.send(false)
    }
    fn send(&mut self, wait: bool) -> Result<bool> {
        if self.batch.is_empty() {
            return Ok(true);
        }
        let mut items = self.waiting.items.lock().unwrap();
        while !items.1 && items.0 > 0 && items.0 + self.batch.len() > self.room {
            if !wait {
                return Ok(false);
            }
            items = self.waiting.changed.wait(items).unwrap();
        }
        ensure!(!items.1, "comparison ended");
        items.0 += self.batch.len();
        drop(items);
        let _ = self.send.send(std::mem::take(&mut self.batch));
        Ok(true)
    }
}

pub(super) struct Receiver<T> {
    receive: mpsc::Receiver<Vec<T>>,
    batch: std::vec::IntoIter<T>,
    /// The items of that batch, which make room once it is done with.
    taken: usize,
    waiting: Arc<Waiting>,
}

impl<T> Iterator for Receiver<T> {
    type Item = T;
    fn next(&mut self) -> Option<T> {
        loop {
            if let Some(item) = self.batch.next() {
                return Some(item);
            }
            self.waiting.items.lock().unwrap().0 -= std::mem::take(&mut self.taken);
            self.waiting.changed.notify_one();
            let batch = self.receive.recv().ok()?;
            self.taken = batch.len();
            self.batch = batch.into_iter();
        }
    }
}

impl<T> Drop for Receiver<T> {
    fn drop(&mut self) {
        self.waiting.items.lock().unwrap().1 = true;
        self.waiting.changed.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_batches_leave_as_much_room_as_full_ones() {
        let (mut send, mut receive) = channel(1000);
        for item in 0..1000 {
            send.push(item);
            send.flush().unwrap();
        }
        std::thread::scope(|scope| {
            send.push(1000);
            assert!(!send.try_flush().unwrap());
            let more = scope.spawn(move || send.flush().unwrap());
            std::thread::sleep(std::time::Duration::from_millis(50));
            assert!(!more.is_finished(), "there was no room");
            assert!(receive.by_ref().eq(0..=1000));
        });
        let (mut send, receive) = channel(1);
        send.push(1);
        send.flush().unwrap();
        std::thread::scope(|scope| {
            let more = scope.spawn(move || {
                send.push(2);
                send.flush()
            });
            // Whoever waits for room hears that nobody will make any.
            drop(receive);
            assert!(more.join().unwrap().is_err());
        });
    }
}
