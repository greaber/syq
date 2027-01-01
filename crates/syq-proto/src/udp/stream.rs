//! A connection's stream as a blocking reader and writer.

use super::buffer::Segment;
use super::connection::Counters;
use super::reactor::Moved;
use super::socket::Waker;
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Instant;

/// Writes are passed on in pieces of about this size.
const PIECE: usize = 64 << 10;

/// What a connection's network side reports.
#[derive(Clone, Copy, Debug, Default)]
pub struct Report {
    pub counters: Counters,
    /// The round trip now and the shortest one, in nanoseconds. Zero while
    /// this end has not measured any.
    pub round_trip: u64,
    pub shortest_round_trip: u64,
    /// Bytes per second all connections to this peer send together.
    pub rate: u64,
}

pub(super) struct State {
    /// Written, and not yet with the reactor.
    pub(super) outgoing: VecDeque<Vec<u8>>,
    /// The writer is done.
    pub(super) finished: bool,
    /// It leaves some of the path to others.
    pub(super) sends_once: bool,
    /// Bytes written that have not been sent even once, and how many are
    /// enough to keep the network busy.
    pub(super) unsent: usize,
    pub(super) enough: usize,
    pub(super) incoming: VecDeque<Segment>,
    /// Storage of what was read, for the reactor to use again.
    pub(super) spare: Vec<Vec<u8>>,
    /// Nothing follows `incoming`.
    pub(super) ended: bool,
    /// How far the reader has read, and how far the reactor knows it has.
    pub(super) read: u64,
    pub(super) reported: u64,
    pub(super) reader_gone: bool,
    /// Both ends are done, and the other one has everything written.
    #[cfg(test)]
    pub(super) confirmed: bool,
    /// The connection is to end with what is still on its way.
    pub(super) aborted: bool,
    /// Reads that still wait then fail.
    deadline: Option<Instant>,
    pub(super) failed: Option<(io::ErrorKind, &'static str)>,
    /// The reactor will look at this connection anyway.
    pub(super) listed: bool,
    pub(super) report: Report,
    pub(super) held_back: bool,
    pub(super) acknowledged: u64,
}

pub(super) struct Shared {
    pub(super) id: u32,
    peer: SocketAddr,
    /// How much its writer is going to send, if that is known from the start.
    pub(super) expected: u64,
    pub(super) state: Mutex<State>,
    pub(super) readable: Condvar,
    pub(super) writable: Condvar,
    /// The mailbox of the reactor that has this connection.
    mailbox: Mutex<Arc<Mailbox>>,
}

impl Shared {
    pub(super) fn new(id: u32, peer: SocketAddr, mailbox: Arc<Mailbox>) -> Arc<Self> {
        Self::expecting(0, id, peer, mailbox)
    }

    pub(super) fn expecting(
        expected: u64,
        id: u32,
        peer: SocketAddr,
        mailbox: Arc<Mailbox>,
    ) -> Arc<Self> {
        Arc::new(Self {
            id,
            peer,
            expected,
            state: Mutex::new(State {
                outgoing: VecDeque::new(),
                finished: false,
                sends_once: false,
                unsent: 0,
                enough: 4 * PIECE,
                incoming: VecDeque::new(),
                spare: Vec::new(),
                ended: false,
                read: 0,
                reported: 0,
                reader_gone: false,
                #[cfg(test)]
                confirmed: false,
                aborted: false,
                deadline: None,
                failed: None,
                listed: false,
                report: Report::default(),
                held_back: false,
                acknowledged: 0,
            }),
            readable: Condvar::new(),
            writable: Condvar::new(),
            mailbox: Mutex::new(mailbox),
        })
    }

    /// Another reactor takes over. It has to look at the connection once
    /// after this, since the last notice may still have gone to the old one.
    pub(super) fn move_to(&self, mailbox: Arc<Mailbox>) {
        *self.mailbox.lock().unwrap() = mailbox;
    }

    pub(super) fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// Have the reactor look at this connection.
    fn notify(&self, mut state: MutexGuard<'_, State>) {
        let listed = std::mem::replace(&mut state.listed, true);
        drop(state);
        if !listed {
            let mailbox = self.mailbox.lock().unwrap().clone();
            mailbox.post(Message::Changed(self.id));
        }
    }

    pub(super) fn fail(&self, kind: io::ErrorKind, reason: &'static str) {
        self.state().failed.get_or_insert((kind, reason));
        self.readable.notify_all();
        self.writable.notify_all();
    }
}

pub(super) enum Message {
    /// Start the connection of a new client stream.
    Open(Arc<Shared>, std::net::UdpSocket),
    /// Something was written, read or closed on this connection.
    Changed(u32),
    /// Take over a connection from another reactor.
    Adopt(Box<Moved>),
    /// The answer to whether to give up on a silent server.
    GiveUp(bool),
}

impl Message {
    /// Nobody will look after this message's connection.
    fn fail(self) {
        let shared = match self {
            Self::Open(shared, _) => shared,
            Self::Adopt(moved) => moved.into_shared(),
            // Its reactor already told it.
            Self::Changed(_) | Self::GiveUp(_) => return,
        };
        shared.fail(io::ErrorKind::ConnectionReset, CLOSED);
    }
}

pub(super) const CLOSED: &str = "the connection was closed";

/// How other threads reach the reactor.
pub(super) struct Mailbox {
    /// `None` once the reactor is gone.
    messages: Mutex<Option<Vec<Message>>>,
    waker: Waker,
    /// The reactor waits, or is about to, and has to be woken.
    waiting: AtomicBool,
    pub(super) stopped: AtomicBool,
}

impl Mailbox {
    pub(super) fn new() -> io::Result<Arc<Self>> {
        Ok(Arc::new(Self {
            messages: Mutex::new(Some(Vec::new())),
            waker: Waker::new()?,
            waiting: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
        }))
    }

    pub(super) fn post(&self, message: Message) {
        match &mut *self.messages.lock().unwrap() {
            Some(messages) => messages.push(message),
            None => return message.fail(),
        }
        self.rouse();
    }

    /// The reactor is gone, so nobody will read another message.
    pub(super) fn close(&self) {
        let left = self.messages.lock().unwrap().take();
        left.into_iter().flatten().for_each(Message::fail);
    }

    pub(super) fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.rouse();
    }

    fn rouse(&self) {
        if self.waiting.swap(false, Ordering::SeqCst) {
            self.waker.wake();
        }
    }

    pub(super) fn take(&self) -> Vec<Message> {
        let mut messages = self.messages.lock().unwrap();
        messages.as_mut().map(std::mem::take).unwrap_or_default()
    }

    /// Call `wait` with the descriptor to watch, and whether it may take its
    /// time because nothing is left to do. It returns whether the descriptor
    /// was ready.
    pub(super) fn wait(&self, wait: impl FnOnce(libc::pollfd, bool) -> bool) {
        self.waiting.store(true, Ordering::SeqCst);
        let messages = self.messages.lock().unwrap();
        let empty = messages.as_ref().is_none_or(Vec::is_empty);
        drop(messages);
        let idle = empty && !self.stopped.load(Ordering::SeqCst);
        if !idle {
            // Without a wait there is nobody to rouse.
            self.waiting.store(false, Ordering::SeqCst);
        }
        // Whoever cleared `waiting` may be slow to wake this thread, so that
        // the wake-up arrives at some later wait.
        if wait(self.waker.watched(), idle) {
            self.waker.clear();
        }
        self.waiting.store(false, Ordering::SeqCst);
    }
}

/// One connection. Clones refer to the same one.
#[derive(Clone)]
pub struct Stream(pub(super) Arc<Shared>);

impl Stream {
    /// The stream's two halves. The connection ends once both are gone and
    /// what was written has arrived.
    pub fn split(self) -> (Reader, Writer) {
        (
            Reader {
                shared: self.0.clone(),
            },
            Writer {
                shared: self.0,
                buffer: Vec::new(),
            },
        )
    }

    /// End both directions, as `TcpStream::shutdown` does: what was written
    /// and flushed is still delivered, and readers find the end of the stream.
    pub fn shutdown(&self) {
        let mut state = self.0.state();
        state.finished = true;
        state.ended = true;
        self.0.readable.notify_all();
        self.0.writable.notify_all();
        self.0.notify(state);
    }

    /// End the connection now. What is still on its way is lost, and reads and
    /// writes fail at both ends.
    pub fn abort(&self) {
        let mut state = self.0.state();
        state.aborted = true;
        self.0.notify(state);
    }

    /// Send data again only once it seems to be lost, and not as soon as the writer has nothing
    /// to send. This is for writers that send less than they could on purpose.
    pub fn send_once(&self) {
        let mut state = self.0.state();
        state.sends_once = true;
        self.0.notify(state);
    }

    /// Have reads that still wait at `deadline` fail, or wait for any time.
    pub fn set_read_deadline(&self, deadline: Option<Instant>) {
        self.0.state().deadline = deadline;
        self.0.readable.notify_all();
    }

    /// Where the peer was when the connection was opened.
    pub fn peer(&self) -> SocketAddr {
        self.0.peer
    }

    /// Whether the peer has closed the connection or cannot be reached.
    pub fn is_closed(&self) -> bool {
        let state = self.0.state();
        state.ended || state.failed.is_some()
    }

    // Internal to syq's explicit data links. Sample the file direction
    // alone. The bidirectional totals in Report also include peer requests.
    #[doc(hidden)]
    pub fn take_link_sample(&self) -> (bool, u64) {
        let mut state = self.0.state();
        (std::mem::take(&mut state.held_back), state.acknowledged)
    }

    pub fn report(&self) -> Report {
        self.0.state().report
    }
}

pub struct Reader {
    shared: Arc<Shared>,
}

impl Read for Reader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let mut state = self.shared.state();
        while state.incoming.is_empty() {
            if state.ended {
                return Ok(0);
            }
            if let Some((kind, reason)) = state.failed {
                return Err(io::Error::new(kind, reason));
            }
            state = match state.deadline {
                None => self.shared.readable.wait(state).unwrap(),
                Some(deadline) => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    self.shared.readable.wait_timeout(state, left).unwrap().0
                }
            };
        }
        let mut taken = 0;
        while let Some(segment) = state.incoming.front_mut() {
            let bytes = segment.bytes();
            let count = bytes.len().min(buffer.len() - taken);
            buffer[taken..taken + count].copy_from_slice(&bytes[..count]);
            taken += count;
            if count < bytes.len() {
                segment.advance(count);
                break;
            }
            let read = state.incoming.pop_front();
            let block = read.and_then(Segment::into_block);
            state.spare.extend(block);
        }
        state.read += taken as u64;
        // The sender only needs to hear of room now and then.
        if state.read - state.reported >= PIECE as u64 {
            self.shared.notify(state);
        }
        Ok(taken)
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        let mut state = self.shared.state();
        state.reader_gone = true;
        state.incoming.clear();
        self.shared.notify(state);
    }
}

/// Collects small writes until `flush`.
pub struct Writer {
    shared: Arc<Shared>,
    buffer: Vec<u8>,
}

impl Writer {
    /// Pass on a piece if there is room for it. How much there is can change at any time.
    #[cfg(test)]
    pub(super) fn pass_on_if_there_is_room(&self) {
        let mut state = self.shared.state();
        assert!(state.failed.is_none());
        if state.unsent < state.enough {
            state.unsent += PIECE;
            state.outgoing.push_back(vec![1; PIECE]);
            self.shared.notify(state);
        }
    }

    fn pass_on(&mut self) -> io::Result<()> {
        if self.buffer.is_empty() {
            return Ok(());
        }
        let mut state = self.shared.state();
        loop {
            if let Some((kind, reason)) = state.failed {
                return Err(io::Error::new(kind, reason));
            }
            if state.finished {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            if state.unsent < state.enough {
                break;
            }
            state = self.shared.writable.wait(state).unwrap();
        }
        state.unsent += self.buffer.len();
        state.outgoing.push_back(std::mem::take(&mut self.buffer));
        self.shared.notify(state);
        Ok(())
    }
}

impl Write for Writer {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buffer.len() >= PIECE {
            self.pass_on()?;
        }
        if self.buffer.capacity() == 0 {
            self.buffer.reserve_exact(data.len().clamp(1024, PIECE));
        }
        let count = data.len().min(PIECE - self.buffer.len());
        self.buffer.extend_from_slice(&data[..count]);
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.pass_on()
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        let mut state = self.shared.state();
        // This little fits in any case. Waiting for room would depend on the
        // other end reading.
        if !self.buffer.is_empty() && !state.finished {
            state.unsent += self.buffer.len();
            state.outgoing.push_back(std::mem::take(&mut self.buffer));
        }
        state.finished = true;
        self.shared.notify(state);
    }
}

#[cfg(test)]
mod tests {
    use super::super::socket;
    use super::*;

    #[test]
    fn a_late_wake_up_ends_one_wait_only() {
        let mailbox = Mailbox::new().unwrap();
        let is_woken = || {
            let mut woken = false;
            mailbox.wait(|waker, idle| {
                assert!(idle);
                let mut watched = [waker];
                socket::wait(&mut watched, 30 * super::super::MILLISECOND);
                woken = watched[0].revents != 0;
                woken
            });
            woken
        };
        // Whoever meant to end an earlier wait only gets to it now.
        mailbox.waker.wake();
        assert!(is_woken());
        assert!(!is_woken());
    }
}
