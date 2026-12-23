//! The thread that moves packets for all of one end's connections.

use super::connection::{Broken, Connection};
use super::engine::{Engine, Received};
use super::packet::Side;
use super::socket::{self, now, Receiver, Sender};
use super::stream::{Mailbox, Message, Report, Shared, Stream, CLOSED};
use super::{Time, MILLISECOND, SECOND};
use socket2::SockAddr;
use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::atomic::Ordering;
use std::sync::Arc;

/// How long a closed connection waits for word of what was written.
const LINGER: Time = 5 * SECOND;
/// How long, at least, a finished one still answers the other end, which may
/// have missed the last answer.
const AFTERLIFE: Time = SECOND;
/// How often to check whether to stop when nothing else happens.
const CHECK: Time = 50 * MILLISECOND;

/// A reactor asks for help when it had less than one part in `SPARE_TIME` of
/// the last `WATCH_TIME` left.
const SPARE_TIME: Time = 8;
const WATCH_TIME: Time = 100 * MILLISECOND;

/// Ask for help however much time is left.
#[cfg(test)]
pub(super) static EAGER: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The server's part: where new connections arrive and what to do with them.
pub(super) struct Accepting {
    pub(super) listeners: Vec<UdpSocket>,
    /// Takes a new connection, or returns false when there are too many.
    pub(super) accept: Box<dyn FnMut(Stream) -> bool + Send>,
    pub(super) stopped: Box<dyn Fn() -> bool + Send>,
}

struct Entry {
    shared: Arc<Shared>,
    /// Its own socket. Without one it shares the listener it arrived at.
    socket: Option<UdpSocket>,
    listener: usize,
    peer: Option<SocketAddr>,
    /// When this end was done with it, and when both were.
    closed_at: Option<Time>,
    finished_at: Option<Time>,
    /// Something arrived that the reader does not know of.
    touched: bool,
}

/// A connection on its way from one reactor to another.
pub(super) struct Moved {
    connection: Connection,
    entry: Entry,
}

impl Moved {
    pub(super) fn into_shared(self) -> Arc<Shared> {
        self.entry.shared
    }
}

pub(super) struct Reactor {
    engine: Engine,
    mailbox: Arc<Mailbox>,
    /// Reactors this one started, which share its engine's path.
    helpers: Vec<Arc<Mailbox>>,
    entries: Vec<Option<Entry>>,
    slots: HashMap<u32, usize>,
    accepting: Option<Accepting>,
    sender: Sender,
    receiver: Receiver,
    /// Packets the socket had no room for: whose they are, and from where.
    unsent: Option<(usize, usize)>,
    packets: Vec<u8>,
    /// Packets that arrived since `counted_at`, and how many a millisecond
    /// brought before that.
    arrived: u32,
    counted_at: Time,
    busy: u32,
    /// How much of the time since then this thread spent waiting.
    watched_from: Time,
    waited: Time,
}

impl Reactor {
    pub(super) fn new(engine: Engine, mailbox: Arc<Mailbox>, accepting: Option<Accepting>) -> Self {
        Self {
            engine,
            mailbox,
            helpers: Vec::new(),
            entries: Vec::new(),
            slots: HashMap::new(),
            accepting,
            sender: Sender::new(),
            receiver: Receiver::new(),
            unsent: None,
            packets: Vec::new(),
            arrived: 0,
            counted_at: 0,
            busy: 0,
            watched_from: 0,
            waited: 0,
        }
    }

    pub(super) fn run(mut self) {
        let mut watched = Vec::new();
        while !self.stopped() {
            self.read_messages();
            self.receive(&watched);
            self.send();
            self.drop_failed();
            self.seek_help();
            let slots = self.watch(&mut watched);
            let limit = self.limit();
            let ready = now();
            self.let_packets_collect(limit);
            let sockets = &mut watched;
            // Look at the sockets even when writers keep this thread busy.
            self.mailbox.wait(|waker, idle| {
                sockets.push(waker);
                socket::wait(sockets, if idle { limit } else { 0 });
                sockets.pop();
            });
            debug_assert_eq!(slots, watched.len());
            self.waited += now() - ready;
        }
        self.reset_all();
    }

    /// When this thread is busy nearly all the time, have another one take
    /// over half of its connections. Few paths are that fast.
    fn seek_help(&mut self) {
        let now = now();
        if now < self.watched_from + WATCH_TIME {
            return;
        }
        let time = now - self.watched_from;
        let waited = std::mem::take(&mut self.waited);
        let first = std::mem::replace(&mut self.watched_from, now) == 0;
        let busy = waited <= time / SPARE_TIME;
        #[cfg(test)]
        let busy = busy || EAGER.load(Ordering::SeqCst);
        if first || !busy {
            return;
        }
        // A connection without a socket of its own depends on the listener.
        let movable: Vec<usize> = (0..self.entries.len())
            .filter(|slot| self.unsent.is_none_or(|(unsent, _)| unsent != *slot))
            .filter(|slot| {
                let entry = self.entries[*slot].as_ref();
                entry.is_some_and(|entry| entry.socket.is_some())
            })
            .collect();
        if movable.len() < 2 {
            return;
        }
        let cores = std::thread::available_parallelism().map_or(1, usize::from);
        let Some(engine) = self.engine.another(cores / 2) else {
            return;
        };
        let Ok(helper) = spawn(engine, None) else {
            return;
        };
        for slot in movable.into_iter().step_by(2) {
            let entry = self.entries[slot].take().expect("listed as movable");
            self.slots.remove(&entry.shared.id);
            entry.shared.move_to(helper.clone());
            let connection = self.engine.release(slot);
            helper.post(Message::Adopt(Box::new(Moved { connection, entry })));
        }
        self.helpers.push(helper);
    }

    fn stopped(&self) -> bool {
        self.mailbox.stopped.load(Ordering::SeqCst)
            || self
                .accepting
                .as_ref()
                .is_some_and(|accepting| (accepting.stopped)())
    }

    // Other threads.

    fn read_messages(&mut self) {
        let now = now();
        for message in self.mailbox.take() {
            match message {
                Message::Open(shared, socket) => {
                    let slot = self.engine.open(now, shared.id);
                    self.enter(slot, shared, Some(socket), 0, None);
                }
                Message::Changed(id) => {
                    if let Some(&slot) = self.slots.get(&id) {
                        self.exchange(now, slot);
                    }
                }
                Message::Adopt(moved) => {
                    let Moved { connection, entry } = *moved;
                    let slot = self.engine.adopt(connection);
                    self.settle_in(slot, entry);
                    self.exchange(now, slot);
                }
            }
        }
    }

    fn enter(
        &mut self,
        slot: usize,
        shared: Arc<Shared>,
        socket: Option<UdpSocket>,
        listener: usize,
        peer: Option<SocketAddr>,
    ) {
        let entry = Entry {
            shared,
            socket,
            listener,
            peer,
            closed_at: None,
            finished_at: None,
            touched: false,
        };
        self.settle_in(slot, entry);
    }

    fn settle_in(&mut self, slot: usize, entry: Entry) {
        if self.entries.len() <= slot {
            self.entries.resize_with(slot + 1, || None);
        }
        self.slots.insert(entry.shared.id, slot);
        self.entries[slot] = Some(entry);
    }

    /// Exchange data and news between a connection and its stream.
    fn exchange(&mut self, now: Time, slot: usize) {
        let Some(entry) = &mut self.entries[slot] else {
            return;
        };
        entry.touched = false;
        let connection = self.engine.connection(slot);
        let mut state = entry.shared.state();
        state.listed = false;
        for chunk in state.outgoing.drain(..) {
            connection.write(chunk);
        }
        if state.finished {
            connection.finish();
        }
        connection.recycle(state.spare.drain(..));
        let mut arrived = false;
        if connection.delivery().is_some_and(|at| at <= now) {
            while let Some(segment) = connection.take() {
                arrived = true;
                if !state.reader_gone {
                    state.incoming.push_back(segment);
                }
            }
        }
        if state.reader_gone {
            // What it left unread must not hold up the sender.
            state.read = connection.taken();
        }
        if state.read > state.reported {
            state.reported = state.read;
            connection.read_to(now, state.read);
        }
        if connection.input_ended() && !state.ended {
            state.ended = true;
            arrived = true;
        }
        if arrived {
            entry.shared.readable.notify_all();
        }
        if state.finished && state.reader_gone && entry.closed_at.is_none() {
            entry.closed_at = Some(now);
        }
        if entry.closed_at.is_some() && connection.all_acknowledged() && connection.input_ended() {
            entry.finished_at.get_or_insert(now);
        }
        drop(state);
        self.report(slot);
    }

    /// Tell the writer how much of what it wrote is still waiting.
    fn report(&mut self, slot: usize) {
        let Some(entry) = &self.entries[slot] else {
            return;
        };
        let path = self.engine.path();
        let rate = path.rate();
        let report = Report {
            round_trip: path.round_trip(),
            shortest_round_trip: path.min_round_trip(),
            rate: rate as u64,
            ..Report::default()
        };
        // Enough for twenty milliseconds, in which the writer gets its turn.
        let enough = ((rate / 50.0) as usize).clamp(256 << 10, 4 << 20);
        let backlog = self.engine.backlog(slot) as usize;
        let mut state = entry.shared.state();
        state.report = Report {
            counters: self.engine.counters(slot),
            ..report
        };
        state.enough = enough;
        let waiting: usize = state.outgoing.iter().map(Vec::len).sum();
        state.unsent = waiting + backlog;
        if state.unsent < state.enough {
            entry.shared.writable.notify_all();
        }
    }

    // Receiving.

    fn receive(&mut self, ready: &[libc::pollfd]) {
        for watched in ready.iter().filter(|watched| watched.revents != 0) {
            let listener = self.accepting.as_ref().and_then(|accepting| {
                accepting
                    .listeners
                    .iter()
                    .position(|listener| listener.as_raw_fd() == watched.fd)
            });
            let slot = self.entries.iter().position(|entry| {
                entry
                    .as_ref()
                    .and_then(|entry| entry.socket.as_ref())
                    .is_some_and(|socket| socket.as_raw_fd() == watched.fd)
            });
            self.receive_from(listener, slot);
        }
        let now = now();
        for slot in 0..self.entries.len() {
            let touched = self.entries[slot]
                .as_ref()
                .is_some_and(|entry| entry.touched);
            if touched || self.engine.has_delivery(now, slot) {
                self.exchange(now, slot);
            }
        }
    }

    fn receive_from(&mut self, listener: Option<usize>, slot: Option<usize>) {
        let socket = match (listener, slot) {
            (Some(index), _) => &self.accepting.as_ref().expect("a server").listeners[index],
            (None, Some(slot)) => match self.entries[slot]
                .as_ref()
                .and_then(|entry| entry.socket.as_ref())
            {
                Some(socket) => socket,
                None => return,
            },
            (None, None) => return,
        };
        let engine = &mut self.engine;
        let mut opened = Vec::new();
        let mut replies = Vec::new();
        // The connections concerned, and where each one's newest packet is
        // from.
        let mut known: Vec<(usize, Option<SocketAddr>)> = Vec::new();
        let time = now();
        let arrived = &mut self.arrived;
        let result = self
            .receiver
            .receive(socket, |packet, arrival, from| {
                *arrived += 1;
                match engine.receive(time.max(arrival), arrival, packet) {
                    Received::Ignored => {}
                    Received::Probe(reply) => replies.extend(from.map(|from| (reply, from))),
                    Received::Opened(slot) => opened.extend(from.map(|from| (slot, from))),
                    Received::Known { slot, newest } => {
                        let at = known.iter().position(|(other, _)| *other == slot);
                        let at = at.unwrap_or_else(|| {
                            known.push((slot, None));
                            known.len() - 1
                        });
                        if newest {
                            known[at].1 = from;
                        }
                    }
                }
            })
            .map(|_| ());
        for (reply, from) in replies {
            let _ = socket.send_to(&reply, from);
        }
        if let (Err(error), Some(slot)) = (&result, slot) {
            if error.kind() == io::ErrorKind::ConnectionRefused {
                self.engine.connection(slot).refused(now());
            }
        }
        for (slot, from) in opened {
            self.accept(slot, listener.unwrap_or(0), from);
        }
        for (slot, from) in known {
            let Some(Some(entry)) = self.entries.get_mut(slot) else {
                continue;
            };
            entry.touched = true;
            // The peer's address changes when a NAT on the way forgets the
            // connection. Its packets then reach the listener again.
            if let (Some(listener), Some(from)) = (listener, from) {
                if entry.peer != Some(from) {
                    self.settle_socket(slot, listener, Some(from));
                }
            }
        }
    }

    fn accept(&mut self, slot: usize, listener: usize, from: SocketAddr) {
        let shared = Shared::new(self.engine.connection(slot).id(), self.mailbox.clone());
        self.enter(slot, shared.clone(), None, listener, Some(from));
        self.settle_socket(slot, listener, Some(from));
        let accepting = self.accepting.as_mut().expect("a server");
        if (accepting.accept)(Stream(shared)) {
            self.exchange(now(), slot);
        } else {
            self.remove(slot, true);
        }
    }

    fn settle_socket(&mut self, slot: usize, listener: usize, peer: Option<SocketAddr>) {
        let listeners = &self.accepting.as_ref().expect("a server").listeners;
        let own = peer.and_then(|peer| socket::beside(&listeners[listener], peer).ok());
        if let Some(Some(entry)) = self.entries.get_mut(slot) {
            entry.socket = own;
            entry.listener = listener;
            entry.peer = peer;
        }
    }

    // Sending.

    fn send(&mut self) {
        // Look for arrivals after a while even if there is always more.
        for _ in 0..64 {
            if self.unsent.is_none() {
                let now = now();
                match self.engine.transmit(now, &mut self.packets) {
                    Some(slot) => self.unsent = Some((slot, 0)),
                    None => break,
                }
            }
            let (slot, from) = self.unsent.expect("packets to send");
            match self.send_packets(slot, from) {
                Ok(sent) if from + sent < self.packets.len() => {
                    self.unsent = Some((slot, from + sent));
                    break;
                }
                Ok(_) => {
                    self.unsent = None;
                    self.report(slot);
                }
                Err(error) if socket::is_full(&error) => break,
                Err(error) => {
                    // These packets are lost, which the protocol copes with.
                    self.unsent = None;
                    if self.entries[slot].is_some() {
                        match error.raw_os_error() {
                            Some(libc::EMSGSIZE) => self.engine.shrink_packets(),
                            Some(libc::ECONNREFUSED) => {
                                self.engine.connection(slot).refused(now());
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }

    fn send_packets(&mut self, slot: usize, from: usize) -> io::Result<usize> {
        let packets = &self.packets[from..];
        let Some(entry) = &self.entries[slot] else {
            return Ok(packets.len());
        };
        let segment = self.engine.sent_segment();
        match (&entry.socket, entry.peer) {
            (Some(socket), _) => self.sender.send(socket, None, packets, segment),
            (None, Some(peer)) => {
                let listeners = &self.accepting.as_ref().expect("a server").listeners;
                let to = SockAddr::from(peer);
                self.sender
                    .send(&listeners[entry.listener], Some(&to), packets, segment)
            }
            (None, None) => Ok(packets.len()),
        }
    }

    // Endings.

    fn drop_failed(&mut self) {
        for (slot, Broken(reason)) in self.engine.take_failed() {
            if let Some(entry) = &self.entries[slot] {
                entry.shared.fail(io::ErrorKind::ConnectionReset, reason);
                self.remove(slot, true);
            }
        }
        let now = now();
        let afterlife = AFTERLIFE.max(4 * self.engine.path().round_trip());
        for slot in 0..self.entries.len() {
            let Some(entry) = &self.entries[slot] else {
                continue;
            };
            let over = match (entry.finished_at, entry.closed_at) {
                (Some(at), _) => now > at + afterlife,
                (None, Some(at)) => now > at.max(self.engine.heard_at(slot)) + LINGER,
                (None, None) => false,
            };
            if over {
                self.remove(slot, entry.finished_at.is_none());
            }
        }
    }

    /// Forget a connection. `reset` tells the peer that it was cut short.
    fn remove(&mut self, slot: usize, reset: bool) {
        if self.unsent.is_some_and(|(unsent, _)| unsent == slot) {
            self.unsent = None;
        }
        let mut packet = Vec::new();
        self.engine.close(slot, reset.then_some(&mut packet));
        if reset {
            std::mem::swap(&mut self.packets, &mut packet);
            let _ = self.send_packets(slot, 0);
            std::mem::swap(&mut self.packets, &mut packet);
        }
        if let Some(entry) = self.entries[slot].take() {
            self.slots.remove(&entry.shared.id);
            entry.shared.fail(io::ErrorKind::ConnectionReset, CLOSED);
        }
    }

    fn reset_all(&mut self) {
        self.read_messages();
        self.unsent = None;
        self.send();
        for slot in 0..self.entries.len() {
            if let Some(entry) = &self.entries[slot] {
                self.unsent = None;
                self.remove(slot, entry.finished_at.is_none());
            }
        }
    }

    // Waiting.

    /// List the sockets to watch. Returns how many there are.
    fn watch(&self, watched: &mut Vec<libc::pollfd>) -> usize {
        watched.clear();
        let blocked = self.unsent.map(|(slot, _)| slot);
        let mut blocked_listener = None;
        for (slot, entry) in self.entries.iter().enumerate() {
            let Some(entry) = entry else { continue };
            let events = if blocked == Some(slot) {
                libc::POLLIN | libc::POLLOUT
            } else {
                libc::POLLIN
            };
            match &entry.socket {
                Some(socket) => watched.push(libc::pollfd {
                    fd: socket.as_raw_fd(),
                    events,
                    revents: 0,
                }),
                None if blocked == Some(slot) => blocked_listener = Some(entry.listener),
                None => {}
            }
        }
        if let Some(accepting) = &self.accepting {
            for (index, listener) in accepting.listeners.iter().enumerate() {
                let events = if blocked_listener == Some(index) {
                    libc::POLLIN | libc::POLLOUT
                } else {
                    libc::POLLIN
                };
                watched.push(libc::pollfd {
                    fd: listener.as_raw_fd(),
                    events,
                    revents: 0,
                });
            }
        }
        watched.len()
    }

    /// When packets arrive fast, let a few come together before the next look.
    /// Waking up for each one would take several times the work.
    fn let_packets_collect(&mut self, limit: Time) {
        let now = now();
        if now > self.counted_at + MILLISECOND {
            let time = (now - self.counted_at) as u128;
            self.busy = (u128::from(self.arrived) * u128::from(MILLISECOND) / time) as u32;
            self.arrived = 0;
            self.counted_at = now;
        }
        // Somebody may be waiting for the answer to a message's last packet.
        if self.busy >= 2 && !self.engine.take_pause() {
            let pause = (16 * MILLISECOND / Time::from(self.busy)).min(MILLISECOND);
            std::thread::sleep(std::time::Duration::from_nanos(pause.min(limit)));
        }
    }

    fn limit(&self) -> Time {
        let now = now();
        let until = match self.unsent {
            // A full interface queue does not always show as a socket that is
            // not ready, so try again soon.
            Some(_) => now + MILLISECOND,
            None => self.engine.deadline(now),
        };
        let most = if self.accepting.is_some() {
            CHECK
        } else {
            SECOND
        };
        until.saturating_sub(now).min(most)
    }
}

impl Drop for Reactor {
    /// Leave no stream waiting, whether the reactor stopped or panicked.
    fn drop(&mut self) {
        self.mailbox.close();
        for entry in self.entries.iter().flatten() {
            entry.shared.fail(io::ErrorKind::ConnectionReset, CLOSED);
        }
        for helper in &self.helpers {
            helper.stop();
        }
    }
}

/// Run a reactor on a thread of its own.
pub(super) fn start(
    side: Side,
    secret: &[u8],
    round_trip: Option<Time>,
    segment: usize,
    accepting: Option<Accepting>,
) -> io::Result<Arc<Mailbox>> {
    let engine = Engine::new(side, secret, now(), round_trip, segment);
    spawn(engine, accepting)
}

fn spawn(engine: Engine, accepting: Option<Accepting>) -> io::Result<Arc<Mailbox>> {
    let mailbox = Mailbox::new()?;
    let reactor = Reactor::new(engine, mailbox.clone(), accepting);
    std::thread::Builder::new()
        .name("syq-udp".into())
        .spawn(move || reactor.run())?;
    Ok(mailbox)
}
