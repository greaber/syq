//! The thread that moves packets for all of one end's connections.

use super::connection::{Broken, Connection, STUCK};
use super::doorbell::{Doorbell, AHEAD, REPEATS};
use super::engine::{Engine, Received, Speedometer};
use super::packet::{Side, CHALLENGE_SIZE};
use super::peers::Peers;
use super::socket::{self, now, Arrival, Peer, Receiver, Sender};
use super::stream::{Mailbox, Message, Report, Shared, Stream, CLOSED};
use super::Speeds;
use super::{Coordinator, Time, MILLISECOND, SECOND};
use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::atomic::Ordering;
use std::sync::Arc;

/// How long a closed connection waits for word of what was written. When the
/// other end answers but does not read, it waits for `STUCK`.
const LINGER: Time = 5 * SECOND;
/// How long, at least, a finished one still answers the other end, which may
/// have missed the last answer.
const AFTERLIFE: Time = SECOND;
/// How long packets may wait for room in a socket. Timers do not run
/// meanwhile, so after that these packets count as lost.
const PATIENCE: Time = 20 * MILLISECOND;
/// How long nobody may hear anything before the coordinator considers giving up, and
/// how often it does.
const DOUBT: Time = if cfg!(test) {
    300 * MILLISECOND
} else {
    20 * SECOND
};
/// Timers are always late if so many pauses for packets in a row were. Do without any then, for
/// so many times as long as the last one was late.
const LATE_PAUSES: u32 = 3;
const PAUSES_AFTER: Time = 100;
/// How often to check whether to stop when nothing else happens, and whether
/// something holds packets back.
const CHECK: Time = 50 * MILLISECOND;
/// A server that nobody has asked for anything after this long is not needed.
const UNASKED: Time = 30 * SECOND;
/// How long, at least, a port may take to be let in before a connection gets
/// another one.
const SHUT_OUT: Time = 500 * MILLISECOND;

/// A reactor asks for help when it had less than one part in `SPARE_TIME` of
/// the last `WATCH_TIME` left.
const SPARE_TIME: Time = 8;
const WATCH_TIME: Time = 100 * MILLISECOND;

/// Ask for help however much time is left and however few cores there are, and
/// how many connections a client and a server handed over.
#[cfg(test)]
pub(super) static EAGER: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(test)]
pub(super) static MOVED: [std::sync::atomic::AtomicUsize; 2] =
    [const { std::sync::atomic::AtomicUsize::new(0) }; 2];

/// The server's part: where new connections arrive and what to do with them.
pub(super) struct Accepting {
    pub(super) listeners: Vec<UdpSocket>,
    pub(super) service: Service,
    /// Since when it waits for a client's first packet.
    pub(super) unasked_since: Option<Time>,
}

pub(super) enum Service {
    Session {
        /// Only sessions can request additional ports at the client's address.
        peers: Peers,
        accept: Box<dyn FnMut(Stream) -> bool + Send>,
        stopped: Box<dyn Fn() -> bool + Send>,
    },
    /// One circuit, with no additional ports to let in. Its owner stops
    /// the reactor through the mailbox when the circuit ends.
    Link(Option<std::sync::mpsc::Sender<Stream>>),
}

struct Entry {
    shared: Arc<Shared>,
    /// Its own socket. Without one it shares the listener it arrived at.
    socket: Option<UdpSocket>,
    listener: usize,
    peer: Option<Peer>,
    /// When this end was done with it, and when both were.
    closed_at: Option<Time>,
    finished_at: Option<Time>,
    /// Something arrived that the reader does not know of.
    touched: bool,
    /// Until the server has answered, if its firewall has to let this in.
    outside: Option<Outside>,
}

/// A client's connection that the server's firewall may not have let in yet.
#[derive(Clone, Copy)]
struct Outside {
    /// When the server was asked to have this port let in, and how often.
    since: Time,
    asked: usize,
    /// It has begun to send.
    sends: bool,
}

impl Outside {
    fn new(now: Time) -> Self {
        Self {
            since: now,
            asked: 0,
            sends: false,
        }
    }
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
    doubts: Option<Coordinator>,
    /// Asks the server's firewall to let in new connections, if it has to, and
    /// when to look after that again.
    doorbell: Option<Doorbell>,
    ring_at: Time,
    /// When it was last asked whether to give up, and whether that is yet to be
    /// answered.
    asked_at: Time,
    asking: bool,
    /// When it was last checked whether something seems to hold packets back.
    checked_at: Time,
    sender: Sender,
    receiver: Receiver,
    /// Packets the socket had no room for: whose they are, from where, and
    /// since when.
    unsent: Option<(usize, usize)>,
    blocked_at: Option<Time>,
    packets: Vec<u8>,
    /// Packets that arrived since `counted_at`, and how many a millisecond
    /// brought before that.
    arrived: u32,
    counted_at: Time,
    busy: u32,
    /// How many times in a row it woke up late when it paused for more of them, and until when
    /// it does not do so any more.
    late_pauses: u32,
    pauses_from: Time,
    /// How much of the time since then this thread spent waiting.
    watched_from: Time,
    waited: Time,
}

impl Reactor {
    fn new(
        engine: Engine,
        mailbox: Arc<Mailbox>,
        accepting: Option<Accepting>,
        doubts: Option<Coordinator>,
        doorbell: Option<Doorbell>,
    ) -> Self {
        Self {
            engine,
            mailbox,
            helpers: Vec::new(),
            entries: Vec::new(),
            slots: HashMap::new(),
            accepting,
            doubts,
            doorbell,
            ring_at: Time::MAX,
            asked_at: 0,
            asking: false,
            checked_at: 0,
            sender: Sender::new(),
            receiver: Receiver::new(),
            unsent: None,
            blocked_at: None,
            packets: Vec::new(),
            arrived: 0,
            counted_at: 0,
            busy: 0,
            late_pauses: 0,
            pauses_from: 0,
            watched_from: 0,
            waited: 0,
        }
    }

    pub(super) fn run(mut self) {
        let mut watched = Vec::new();
        while !self.stopped() {
            self.read_messages();
            if self.doorbell.is_some() {
                self.ring(now(), false);
            }
            self.receive(&watched);
            self.send();
            self.drop_failed();
            self.consider_giving_up();
            self.notice_held_back();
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
                let waker = sockets.pop();
                waker.is_some_and(|waker| waker.revents != 0)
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
        // A connection without a socket of its own depends on the listener, and so
        // does one whose client may still take another port.
        let serves = self.accepting.is_some();
        let movable: Vec<usize> = (0..self.entries.len())
            .filter(|slot| self.unsent.is_none_or(|(unsent, _)| unsent != *slot))
            .filter(|slot| {
                let entry = self.entries[*slot].as_ref();
                entry.is_some_and(|entry| {
                    entry.socket.is_some() && entry.closed_at.is_none() && entry.outside.is_none()
                })
            })
            .filter(|slot| !serves || self.engine.is_confirmed(*slot))
            .collect();
        if movable.len() < 2 {
            return;
        }
        let cores = std::thread::available_parallelism().map_or(1, usize::from);
        #[cfg(test)]
        let cores = cores.max(8);
        let Some(engine) = self.engine.another(cores / 2) else {
            return;
        };
        let Ok(helper) = spawn(engine, None, self.doubts.clone(), None) else {
            return;
        };
        for slot in movable.into_iter().step_by(2) {
            let entry = self.entries[slot].take().expect("listed as movable");
            self.slots.remove(&entry.shared.id);
            entry.shared.move_to(helper.clone());
            let connection = self.engine.release(slot);
            #[cfg(test)]
            MOVED[usize::from(self.accepting.is_some())].fetch_add(1, Ordering::SeqCst);
            helper.post(Message::Adopt(Box::new(Moved { connection, entry })));
        }
        self.helpers.push(helper);
    }

    /// Neither end hears of an interruption of the network, which TCP would sit
    /// out. But if only this way to the server is closed, there is a better one.
    fn consider_giving_up(&mut self) {
        let now = now();
        let Some(Coordinator { give_up, .. }) = &self.doubts else {
            return;
        };
        if self.asking || now < self.asked_at + DOUBT || !self.engine.is_silent(now, DOUBT) {
            return;
        }
        self.asked_at = now;
        // The answer takes time.
        let (give_up, mailbox) = (give_up.clone(), self.mailbox.clone());
        let asked = std::thread::Builder::new()
            .name("syq-udp-doubt".into())
            .spawn(move || mailbox.post(Message::GiveUp(give_up())));
        self.asking = asked.is_ok();
    }

    /// Tell the owner while something seems to hold packets back. There may be a
    /// faster way to the server.
    fn notice_held_back(&mut self) {
        let Some(Coordinator { held_back, .. }) = &self.doubts else {
            return;
        };
        let now = now();
        if now >= self.checked_at + CHECK {
            self.checked_at = now;
            if self.engine.is_held_back() {
                held_back();
            }
        }
    }

    /// Have the server's firewall let in the connections that it has not
    /// answered yet.
    fn ring(&mut self, now: Time, challenged: bool) {
        let Some(doorbell) = &mut self.doorbell else {
            return;
        };
        let mut next = doorbell.keep(now);
        let shut_out = SHUT_OUT.max(4 * self.engine.path().round_trip());
        let mut ready = Vec::new();
        for slot in 0..self.entries.len() {
            let Some(entry) = &mut self.entries[slot] else {
                continue;
            };
            let (Some(own), Some(outside)) = (&mut entry.socket, &mut entry.outside) else {
                continue;
            };
            if self.engine.counters(slot).packets_received > 0 {
                entry.outside = None;
                continue;
            }
            if challenged {
                // A fresh challenge can arrive after all the retries.
                // Answer now on behalf of every pending connection.
                *outside = Outside::new(now);
            } else if now >= outside.since + shut_out {
                // A router at this end can have given this port another number,
                // and then the server had the wrong one let in. Try a new one.
                if let Ok(new) = own.peer_addr().and_then(socket::connected) {
                    *own = new;
                }
                *outside = Outside::new(now);
            }
            let due = REPEATS.get(outside.asked);
            if due.is_some_and(|after| now >= outside.since + after) {
                if let Ok(own) = own.local_addr() {
                    doorbell.ring(own.port(), now, outside.asked > 0);
                }
                outside.asked += 1;
            }
            next = next.min(match REPEATS.get(outside.asked) {
                Some(after) => outside.since + after,
                None => outside.since + shut_out,
            });
            if !outside.sends {
                let begins = outside.since + AHEAD;
                if now >= begins {
                    outside.sends = true;
                    ready.push(slot);
                } else {
                    next = next.min(begins);
                }
            }
        }
        self.ring_at = next;
        for slot in ready {
            self.engine.connection(slot).ask_again(now);
            self.exchange(now, slot);
        }
    }

    fn stopped(&self) -> bool {
        let over = |accepting: &Accepting| {
            let unasked = accepting.unasked_since;
            matches!(&accepting.service, Service::Session { stopped, .. } if stopped())
                || unasked.is_some_and(|since| now() > since + UNASKED)
        };
        self.mailbox.stopped.load(Ordering::SeqCst) || self.accepting.as_ref().is_some_and(over)
    }

    // Other threads.

    fn read_messages(&mut self) {
        let now = now();
        for message in self.mailbox.take() {
            match message {
                Message::Open(shared, socket) => {
                    let slot = self.engine.open(now, shared.id);
                    if shared.expected > 0 {
                        self.engine.expect(slot, shared.expected);
                    }
                    self.enter(slot, shared, Some(socket), 0, None);
                    if self.doorbell.is_some() {
                        let entry = self.entries[slot].as_mut().expect("just entered");
                        entry.outside = Some(Outside::new(now));
                    }
                }
                Message::Changed(id) => {
                    if let Some(&slot) = self.slots.get(&id) {
                        self.exchange(now, slot);
                    }
                }
                Message::GiveUp(whether) => {
                    self.asking = false;
                    if whether && self.engine.is_silent(now, DOUBT) {
                        self.give_up_on_all();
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

    fn give_up_on_all(&mut self) {
        for slot in 0..self.entries.len() {
            if let Some(entry) = &self.entries[slot] {
                let reason = "no answer over UDP, while there is one over TCP or SSH";
                entry.shared.fail(io::ErrorKind::ConnectionReset, reason);
                self.remove(slot, true);
            }
        }
    }

    fn enter(
        &mut self,
        slot: usize,
        shared: Arc<Shared>,
        socket: Option<UdpSocket>,
        listener: usize,
        peer: Option<Peer>,
    ) {
        let entry = Entry {
            shared,
            socket,
            listener,
            peer,
            closed_at: None,
            finished_at: None,
            touched: false,
            outside: None,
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
        if entry.outside.is_some_and(|outside| !outside.sends) {
            // `ring` does this once the server was asked.
            return;
        }
        entry.touched = false;
        let connection = self.engine.connection(slot);
        let mut state = entry.shared.state();
        state.listed = false;
        if state.aborted {
            drop(state);
            self.remove(slot, true);
            return;
        }
        for chunk in state.outgoing.drain(..) {
            connection.write(chunk);
        }
        if state.finished {
            connection.finish();
        }
        connection.send_once(state.sends_once);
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
        let read = state.read > state.reported;
        if read {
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
            #[cfg(test)]
            {
                state.confirmed = true;
            }
        }
        drop(state);
        if read {
            self.engine.note_unread();
        }
        self.report(slot);
    }

    /// Tell the writer how much of what it wrote is still waiting.
    fn report(&mut self, slot: usize) {
        let Some(entry) = &self.entries[slot] else {
            return;
        };
        // Other threads need the path while this one waits for the stream.
        let (rate, report, held_back) = {
            let path = self.engine.path();
            let rate = path.rate();
            let (round_trip, shortest_round_trip) = path.known_round_trips().unwrap_or_default();
            let report = Report {
                round_trip,
                shortest_round_trip,
                rate: rate as u64,
                ..Report::default()
            };
            (rate, report, path.compare_link())
        };
        // Enough for twenty milliseconds, in which the writer gets its turn.
        let enough = ((rate / 50.0) as usize).clamp(256 << 10, 4 << 20);
        let backlog = self.engine.backlog(slot) as usize;
        let mut state = entry.shared.state();
        state.report = Report {
            counters: self.engine.counters(slot),
            ..report
        };
        state.held_back |= held_back;
        state.acknowledged = self.engine.acked_prefix(slot);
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
            if let Some(doorbell) = &mut self.doorbell {
                if doorbell.socket.as_raw_fd() == watched.fd {
                    if doorbell.receive(&mut self.receiver) {
                        self.ring(now(), true);
                    }
                    continue;
                }
            }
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
        // A new socket for one peer gets what others send as well until it is
        // connected. Its listener is of the same address family as those.
        let (listeners, mut policy) = match self.accepting.as_mut() {
            Some(accepting) => {
                let policy = match &mut accepting.service {
                    Service::Session { peers, .. } => Some(peers),
                    Service::Link(_) => None,
                };
                (Some(&accepting.listeners), policy)
            }
            None => (None, None),
        };
        let (socket, listener) = match (listener, slot) {
            (Some(index), _) => {
                let listeners = listeners.expect("a server");
                (&listeners[index], index)
            }
            (None, Some(slot)) => match &self.entries[slot] {
                Some(Entry {
                    socket: Some(socket),
                    listener,
                    ..
                }) => (socket, *listener),
                _ => return,
            },
            (None, None) => return,
        };
        let engine = &mut self.engine;
        let mut opened = Vec::new();
        let mut replies = Vec::new();
        let mut callers = Vec::new();
        let mut found = Vec::new();
        let mut known: Vec<usize> = Vec::new();
        let time = now();
        let arrived = &mut self.arrived;
        let result = self
            .receiver
            .receive(socket, |packet, Arrival { at, from }| {
                *arrived += 1;
                match engine.receive(time.max(at), at, packet) {
                    Received::Ignored => {}
                    Received::Probe(reply) => replies.extend(from.map(|from| (reply, from))),
                    Received::LetIn(request) => callers.extend(from.map(|from| (request, from))),
                    Received::Opened(slot) => opened.extend(from.map(|from| (slot, from))),
                    Received::Known(slot, from_peer) => {
                        if from_peer {
                            found.extend(from.map(|from| (slot, from)));
                        }
                        if known.last() != Some(&slot) {
                            known.push(slot);
                        }
                    }
                }
            })
            .map(|_| ());
        let asked = !(replies.is_empty() && opened.is_empty());
        for ((number, sent, length), from) in replies {
            let challenge = policy
                .as_mut()
                .filter(|_| length >= CHALLENGE_SIZE)
                .and_then(|peers| peers.challenge(from.address));
            let reply = engine.probe_reply(number, sent, length, challenge);
            let _ = self.sender.send(socket, Some(&from), &reply, reply.len());
        }
        if let Some(peers) = policy {
            for (request, from) in callers {
                if peers.allow(from.address, request.proof) {
                    let address = SocketAddr::new(from.address.ip(), request.port);
                    let _ = socket::let_in(socket, &Peer { address, ..from });
                } else if request.can_challenge {
                    // This request has no probe timestamp to echo.
                    if let Some(challenge) = peers.challenge(from.address) {
                        let reply =
                            engine.probe_reply(request.number, 0, CHALLENGE_SIZE, Some(challenge));
                        let _ = self.sender.send(socket, Some(&from), &reply, reply.len());
                    }
                }
            }
        }
        if let (Err(error), Some(slot)) = (&result, slot) {
            if error.kind() == io::ErrorKind::ConnectionRefused {
                self.engine.connection(slot).refused(now());
            }
        }
        if let Some(accepting) = self.accepting.as_mut().filter(|_| asked) {
            accepting.unasked_since = None;
        }
        for (slot, from) in opened {
            self.accept(slot, listener, from);
        }
        for (slot, from) in found {
            self.follow(slot, listener, from);
        }
        for slot in known {
            if let Some(Some(entry)) = self.entries.get_mut(slot) {
                entry.touched = true;
            }
        }
    }

    fn accept(&mut self, slot: usize, listener: usize, from: Peer) {
        let id = self.engine.connection(slot).id();
        let shared = Shared::new(id, from.address, self.mailbox.clone());
        let listeners = &self.accepting.as_ref().expect("a server").listeners;
        let own = socket::beside(&listeners[listener], from.local, from.address).ok();
        self.enter(slot, shared.clone(), own, listener, Some(from));
        let accepting = self.accepting.as_mut().expect("a server");
        let accepted = match &mut accepting.service {
            Service::Session { accept, .. } => accept(Stream(shared)),
            Service::Link(sender) => sender
                .take()
                .is_some_and(|tx| tx.send(Stream(shared)).is_ok()),
        };
        if accepted {
            self.exchange(now(), slot);
        } else {
            self.remove(slot, true);
        }
    }

    /// Send to a client where it is now, at once. It takes another port when no
    /// answer reaches it, for the reason that `ring` has.
    fn follow(&mut self, slot: usize, listener: usize, from: Peer) {
        let (Some(accepting), Some(Some(entry))) = (&self.accepting, self.entries.get_mut(slot))
        else {
            return;
        };
        if entry.peer.is_some_and(|peer| peer.address != from.address) {
            let listeners = &accepting.listeners;
            entry.socket = socket::beside(&listeners[listener], from.local, from.address).ok();
            (entry.peer, entry.listener) = (Some(from), listener);
            self.engine.connection(slot).ask_again(now());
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
            let result = self.send_packets(slot, from);
            if !result.as_ref().is_err_and(socket::is_full) {
                self.blocked_at = None;
            }
            match result {
                Ok(sent) if from + sent < self.packets.len() => {
                    self.unsent = Some((slot, from + sent));
                    break;
                }
                Ok(_) => {
                    self.unsent = None;
                    self.report(slot);
                }
                Err(error) if socket::is_full(&error) => {
                    let now = now();
                    let since = *self.blocked_at.get_or_insert(now);
                    if now < since + PATIENCE {
                        break;
                    }
                    self.blocked_at = None;
                    self.unsent = None;
                }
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
                self.sender
                    .send(&listeners[entry.listener], Some(&peer), packets, segment)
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
                (None, Some(at)) => {
                    let (heard, progress) = self.engine.heard_at(slot);
                    now > at.max(heard) + LINGER || now > at.max(progress) + STUCK
                }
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
        if reset {
            let others = std::mem::take(&mut self.packets);
            // Nobody confirms it, and it can get lost.
            for _ in 0..3 {
                self.engine.reset(slot, &mut self.packets);
                let _ = self.send_packets(slot, 0);
            }
            self.packets = others;
        }
        self.engine.close(slot);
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
        let own = self.entries.iter().flatten();
        let own = own.filter_map(|entry| entry.socket.as_ref());
        let shared = self.accepting.iter();
        let shared = shared.flat_map(|accepting| &accepting.listeners);
        let shared = shared.chain(self.doorbell.as_ref().map(|doorbell| &doorbell.socket));
        watched.extend(own.chain(shared).map(|socket| libc::pollfd {
            fd: socket.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        }));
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
        if self.busy >= 2 && !self.engine.take_pause() && now >= self.pauses_from {
            let pause = (16 * MILLISECOND / Time::from(self.busy)).min(MILLISECOND);
            let pause = pause.min(limit);
            if pause > 0 {
                crate::pause(std::time::Duration::from_nanos(pause));
                self.paused(now + pause, socket::now());
            }
        }
    }

    /// A pause that should have lasted `until` is over. Where timers are late, too many packets
    /// would come together. But the computer may also just have been busy.
    fn paused(&mut self, until: Time, woke: Time) {
        let late = woke.saturating_sub(until);
        self.late_pauses = if late > MILLISECOND {
            self.late_pauses + 1
        } else {
            0
        };
        if self.late_pauses >= LATE_PAUSES {
            self.pauses_from = woke + PAUSES_AFTER * late;
        }
    }

    fn limit(&self) -> Time {
        let now = now();
        let until = match self.unsent {
            // A full interface queue does not show as a socket that is not
            // ready, so try again soon.
            Some(_) => now + MILLISECOND,
            None => self.engine.deadline(now),
        };
        let until = until.min(self.ring_at);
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
    (round_trip, speeds): (Option<Time>, Speeds),
    segment: usize,
    accepting: Option<Accepting>,
    doubts: Option<Coordinator>,
    doorbell: Option<Doorbell>,
) -> io::Result<(Arc<Mailbox>, Speedometer)> {
    let mut engine = Engine::new(side, secret, now(), round_trip, speeds.to_server, segment);
    engine.path().tell(speeds.from_server);
    engine.coordinator = doubts.is_some();
    let speedometer = engine.speedometer();
    Ok((spawn(engine, accepting, doubts, doorbell)?, speedometer))
}

fn spawn(
    engine: Engine,
    accepting: Option<Accepting>,
    doubts: Option<Coordinator>,
    doorbell: Option<Doorbell>,
) -> io::Result<Arc<Mailbox>> {
    let mailbox = Mailbox::new()?;
    let reactor = Reactor::new(engine, mailbox.clone(), accepting, doubts, doorbell);
    std::thread::Builder::new()
        .name("syq-udp".into())
        .spawn(move || reactor.run())?;
    Ok(mailbox)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reactor_does_without_pauses_for_packets_where_timers_are_late() {
        let new = || {
            let engine = Engine::new(Side::Client, &[1; 32], now(), None, None, 1200);
            Reactor::new(engine, Mailbox::new().unwrap(), None, None, None)
        };
        let mut reactor = new();
        for late in [20, 20, 0, 20, 20] {
            reactor.paused(SECOND, SECOND + late * MILLISECOND);
        }
        assert_eq!(reactor.pauses_from, 0);
        reactor.paused(SECOND, SECOND + 20 * MILLISECOND);
        assert_eq!(reactor.pauses_from, SECOND + 2020 * MILLISECOND);

        let shortest = |pauses_from| {
            let mut reactor = new();
            // Three packets arrive in each millisecond, and it does not count them again.
            (reactor.busy, reactor.counted_at) = (3, Time::MAX / 2);
            let pauses = std::iter::repeat_with(|| {
                reactor.pauses_from = pauses_from;
                let began = std::time::Instant::now();
                reactor.let_packets_collect(SECOND);
                began.elapsed().as_nanos() as Time
            });
            pauses.take(20).min().unwrap()
        };
        assert!(shortest(0) >= MILLISECOND);
        assert!(shortest(Time::MAX) < MILLISECOND);
    }

    #[test]
    fn a_worker_answers_a_challenge_even_after_the_last_retry() {
        use super::super::packet::{self, Keys, Probe};
        let server = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        let address = server.local_addr().unwrap();
        let secret = &[1; 32];
        let initial = now() - 610 * MILLISECOND;
        let engine = Engine::new(
            Side::Client,
            secret,
            initial,
            Some(600 * MILLISECOND),
            None,
            1200,
        );
        let mailbox = Mailbox::new().unwrap();
        let bell = Doorbell::new(
            socket::unconnected(address).unwrap(),
            address,
            secret,
            now(),
        )
        .unwrap();
        let peer = bell.socket.local_addr().unwrap();
        let mut reactor = Reactor::new(engine, mailbox.clone(), None, None, Some(bell));
        let worker = socket::connected(address).unwrap();
        let shared = Shared::new(1, address, mailbox.clone());
        mailbox.post(Message::Open(shared, worker));
        reactor.read_messages();
        let pending = |reactor: &Reactor| reactor.entries[0].as_ref().unwrap().outside.unwrap();
        // At 600 ms RTT even the first challenge arrives long after the
        // last 300 ms retry, but before a change of port at 2400 ms.
        reactor.entries[0].as_mut().unwrap().outside = Some(Outside {
            since: initial,
            asked: REPEATS.len(),
            sends: true,
        });
        let keys = Keys::new(secret, Side::Server);
        let mut watched = Vec::new();
        reactor.watch(&mut watched);
        let proof = packet::Proof {
            number: 5,
            value: [7; 16],
        };
        let challenge = packet::probe(&keys, 1, 0, Probe::Reply(Some(proof)), CHALLENGE_SIZE);
        server.send_to(&challenge, peer).unwrap();
        socket::wait(&mut watched, 5 * SECOND);
        reactor.receive(&watched);
        let answered = pending(&reactor);
        assert_eq!(answered.asked, 1);
        assert!(!answered.sends);
        assert_eq!(reactor.ring_at, answered.since + AHEAD);
        reactor.ring(reactor.ring_at, false);
        assert!(pending(&reactor).sends);
    }

    #[test]
    fn a_server_that_nobody_asks_stops() {
        let stopped = |unasked_since| {
            let accepting = Accepting {
                listeners: Vec::new(),
                service: Service::Session {
                    peers: Peers::copy(None),
                    accept: Box::new(|_| true),
                    stopped: Box::new(|| false),
                },
                unasked_since,
            };
            let engine = Engine::new(Side::Server, &[1; 32], now(), None, None, 1200);
            let mailbox = Mailbox::new().unwrap();
            Reactor::new(engine, mailbox, Some(accepting), None, None).stopped()
        };
        assert!(stopped(Some(now() - UNASKED - 1)));
        assert!(!stopped(Some(now())));
        assert!(!stopped(None));
    }
}
