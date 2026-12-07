//! Wire protocol 2 prototype: many requests at once on one connection.
//!
//! Compiled only for tests, like the negotiation (`proto::v2`) that would
//! enable it: no connection uses it yet.
//!
//! Every frame is
//!
//! ```text
//! length      u32 LE   bytes after this field: 9 + body
//! flags       u8       DATA, END_STREAM, CANCEL, ERROR, CREDIT
//! request id  u64 LE   nonzero
//! body
//! ```
//!
//! A request is one `DATA | END_STREAM` frame, no larger than the server's
//! stream window, under an ID higher than every earlier request's, so that
//! no ID is used twice. Its reply is any number of `DATA` frames, then
//! `END_STREAM`, or `ERROR | END_STREAM` whose body is the failure's text.
//! Replies to different requests interleave, frame by frame, in whatever
//! order the server finishes them.
//!
//! Each request's reply has a window: the server sends no more than the
//! client's stream window (`StreamLimits`) until the client takes some of it
//! and grants that much back with a `CREDIT` frame (body: u32 LE bytes). The
//! client thus holds at most `streams × window` bytes of replies however
//! fast the server is, and its reader never waits for a slow consumer: a
//! reply nobody reads stalls only its own request.
//!
//! `CANCEL` abandons a request. The server stops it and ends its stream; the
//! client drops what arrives for it until then. The request keeps its slot
//! until that end, so that both sides count the same requests.
//!
//! A frame that breaks these rules fails the whole connection, as does a
//! transport error, and every request waiting for a reply is woken with that
//! error at once.

use crate::proto::v2::StreamLimits;
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

pub(crate) mod flags {
    /// The body is data of the stream.
    pub(crate) const DATA: u8 = 0x01;
    /// The sender's last frame of the stream.
    pub(crate) const END_STREAM: u8 = 0x02;
    /// The client abandons the request.
    pub(crate) const CANCEL: u8 = 0x04;
    /// The request failed; the body says why.
    pub(crate) const ERROR: u8 = 0x08;
    /// The client grants the server more reply bytes.
    pub(crate) const CREDIT: u8 = 0x10;
    pub(crate) const ALL: u8 = DATA | END_STREAM | CANCEL | ERROR | CREDIT;
}

/// Length, flags and request ID.
pub(crate) const HEADER_LEN: usize = 13;
/// Header bytes the length counts.
const COUNTED_HEADER: usize = 9;
/// Largest frame body: the protocol 1 frame limit.
pub(crate) const MAX_BODY: usize = crate::proto::MAX_FRAME;
/// Largest error text.
pub(crate) const MAX_ERROR_BODY: usize = 64 << 10;
/// Most reply data a server puts in one frame, so that a large reply
/// interleaves with others instead of holding the connection.
pub(crate) const SEND_CHUNK: usize = 256 << 10;

fn protocol_error(detail: impl std::fmt::Display) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("multiplexed wire protocol error: {detail}"),
    )
}

/// What a frame does, from its flags and body length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// Request or reply data; `end` when it is the stream's last frame.
    Data {
        end: bool,
    },
    /// The reply is complete.
    End,
    /// The request failed.
    Error,
    Cancel,
    Credit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Header {
    pub(crate) kind: Kind,
    pub(crate) id: u64,
    pub(crate) body_len: usize,
}

impl Header {
    /// Check a header before any of its body is read, so that nothing is
    /// allocated for a frame that breaks the rules.
    pub(crate) fn parse(bytes: &[u8; HEADER_LEN]) -> io::Result<Self> {
        let length = u32::from_le_bytes(bytes[..4].try_into().expect("four bytes")) as usize;
        let flags = bytes[4];
        let id = u64::from_le_bytes(bytes[5..].try_into().expect("eight bytes"));
        let body_len = length
            .checked_sub(COUNTED_HEADER)
            .ok_or_else(|| protocol_error(format_args!("frame length {length} is too short")))?;
        if body_len > MAX_BODY {
            return Err(protocol_error(format_args!(
                "frame body of {body_len} bytes exceeds the {MAX_BODY} byte limit"
            )));
        }
        if id == 0 {
            return Err(protocol_error("request id 0 is reserved"));
        }
        if flags & !flags::ALL != 0 {
            return Err(protocol_error(format_args!(
                "unknown frame flags {flags:#04x}"
            )));
        }
        let kind = match flags {
            flags::DATA if body_len > 0 => Kind::Data { end: false },
            f if f == flags::DATA | flags::END_STREAM && body_len > 0 => Kind::Data { end: true },
            flags::END_STREAM if body_len == 0 => Kind::End,
            f if f == flags::ERROR | flags::END_STREAM && body_len <= MAX_ERROR_BODY => Kind::Error,
            flags::CANCEL if body_len == 0 => Kind::Cancel,
            flags::CREDIT if body_len == 4 => Kind::Credit,
            _ => {
                return Err(protocol_error(format_args!(
                    "frame flags {flags:#04x} with a {body_len} byte body are invalid"
                )))
            }
        };
        Ok(Self { kind, id, body_len })
    }

    fn flags(self) -> u8 {
        match self.kind {
            Kind::Data { end: false } => flags::DATA,
            Kind::Data { end: true } => flags::DATA | flags::END_STREAM,
            Kind::End => flags::END_STREAM,
            Kind::Error => flags::ERROR | flags::END_STREAM,
            Kind::Cancel => flags::CANCEL,
            Kind::Credit => flags::CREDIT,
        }
    }
}

/// The next frame's header, or None when the peer closed the connection
/// between frames.
pub(crate) fn read_header(reader: &mut impl Read) -> io::Result<Option<Header>> {
    let mut bytes = [0u8; HEADER_LEN];
    let mut filled = 0;
    while filled < HEADER_LEN {
        match reader.read(&mut bytes[filled..]) {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed within a frame header",
                ))
            }
            Ok(n) => filled += n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Header::parse(&bytes).map(Some)
}

fn read_body(reader: &mut impl Read, len: usize) -> io::Result<Vec<u8>> {
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            io::Error::new(error.kind(), "connection closed within a frame body")
        } else {
            error
        }
    })?;
    Ok(body)
}

/// One frame's bytes. The caller keeps `body` within the header's rules.
pub(crate) fn encode_frame(kind: Kind, id: u64, body: &[u8]) -> Vec<u8> {
    let header = Header {
        kind,
        id,
        body_len: body.len(),
    };
    debug_assert!(body.len() <= MAX_BODY);
    let mut frame = Vec::with_capacity(HEADER_LEN + body.len());
    frame.extend_from_slice(&((COUNTED_HEADER + body.len()) as u32).to_le_bytes());
    frame.push(header.flags());
    frame.extend_from_slice(&id.to_le_bytes());
    frame.extend_from_slice(body);
    frame
}

/// The writing half, shared by everything that sends frames. None once
/// closed.
struct Writer(Mutex<Option<Box<dyn Write + Send>>>);

impl Writer {
    fn new(writer: impl Write + Send + 'static) -> Self {
        Self(Mutex::new(Some(Box::new(writer))))
    }

    fn lock(&self) -> MutexGuard<'_, Option<Box<dyn Write + Send>>> {
        self.0.lock().unwrap_or_else(|poison| poison.into_inner())
    }

    fn send(
        guard: &mut Option<Box<dyn Write + Send>>,
        kind: Kind,
        id: u64,
        body: &[u8],
    ) -> io::Result<()> {
        let writer = guard.as_mut().ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotConnected, "the connection is closed")
        })?;
        writer.write_all(&encode_frame(kind, id, body))?;
        writer.flush()
    }

    fn write(&self, kind: Kind, id: u64, body: &[u8]) -> io::Result<()> {
        Self::send(&mut self.lock(), kind, id, body)
    }

    fn close(&self) {
        self.lock().take();
    }
}

/// A connection failure, kept to give every waiter the same error.
#[derive(Clone, Debug)]
struct Failure {
    kind: io::ErrorKind,
    message: String,
}

impl Failure {
    fn of(error: &io::Error) -> Self {
        Self {
            kind: error.kind(),
            message: error.to_string(),
        }
    }

    fn error(&self) -> io::Error {
        io::Error::new(self.kind, self.message.clone())
    }
}

enum Event {
    Data(Vec<u8>),
    End,
    Error(String),
    Failed(Failure),
}

/// A request whose reply the server has not ended.
struct Pending {
    /// None once cancelled: what arrives for it is dropped.
    events: Option<mpsc::Sender<Event>>,
    /// Reply bytes the server may still send.
    credit: u32,
}

#[derive(Default)]
struct ClientState {
    next_id: u64,
    /// Slots taken by requests still waiting to be written.
    reserved: usize,
    pending: HashMap<u64, Pending>,
    /// Reply data received and not yet taken.
    buffered: usize,
    failed: Option<Failure>,
}

struct ClientShared {
    state: Mutex<ClientState>,
    /// Signalled when a request's slot frees or the connection fails.
    slots: Condvar,
    writer: Writer,
    max_streams: usize,
    window: u32,
    max_request: usize,
}

impl ClientShared {
    fn lock(&self) -> MutexGuard<'_, ClientState> {
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// Fail the connection: wake every waiting request with `error`. The
    /// first failure stays.
    fn fail(&self, error: &io::Error) {
        let mut state = self.lock();
        let failure = state
            .failed
            .get_or_insert_with(|| Failure::of(error))
            .clone();
        for (_, pending) in state.pending.drain() {
            if let Some(events) = pending.events {
                let _ = events.send(Event::Failed(failure.clone()));
            }
        }
        drop(state);
        self.slots.notify_all();
    }

    fn failure(&self) -> io::Error {
        self.lock().failed.as_ref().map_or_else(
            || io::Error::new(io::ErrorKind::BrokenPipe, "the connection is closed"),
            Failure::error,
        )
    }

    fn read_replies(&self, mut reader: impl Read) {
        let error = loop {
            match self.read_reply(&mut reader) {
                Ok(true) => {}
                Ok(false) => {
                    break io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "the remote syq closed the connection",
                    )
                }
                Err(error) => break error,
            }
        };
        self.fail(&error);
    }

    /// Route one frame to its request. False at the end of the connection.
    fn read_reply(&self, reader: &mut impl Read) -> io::Result<bool> {
        let Some(header) = read_header(reader)? else {
            return Ok(false);
        };
        let id = header.id;
        {
            let mut state = self.lock();
            let Some(pending) = state.pending.get_mut(&id) else {
                return Err(protocol_error(format_args!(
                    "reply for request {id}, which is not waiting for one"
                )));
            };
            match header.kind {
                Kind::Data { .. } => {
                    // Check before reading the body: the window bounds
                    // what a reply may make this process allocate.
                    pending.credit = u32::try_from(header.body_len)
                        .ok()
                        .and_then(|len| pending.credit.checked_sub(len))
                        .ok_or_else(|| {
                            protocol_error(format_args!(
                                "{} reply bytes for request {id} exceed its {} remaining",
                                header.body_len, pending.credit
                            ))
                        })?;
                }
                Kind::End | Kind::Error => {}
                Kind::Cancel | Kind::Credit => {
                    return Err(protocol_error(format_args!(
                        "a server may not send {:?} frames",
                        header.kind
                    )))
                }
            }
        }
        // Read without holding the state: consumers take replies meanwhile.
        let event = match header.kind {
            Kind::Data { .. } => Event::Data(read_body(reader, header.body_len)?),
            Kind::Error => {
                let body = read_body(reader, header.body_len)?;
                Event::Error(String::from_utf8(body).map_err(|_| {
                    protocol_error(format_args!("error text for request {id} is not UTF-8"))
                })?)
            }
            _ => Event::End,
        };
        let end = matches!(
            header.kind,
            Kind::Data { end: true } | Kind::End | Kind::Error
        );
        let mut state = self.lock();
        // Only this reader removes requests, so this one is still here. A
        // cancelled one has no events: what arrives for it is dropped.
        let pending = state.pending.get(&id).expect("pending request");
        if let Some(events) = pending.events.clone() {
            let len = match &event {
                Event::Data(data) => data.len(),
                _ => 0,
            };
            if events.send(event).is_ok() {
                state.buffered += len;
            }
            if header.kind == (Kind::Data { end: true }) {
                let _ = events.send(Event::End);
            }
        }
        if end {
            state.pending.remove(&id);
            drop(state);
            self.slots.notify_all();
        }
        Ok(true)
    }
}

/// The requesting side of a multiplexed connection.
pub(crate) struct Client {
    shared: Arc<ClientShared>,
}

impl Client {
    /// Start reading replies from `reader`. `local` is what this side
    /// accepts and `peer` what the server accepts, from the two hellos.
    pub(crate) fn new(
        reader: impl Read + Send + 'static,
        writer: impl Write + Send + 'static,
        local: StreamLimits,
        peer: StreamLimits,
    ) -> io::Result<Self> {
        local.validate()?;
        if peer.max_streams == 0 || peer.stream_window == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the remote syq accepts no multiplexed requests",
            ));
        }
        let shared = Arc::new(ClientShared {
            state: Mutex::new(ClientState {
                next_id: 1,
                ..ClientState::default()
            }),
            slots: Condvar::new(),
            writer: Writer::new(writer),
            max_streams: usize::from(local.max_streams.min(peer.max_streams)),
            window: local.stream_window,
            max_request: (peer.stream_window as usize).min(MAX_BODY),
        });
        let reading = shared.clone();
        // The reader ends with the connection: once the server sees this
        // client's writer close (`Drop`), it closes its side.
        std::thread::Builder::new()
            .name("syq-mux-reader".into())
            .spawn(move || reading.read_replies(reader))?;
        Ok(Self { shared })
    }

    /// Send a request, waiting first for a free slot when as many requests
    /// as both sides accept are waiting for their replies.
    pub(crate) fn request(&self, body: &[u8]) -> io::Result<Reply<'_>> {
        if body.is_empty() || body.len() > self.shared.max_request {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "a request of {} bytes is outside 1..={}",
                    body.len(),
                    self.shared.max_request
                ),
            ));
        }
        {
            let mut state = self.shared.lock();
            loop {
                if let Some(failure) = &state.failed {
                    return Err(failure.error());
                }
                if state.pending.len() + state.reserved < self.shared.max_streams {
                    break;
                }
                state = self
                    .shared
                    .slots
                    .wait(state)
                    .unwrap_or_else(|poison| poison.into_inner());
            }
            state.reserved += 1;
        }
        let (events, replies) = mpsc::channel();
        // Number requests in the order they are written, as the server
        // requires: under the writer, never waiting for a slot there.
        let mut writer = self.shared.writer.lock();
        let id = {
            let mut state = self.shared.lock();
            state.reserved -= 1;
            if let Some(failure) = &state.failed {
                let error = failure.error();
                drop(state);
                self.shared.slots.notify_all();
                return Err(error);
            }
            let id = state.next_id;
            state.next_id += 1;
            state.pending.insert(
                id,
                Pending {
                    events: Some(events),
                    credit: self.shared.window,
                },
            );
            id
        };
        let sent = Writer::send(&mut writer, Kind::Data { end: true }, id, body);
        drop(writer);
        if let Err(error) = sent {
            self.shared.fail(&error);
            return Err(error);
        }
        Ok(Reply {
            client: self,
            id,
            replies,
            granted: 0,
            done: false,
        })
    }

    /// Requests waiting for a slot or for their reply to end.
    pub(crate) fn pending(&self) -> usize {
        let state = self.shared.lock();
        state.pending.len() + state.reserved
    }

    /// Reply data received and not yet taken.
    pub(crate) fn buffered(&self) -> usize {
        self.shared.lock().buffered
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        // Replies borrow the client, so none is waiting.
        self.shared.writer.close();
    }
}

/// The reply to one request, read piece by piece. Dropping it before its
/// end cancels the request.
pub(crate) struct Reply<'a> {
    client: &'a Client,
    id: u64,
    replies: mpsc::Receiver<Event>,
    /// Bytes taken since the last credit grant.
    granted: u32,
    done: bool,
}

impl Reply<'_> {
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    /// The next piece of the reply, or None at its end. A failed request
    /// is an `Other` error with the server's text; a failed connection
    /// fails every request with its own error.
    pub(crate) fn next(&mut self) -> io::Result<Option<Vec<u8>>> {
        self.next_within(None)
            .map(|piece| piece.expect("waited without a timeout"))
    }

    /// As `next`, but None when nothing arrives within `timeout`.
    pub(crate) fn next_timeout(
        &mut self,
        timeout: Duration,
    ) -> io::Result<Option<Option<Vec<u8>>>> {
        self.next_within(Some(timeout))
    }

    fn next_within(&mut self, timeout: Option<Duration>) -> io::Result<Option<Option<Vec<u8>>>> {
        if self.done {
            return Ok(Some(None));
        }
        let event = match timeout {
            None => self.replies.recv().map_err(|_| ()),
            Some(timeout) => match self.replies.recv_timeout(timeout) {
                Err(mpsc::RecvTimeoutError::Timeout) => return Ok(None),
                other => other.map_err(|_| ()),
            },
        };
        match event {
            Ok(Event::Data(data)) => {
                self.took(data.len());
                Ok(Some(Some(data)))
            }
            Ok(Event::End) => {
                self.done = true;
                Ok(Some(None))
            }
            Ok(Event::Error(message)) => {
                self.done = true;
                Err(io::Error::other(message))
            }
            Ok(Event::Failed(failure)) => {
                self.done = true;
                Err(failure.error())
            }
            Err(()) => {
                self.done = true;
                Err(self.client.shared.failure())
            }
        }
    }

    /// Abandon the request.
    pub(crate) fn cancel(self) {}

    /// Release `len` taken bytes and, once half the window was taken, grant
    /// it back to the server.
    fn took(&mut self, len: usize) {
        let shared = &self.client.shared;
        let mut state = shared.lock();
        state.buffered -= len;
        self.granted += len as u32;
        if self.granted < shared.window.div_ceil(2) {
            return;
        }
        // A reply that ended needs no more room.
        let Some(pending) = state.pending.get_mut(&self.id) else {
            return;
        };
        pending.credit += self.granted;
        let grant = std::mem::take(&mut self.granted);
        drop(state);
        if let Err(error) = shared
            .writer
            .write(Kind::Credit, self.id, &grant.to_le_bytes())
        {
            shared.fail(&error);
        }
    }
}

impl Drop for Reply<'_> {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let shared = &self.client.shared;
        let waiting = {
            let mut state = shared.lock();
            match state.pending.get_mut(&self.id) {
                Some(pending) => {
                    pending.events = None;
                    true
                }
                None => false,
            }
        };
        // Nothing more is queued for this reply now: release what was.
        let mut queued = 0;
        while let Ok(event) = self.replies.try_recv() {
            if let Event::Data(data) = event {
                queued += data.len();
            }
        }
        shared.lock().buffered -= queued;
        if waiting {
            if let Err(error) = shared.writer.write(Kind::Cancel, self.id, &[]) {
                shared.fail(&error);
            }
        }
    }
}

/// One request a server is answering.
struct Stream {
    state: Mutex<StreamState>,
    changed: Condvar,
}

#[derive(Default)]
struct StreamState {
    /// Reply bytes the client has room for.
    credit: u32,
    /// The client cancelled the request or the connection ended.
    stopped: bool,
}

impl Stream {
    fn lock(&self) -> MutexGuard<'_, StreamState> {
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn stop(&self) {
        self.lock().stopped = true;
        self.changed.notify_all();
    }
}

/// How a server's handler sends one request's reply.
pub(crate) struct Responder {
    id: u64,
    stream: Arc<Stream>,
    writer: Arc<Writer>,
}

impl Responder {
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    /// Send reply data, in frames the client has room for. Fails once the
    /// request is cancelled or the connection ends: the handler should
    /// stop then.
    pub(crate) fn send(&mut self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            let len = {
                let mut state = self.stream.lock();
                while state.credit == 0 && !state.stopped {
                    state = self
                        .stream
                        .changed
                        .wait(state)
                        .unwrap_or_else(|poison| poison.into_inner());
                }
                if state.stopped {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        format!("request {} was cancelled", self.id),
                    ));
                }
                let len = data.len().min(state.credit as usize).min(SEND_CHUNK);
                state.credit -= len as u32;
                len
            };
            let (piece, rest) = data.split_at(len);
            self.writer
                .write(Kind::Data { end: false }, self.id, piece)?;
            data = rest;
        }
        Ok(())
    }

    /// Whether the client cancelled the request or the connection ended.
    pub(crate) fn cancelled(&self) -> bool {
        self.stream.lock().stopped
    }

    /// Wait up to `timeout` for the request to be cancelled; whether it was.
    pub(crate) fn wait_cancelled(&self, timeout: Duration) -> bool {
        let state = self.stream.lock();
        let (state, _) = self
            .stream
            .changed
            .wait_timeout_while(state, timeout, |state| !state.stopped)
            .unwrap_or_else(|poison| poison.into_inner());
        state.stopped
    }
}

/// Answers one request: the request's bytes, and where its reply goes.
/// Returning ends the reply, with `Err` as a failure.
pub(crate) type Handler = dyn Fn(Vec<u8>, &mut Responder) -> Result<(), String> + Send + Sync;

/// Serve a client's requests from `reader`, each on its own thread so that
/// none waits for another. `local` is what this side accepts and `peer`
/// what the client accepts. Returns once the client closed the connection
/// and every request's handler has returned, or with the error that failed
/// the connection; either way, every request still running is stopped.
pub(crate) fn serve(
    mut reader: impl Read,
    writer: impl Write + Send + 'static,
    local: StreamLimits,
    peer: StreamLimits,
    handler: Arc<Handler>,
) -> io::Result<()> {
    let writer = Arc::new(Writer::new(writer));
    let streams: Arc<Mutex<HashMap<u64, Arc<Stream>>>> = Arc::default();
    let mut handlers = Vec::new();
    let result = (|| {
        let mut last_id = 0;
        while let Some(header) = read_header(&mut reader)? {
            let id = header.id;
            match header.kind {
                Kind::Data { end: true } => {
                    if id <= last_id {
                        return Err(protocol_error(format_args!(
                            "request {id} does not follow request {last_id}"
                        )));
                    }
                    if header.body_len > local.stream_window as usize {
                        return Err(protocol_error(format_args!(
                            "a request of {} bytes exceeds the {} byte limit",
                            header.body_len, local.stream_window
                        )));
                    }
                    let running = streams.lock().unwrap().len();
                    if running >= usize::from(local.max_streams) {
                        return Err(protocol_error(format_args!(
                            "more than {} requests at once",
                            local.max_streams
                        )));
                    }
                    let body = read_body(&mut reader, header.body_len)?;
                    last_id = id;
                    let stream = Arc::new(Stream {
                        state: Mutex::new(StreamState {
                            credit: peer.stream_window,
                            stopped: false,
                        }),
                        changed: Condvar::new(),
                    });
                    streams.lock().unwrap().insert(id, stream.clone());
                    let mut responder = Responder {
                        id,
                        stream,
                        writer: writer.clone(),
                    };
                    let handler = handler.clone();
                    let streams = streams.clone();
                    let writer = writer.clone();
                    handlers.push(
                        std::thread::Builder::new()
                            .name("syq-mux-request".into())
                            .spawn(move || {
                                let result = handler(body, &mut responder);
                                // Free the slot before the client can see
                                // the end and send another request.
                                streams.lock().unwrap().remove(&id);
                                let _ = match result {
                                    Ok(()) => writer.write(Kind::End, id, &[]),
                                    Err(message) => {
                                        let mut end = message.len().min(MAX_ERROR_BODY);
                                        while !message.is_char_boundary(end) {
                                            end -= 1;
                                        }
                                        writer.write(Kind::Error, id, &message.as_bytes()[..end])
                                    }
                                };
                            })?,
                    );
                }
                Kind::Credit => {
                    let grant = read_body(&mut reader, 4)?;
                    let grant = u32::from_le_bytes(grant.try_into().expect("four bytes"));
                    if id > last_id {
                        return Err(protocol_error(format_args!(
                            "credit of {grant} for request {id}, which was never sent"
                        )));
                    }
                    if grant == 0 {
                        return Err(protocol_error(format_args!(
                            "a credit of 0 bytes for request {id}"
                        )));
                    }
                    // Credit for a reply that already ended crossed its end.
                    if let Some(stream) = streams.lock().unwrap().get(&id) {
                        let mut state = stream.lock();
                        state.credit = state
                            .credit
                            .checked_add(grant)
                            .filter(|credit| *credit <= peer.stream_window)
                            .ok_or_else(|| {
                                protocol_error(format_args!(
                                    "credit for request {id} exceeds its window"
                                ))
                            })?;
                        stream.changed.notify_all();
                    }
                }
                Kind::Cancel => {
                    if id > last_id {
                        return Err(protocol_error(format_args!(
                            "cancel of request {id}, which was never sent"
                        )));
                    }
                    // A cancel that crossed the reply's end has nothing to stop.
                    if let Some(stream) = streams.lock().unwrap().get(&id) {
                        stream.stop();
                    }
                }
                Kind::Data { end: false } => {
                    return Err(protocol_error("a request must be a single frame"))
                }
                Kind::End | Kind::Error => {
                    return Err(protocol_error(format_args!(
                        "a client may not send {:?} frames",
                        header.kind
                    )))
                }
            }
        }
        Ok(())
    })();
    for stream in streams.lock().unwrap().values() {
        stream.stop();
    }
    if result.is_err() {
        writer.close();
    }
    for handler in handlers {
        let _ = handler.join();
    }
    writer.close();
    result
}

#[cfg(test)]
mod tests;
