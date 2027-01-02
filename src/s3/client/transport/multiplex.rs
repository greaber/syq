//! Spread concurrent small objects over several HTTP/2 connections.
//!
//! The request tuner still decides how much work to admit. As that number
//! grows, grow both the number of independent TCP connections and the number
//! of streams on each one. An opening takes a request slot too. Don't queue
//! a burst behind a stalled handshake or a peer's stream limit.
use super::{
    ahead::Ready, ask, connect_to, http1, pool, ports, CaptureSmithyConnection, Config, Connect,
    ConnectTimedOut, ConnectionMetadata, ConnectorError, HttpResponse, SdkBody, Stream, TokioIo,
    CONNECT_TIMEOUT,
};
use crate::s3::{
    client::BODY_IDLE_TIMEOUT,
    stall::{Line, UploadInFlight},
    tuning::{FAR_SMALL_REQUESTS, FIRST_TRIP as SMALL, SHARED_ROUNDS},
};
use bytes::Bytes;
use http::{uri::Authority, Method, Request, Uri};
use http_body::Body;
use hyper_util::client::legacy::{
    self,
    connect::{capture_connection, Connection as _},
};
use std::{
    collections::HashMap,
    future::{poll_fn, Future},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
        Arc, Mutex, OnceLock,
    },
    task::{ready, Context, Poll},
    time::Duration,
};
use tokio::{sync::Notify, time::Instant};

// Don't pay for a separate pool when a handful of warm connections suffice.
const INDEPENDENT: usize = 8;
// Lookup connections can carry two rounds of reads while new ones establish
// TCP and TLS. Below this many names, too little work would remain for the
// read window to grow from sharing.
pub(super) const KEEP_LOOKUP_CONNECTIONS: usize = (SHARED_ROUNDS + 2) * FAR_SMALL_REQUESTS;
// The pool size for 4,096 requests once the protocol is known.
const MAX_PROBES: usize = 64;
// As in the usual pool, free connections that have been idle for 90 s.
const IDLE: Duration = Duration::from_secs(90);
/// The longest that a request waits for a stream of an open connection.
const SPARE: Duration = Duration::from_secs(1);

tokio::task_local! {
    static OBJECT_SIZE: u64;
    static NAMED_LOOKUP: bool;
    static CALLBACK: bool;
    // If the service chose HTTP/1.1, give the connection to hyper's usual
    // pool for this request. A connection already idle there may win.
    static HTTP1: (Authority, Mutex<Option<Box<Stream>>>);
}

/// Whole-object reads, their comparison HEADs and buffered PutObject
/// calls opt in. Streamed uploads stay on the ordinary path.
pub(in crate::s3) fn whole_object<F: Future>(
    size: u64,
    call: F,
) -> impl Future<Output = F::Output> {
    OBJECT_SIZE.scope(size, call)
}

pub(super) fn small_object() -> bool {
    OBJECT_SIZE.try_with(|&size| size <= SMALL).unwrap_or(false)
}

/// A long list of names can share connections for the source checks alone,
/// even before the sizes of the objects are known.
pub(in crate::s3) fn source_metadata<F: Future>(
    names: usize,
    check: F,
) -> impl Future<Output = F::Output> {
    NAMED_LOOKUP.scope(names > KEEP_LOOKUP_CONNECTIONS, check)
}

fn named_lookup() -> bool {
    NAMED_LOOKUP.try_with(|&many| many).unwrap_or(false)
}

/// A batch can share connections for a buffered PUT or a bounded first
/// GET, even before the callback knows the size of the whole object.
pub(in crate::s3) fn callback_request<F: Future>(
    batched: bool,
    call: F,
) -> impl Future<Output = F::Output> {
    CALLBACK.scope(batched, call)
}

pub(super) fn callback() -> bool {
    CALLBACK.try_with(|&batched| batched).unwrap_or(false) && !crate::s3::tuning::callback_retry()
}

pub(super) fn negotiated(uri: &Uri) -> Option<Stream> {
    if uri.scheme_str() != Some("https") {
        return None;
    }
    HTTP1
        .try_with(|(authority, stream)| {
            (uri.authority() == Some(authority))
                .then(|| stream.lock().unwrap().take().map(|stream| *stream))
                .flatten()
        })
        .ok()
        .flatten()
}

fn listing(request: &Request<SdkBody>) -> bool {
    request.method() == Method::GET
        && request
            .uri()
            .query()
            .is_some_and(|query| query.split('&').any(|pair| pair == "list-type=2"))
}

/// SigV4 uses the host without the default port when the SDK leaves
/// Host to the transport. Match that spelling in HTTP/2's :authority.
fn signed_authority(request: &mut Request<SdkBody>) -> Result<(), ConnectorError> {
    if request.uri().port_u16() == Some(443) && !request.headers().contains_key(http::header::HOST)
    {
        let mut parts = request.uri().clone().into_parts();
        parts.authority = Some(
            request
                .uri()
                .host()
                .unwrap()
                .parse()
                .map_err(|error: http::uri::InvalidUri| ConnectorError::user(error.into()))?,
        );
        *request.uri_mut() = Uri::from_parts(parts).map_err(|e| ConnectorError::user(e.into()))?;
    }
    Ok(())
}

/// Whether an upload of a whole file of `size` bytes can share a connection with others.
pub(in crate::s3) fn shares_upload(size: u64) -> bool {
    (1..=SMALL).contains(&size)
}

fn put_size<B>(request: &Request<B>) -> Option<usize> {
    if request.method() != Method::PUT {
        return None;
    }
    request
        .headers()
        .get(http::header::CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .parse::<usize>()
        .ok()
        .filter(|&size| shares_upload(size as u64))
}

fn can_share(request: &Request<SdkBody>, replacement: bool) -> bool {
    request.uri().scheme_str() == Some("https")
        && (short_object(
            request,
            small_object() || request.method() == Method::HEAD && named_lookup(),
            callback() || replacement,
        ) || listing(request))
        && shareable(request.headers())
}

/// The helper can group the same short operations, even when the last
/// hop uses HTTP/1.1. Callback reads need a single bounded first range.
pub(in crate::s3::client) fn short_object<B>(
    request: &Request<B>,
    whole: bool,
    batched: bool,
) -> bool {
    let headers = request.headers();
    match *request.method() {
        Method::GET if batched => {
            let mut values = headers.get_all(http::header::RANGE).iter();
            values
                .next()
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("bytes=0-"))
                .filter(|end| end.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|end| end.parse::<usize>().ok())
                .is_some_and(|end| end < crate::descriptor_copy::batch::BYTES)
                && values.next().is_none()
        }
        Method::GET | Method::HEAD => !headers.contains_key(http::header::RANGE) && whole,
        Method::PUT => {
            (whole || batched) && {
                put_size(request).is_some()
                    && !headers.contains_key("x-amz-copy-source")
                    && !headers.contains_key("x-goog-copy-source")
                    && !request.uri().query().is_some_and(|query| {
                        query.split('&').any(|pair| pair.starts_with("uploadId="))
                    })
            }
        }
        _ => false,
    }
}

// Never let HTTP/2 silently strip a signed header.
const ALONE: [&str; 6] = [
    "connection",
    "transfer-encoding",
    "keep-alive",
    "proxy-connection",
    "upgrade",
    "te",
];
pub(in crate::s3::client) fn shareable(headers: &http::HeaderMap) -> bool {
    !ALONE.iter().any(|name| headers.contains_key(*name))
}
/// Whether a request with the header `name` can share a connection with others.
pub(in crate::s3) fn shares_header(name: &str) -> bool {
    !ALONE.iter().any(|alone| alone.eq_ignore_ascii_case(name))
}

#[derive(Debug)]
pub(super) struct Pools {
    connect: Connect,
    pub(super) tls: Config,
    origins: Mutex<HashMap<Authority, Arc<Mutex<Origin>>>>,
}

/// A PUT may leave a free stream for a read while waiting for a less
/// busy connection. It mustn't consume the read's only wakeup.
#[derive(Default, Debug)]
struct Available {
    reads: Notify,
    uploads: Notify,
}

impl Available {
    fn wake(&self) {
        self.reads.notify_one();
        self.uploads.notify_one();
    }
}

/// Whether source checks tried to start a shared pool on this origin.
#[derive(Default, Debug, PartialEq, Eq)]
enum SourceOffers {
    #[default]
    None,
    Tried,
    /// Keep the working streams, but don't try a new handshake on each
    /// check or when the copy moves on to reading the files.
    Failed,
}

#[derive(Default, Debug)]
struct Origin {
    active: usize,
    opening: usize,
    /// Check again for ready sockets at this many active requests.
    look_again: usize,
    http1: bool,
    source_offers: SourceOffers,
    sweeping: bool,
    available: Arc<Available>,
    setup: Duration,
    ready: Vec<Arc<Socket>>,
}

enum Choice {
    Full,
    /// There is room, but most connections have yet to advertise theirs.
    Wait,
    Ready(Arc<Socket>),
}

impl Origin {
    fn use_http1(&mut self) {
        self.http1 = true;
        self.ready.clear();
        self.available.reads.notify_waiters();
        self.available.uploads.notify_waiters();
    }

    fn release(&self, socket: &Socket) {
        socket.busy.fetch_sub(1, Relaxed);
        socket.idle.store(false, Relaxed);
        self.available.wake();
    }

    /// Read the live SETTINGS value even on a connection idle since the
    /// previous request. It can fall to zero between two requests.
    fn best(&mut self, upload: bool) -> Choice {
        self.ready.retain(|socket| !socket.retired.load(Relaxed));
        let mut best = None;
        let mut least = usize::MAX;
        let mut starting = 0;
        for socket in &self.ready {
            // Reading the peer's limit takes the connection lock. Only
            // take it if the connection could improve on our choice.
            let busy = socket.busy.load(Relaxed);
            if busy >= least {
                continue;
            }
            let limit = socket.sender.current_max_send_streams();
            if busy < limit {
                best = Some(socket);
                least = busy;
                if busy == 0 {
                    break;
                }
            } else if busy == 1 && limit == 1 && !socket.responded.load(Relaxed) {
                starting += 1;
            }
        }
        let Some(socket) = best else {
            return Choice::Full;
        };
        // The listing can be the only connection with a known stream
        // limit for a round trip. Don't queue many windows of uploads
        // there while most of the other connections await SETTINGS.
        // When the least busy choice has more than twice the average
        // load, the scan above checked every socket with one upload.
        if upload
            && starting > self.ready.len() / 2
            && least > self.active.div_ceil(self.ready.len()).saturating_mul(2)
        {
            Choice::Wait
        } else {
            Choice::Ready(socket.clone())
        }
    }
    /// The first TCP window fits only a few small uploads. Before
    /// queueing more on each connection, use one that is already
    /// open. The first regular connection starts the idle sweep.
    fn spread_uploads(&mut self, ready: impl FnOnce() -> Option<(Arc<Socket>, Duration)>) {
        if self.active < self.look_again
            || self.ready.is_empty()
            || self.active < (self.ready.len() + self.opening).saturating_mul(3)
        {
            return;
        }
        if let Some((socket, setup)) = ready() {
            // Openings normally reserve the first stream. Let best()
            // check the peer's current limit even for this one.
            socket.busy.store(0, Relaxed);
            self.attach(socket, setup);
        } else {
            // Other handshakes may still finish. Check again as the
            // burst grows without scanning the pool for every request.
            self.look_again = self.active.saturating_mul(2);
        }
    }
    fn attach(&mut self, socket: Arc<Socket>, setup: Duration) {
        self.setup = setup;
        let _ = socket.available.set(self.available.clone());
        self.ready.push(socket);
        self.available.wake();
    }

    fn add(origin: &Arc<Mutex<Self>>, socket: Arc<Socket>, setup: Duration) {
        let mut state = origin.lock().unwrap();
        state.opening -= 1;
        if state.http1 {
            return;
        }
        state.attach(socket, setup);
        if state.sweeping {
            return;
        }
        state.sweeping = true;
        let weak = Arc::downgrade(origin);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(IDLE).await;
                let Some(origin) = weak.upgrade() else { return };
                let mut state = origin.lock().unwrap();
                state.ready.retain(|socket| {
                    socket.busy.load(Relaxed) > 0 || !socket.idle.swap(true, Relaxed)
                });
                if state.ready.is_empty() {
                    state.sweeping = false;
                    return;
                }
            }
        });
    }
}

#[derive(Debug)]
pub(super) struct Socket {
    /// Only wake the pool once a request has claimed this connection.
    available: OnceLock<Arc<Available>>,
    sender: h2::client::SendRequest<UploadData>,
    responded: AtomicBool,
    busy: AtomicUsize,
    retired: AtomicBool,
    idle: AtomicBool,
    tcp: Option<super::Socket>,
}

pub(super) struct Turn {
    origin: Arc<Mutex<Origin>>,
    socket: Option<Arc<Socket>>,
    opening: Option<Arc<Pools>>,
    wait: Option<(Arc<Available>, Duration)>,
    replacement: bool,
    /// A source check or a read using the pool started by those checks.
    by_name: bool,
    /// Once the request has been submitted, abandoning it can mean the
    /// connection has stalled. A retry must get a different one.
    pending: bool,
}

impl Pools {
    pub(super) fn new(connect: Connect) -> Self {
        Self {
            connect,
            tls: Config::default(),
            origins: Mutex::default(),
        }
    }

    pub(super) fn choose(self: &Arc<Self>, request: &Request<SdkBody>) -> Option<Turn> {
        let extra_reads = match self.connect.ahead.named_files() {
            Some(files) if request.method() == Method::GET && !callback() && !listing(request) => {
                Some(files.saturating_sub(KEEP_LOOKUP_CONNECTIONS))
            }
            _ => None,
        };
        // A replacement may request even a tiny object by range. Once
        // small reads have grown the request window, opening a connection
        // per replacement could cost hundreds of handshakes.
        let replacement =
            extra_reads.is_some() && request.headers().contains_key(http::header::RANGE);
        if !can_share(request, replacement) {
            return None;
        }
        let authority = request.uri().authority()?;
        let origin = self
            .origins
            .lock()
            .unwrap()
            .entry(authority.clone())
            .or_default()
            .clone();
        let mut state = origin.lock().unwrap();
        // An initial ListObjectsV2 can negotiate the protocol before the
        // burst of objects it discovers. Never put a later page behind
        // data requests. Of listings made apart, only the first page of a copy comes here.
        let list = listing(request);
        if state.http1 || (list && state.active != 0) {
            return None;
        }
        if request.method() == Method::PUT {
            state.spread_uploads(|| self.prepared(request.uri()));
        }
        let best = state.best(request.method() == Method::PUT);
        // A filter can leave just a few reads after many source checks.
        // Like comparison HEADs and replacements, these can use an existing
        // pool but do not probe for HTTP/2 themselves.
        let lookup = request.method() == Method::HEAD && named_lookup();
        let short_plan = extra_reads == Some(0);
        let needs_pool = replacement || short_plan || request.method() == Method::HEAD && !lookup;
        if needs_pool && state.ready.is_empty() {
            return None;
        }
        if list && matches!(best, Choice::Full) && !self.connect.ahead.first_of_copy(request.uri())
        {
            return None;
        }
        let by_name = lookup
            || (state.source_offers != SourceOffers::None
                && request.method() != Method::PUT
                && !list
                && !callback());
        state.active += 1;
        let mut turn = Turn {
            origin: origin.clone(),
            socket: None,
            opening: None,
            wait: None,
            replacement,
            by_name,
            pending: false,
        };
        // After the first lookup connection, don't wait for busy
        // streams or open a new connection just because they are full.
        // The usual pool can reuse connections from earlier checks.
        // With no free port, first_free can still take a spare stream.
        let reuse_only = if by_name && state.source_offers == SourceOffers::Failed {
            true
        } else if lookup {
            // A second connection is worth a handshake only if it can
            // do more than the ordinary connections we started with.
            match &best {
                Choice::Ready(socket) => socket.sender.current_max_send_streams() <= INDEPENDENT,
                _ => !state.ready.is_empty(),
            }
        } else {
            // Without a prepared count (for example with retries off),
            // retain the usual threshold for the first few reads.
            replacement
                || short_plan
                || (by_name && extra_reads.is_none() && state.active <= INDEPENDENT)
        };
        if reuse_only && !matches!(best, Choice::Ready(_)) {
            return Some(turn);
        }
        // A square pool gives 16 paths for 256 requests and 64 for 4096.
        // When the peer allows fewer streams, open enough for its limit.
        let paths = state.ready.len() + state.opening;
        // The initial limit of one lets a connection send the first
        // request safely. Until SETTINGS or a reply confirms a limit,
        // don't turn that provisional value into a socket per object.
        // A connection opened ahead may be ready for its first request
        // while the peer's SETTINGS are still on the way.
        let mut opening = state.opening != 0 || matches!(best, Choice::Wait);
        let limit = if matches!(best, Choice::Full) {
            state
                .ready
                .iter()
                .filter_map(|s| {
                    let limit = s.sender.current_max_send_streams();
                    let known = limit != 1 || s.responded.load(Relaxed);
                    opening |= !known;
                    known.then_some(limit)
                })
                .max()
        } else {
            None
        };
        let square = paths.saturating_mul(paths);
        let spread = square < state.active;
        let grow = if state.ready.is_empty() {
            // A batch without a listing can offer HTTP/2 on several
            // connections at once. Try the ordinary pool first but
            // cap the estimate since some connections may be gone.
            if state.active > INDEPENDENT && (callback() || extra_reads.is_some()) {
                let connected = self.connect.ahead.connections(request.uri());
                // For known batches, use the same spread as an established
                // pool, counting the extra work we expect after setup too.
                paths < MAX_PROBES
                    && state.active > connected.min(MAX_PROBES)
                    && extra_reads.is_none_or(|left| spread || square < left)
            } else {
                (list || state.active > INDEPENDENT) && state.opening == 0
            }
        } else if spread && !reuse_only {
            true
        } else if let Some(limit) = limit {
            limit > 0 && (!opening || paths.saturating_mul(limit) < state.active)
        } else {
            false
        };
        if grow {
            if lookup {
                state.source_offers = SourceOffers::Tried;
            }
            state.opening += 1;
            turn.opening = Some(self.clone());
        } else if let Choice::Ready(socket) = best {
            socket.busy.fetch_add(1, Relaxed);
            turn.socket = Some(socket);
        } else if !state.ready.is_empty() && opening {
            // A whole burst needn't open one HTTP/1.1 connection per
            // request while its HTTP/2 connections are still on the way.
            turn.wait = Some((state.available.clone(), (2 * state.setup).min(SPARE)));
        }
        Some(turn)
    }

    fn prepared(&self, uri: &Uri) -> Option<(Arc<Socket>, Duration)> {
        while let Some((socket, setup)) = self.connect.ahead.shared(uri) {
            if !socket.retired.load(Relaxed) {
                return Some((socket, setup));
            }
        }
        None
    }
    pub(super) async fn open(&self, uri: Uri) -> Result<(Ready, Duration), ConnectorError> {
        if let Some((socket, setup)) = self.prepared(&uri) {
            return Ok((Ready::Shared(socket), setup));
        }
        let started = Instant::now();
        let stream = connect_to(
            uri,
            self.connect.tcp.clone(),
            self.connect.https.clone(),
            Some(self.tls.clone()),
        )
        .await
        .map_err(ConnectorError::io)?;
        let ready = Ready::start(stream).await?;
        Ok((ready, started.elapsed()))
    }
}

/// The same request again, unless its body can only be read once.
fn copy(request: &Request<SdkBody>) -> Option<Request<SdkBody>> {
    let mut copy = Request::new(request.body().try_clone()?);
    *copy.method_mut() = request.method().clone();
    *copy.uri_mut() = request.uri().clone();
    *copy.version_mut() = request.version();
    *copy.headers_mut() = request.headers().clone();
    *copy.extensions_mut() = request.extensions().clone();
    Some(copy)
}
/// Tell whoever wants to know that the request has to wait for want of a port.
fn note_wait(request: &Request<SdkBody>) {
    if let Some(ports::Waited(waited)) = request.extensions().get() {
        waited.store(true, Relaxed);
    }
}
/// Whoever has waited for a stream or a port keeps the mark.
fn marked(mut response: HttpResponse, held: bool) -> HttpResponse {
    if held {
        response.add_extension(ports::Held);
    }
    response
}
/// What came of a request that had no stream.
enum Free {
    /// The usual pool had a connection for it.
    Sent(HttpResponse),
    /// A stream was free before that.
    Stream(Request<SdkBody>, Arc<Socket>),
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut state = self.origin.lock().unwrap();
        state.active -= 1;
        if self.opening.is_some() {
            state.opening -= 1;
        }
        if let Some(socket) = &self.socket {
            if self.pending {
                socket.retired.store(true, Relaxed);
            }
            state.release(socket);
        }
    }
}

impl Turn {
    async fn spare(
        &self,
        available: Arc<Available>,
        wait: Duration,
        upload: bool,
    ) -> Option<Arc<Socket>> {
        let deadline = Instant::now() + wait;
        let queue = if upload {
            &available.uploads
        } else {
            &available.reads
        };
        loop {
            let changed = queue.notified();
            {
                let mut state = self.origin.lock().unwrap();
                if state.http1 {
                    return None;
                }
                // At the deadline prefer even a busy connection with
                // room over starting a new HTTP/1.1 handshake.
                let expired = Instant::now() >= deadline;
                if let Choice::Ready(socket) = state.best(upload && !expired) {
                    socket.busy.fetch_add(1, Relaxed);
                    // Pass the wakeup on while more requests might fit.
                    queue.notify_one();
                    return Some(socket);
                }
                if expired {
                    return None;
                }
            }
            let _ = tokio::time::timeout_at(deadline, changed).await;
        }
    }

    /// Send the request over the usual pool, which may have to open a connection. While there
    /// is no port for one, take what is free first: a stream, a connection of that pool, or a
    /// port. `held` tells that there was none a moment ago.
    async fn first_free(
        &self,
        mut request: Request<SdkBody>,
        usual: &legacy::Client<Connect, SdkBody>,
        reuse: Option<pool::Wait>,
        held: bool,
    ) -> Result<Free, ConnectorError> {
        use crate::s3::stall::waits_for_port;
        let available = self.origin.lock().unwrap().available.clone();
        let upload = request.method() == Method::PUT;
        let stream = |wait| self.spare(available.clone(), wait, upload);
        let alone = self.is_alone();
        let again = if alone { None } else { copy(&request) };
        let Some(again) = again else {
            // The usual pool does not give back a request that can only be read once.
            if held && !alone {
                let _waits = waits_for_port();
                if let Some(socket) = stream(SPARE).await {
                    return Ok(Free::Stream(request, socket));
                }
            }
            let response = http1(usual, request, reuse, alone).await;
            return response.map(Free::Sent);
        };
        let (began, waits) = (Instant::now(), ports::Waits::default());
        let connection = capture_connection(&mut request);
        let response = ask(
            usual,
            request,
            connection.clone(),
            reuse,
            Some(Some(waits.clone())),
        );
        let instead = None;
        tokio::pin!(response, instead);
        let mut seen = 0;
        // This looks at what is the case now. An `await` can put that off, as Tokio makes a
        // task pause that does much at a time, and the request must not be sent twice.
        let first = poll_fn(|cx| {
            if let Poll::Ready(response) = response.as_mut().poll(cx) {
                // It must not be told of the stream that the request may wait for below.
                instead.set(None);
                return Poll::Ready(Err(response));
            }
            // Once it has got a port, it must keep to that, which would be held for a minute.
            let sent = connection.connection_metadata().is_some();
            if sent || !waits.is_waiting() {
                // It may have been told of a free stream. That is for another then.
                instead.set(None);
                return Poll::Pending;
            }
            // It takes a while to find no port. If the usual pool has got a connection for this
            // request meanwhile, the next poll takes that one.
            let changes = waits.changes();
            if changes != seen {
                seen = changes;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            if instead.is_none() {
                instead.set(Some(stream(ports::LONGEST)));
            }
            instead.as_mut().as_pin_mut().unwrap().poll(cx).map(Ok)
        });
        match first.await {
            Ok(Some(socket)) => Ok(Free::Stream(again, socket)),
            // The pool has HTTP/1.1 only by now, or no stream was free for long.
            Ok(None) => response.await.map(Free::Sent),
            // There has been no port for long, or the pool gave it a dead connection. Streams
            // may still become free.
            Err(Err(error)) if ports::is_shortage(&error) && !self.is_alone() => {
                note_wait(&again);
                let _waits = waits_for_port();
                let left = ports::LONGEST.saturating_sub(began.elapsed());
                let socket = stream(left).await;
                let socket = socket.map(|socket| Free::Stream(again, socket));
                socket.ok_or(error)
            }
            Err(response) => response.map(Free::Sent),
        }
    }

    /// Whether no other connection has streams. If one has, but all are in use, the
    /// request must not only wait for a port, as there are hardly any connections for
    /// HTTP/1.1 that others could give back.
    fn is_alone(&self) -> bool {
        let state = self.origin.lock().unwrap();
        state.http1 || (state.ready.iter()).all(|socket| socket.retired.load(Relaxed))
    }

    pub(super) async fn send(
        mut self,
        mut request: Request<SdkBody>,
        usual: legacy::Client<Connect, SdkBody>,
        reuse: Option<pool::Wait>,
    ) -> Result<HttpResponse, ConnectorError> {
        if let Some((available, wait)) = self.wait.take() {
            self.socket = self
                .spare(available, wait, request.method() == Method::PUT)
                .await;
        }
        let opened = match &self.opening {
            Some(pools) => {
                let open = Box::pin(pools.open(request.uri().clone()));
                let opened = tokio::time::timeout(CONNECT_TIMEOUT, open)
                    .await
                    .unwrap_or_else(|_| Err(ConnectorError::timeout(ConnectTimedOut.into())));
                Some(opened)
            }
            None => None,
        };
        let error = opened.as_ref().and_then(|result| result.as_ref().err());
        let mut held = error.is_some_and(|error| ports::is_shortage(error));
        if held || (error.is_some() && self.by_name) {
            // Go on without another connection.
            let pools = self.opening.take().unwrap();
            let mut state = self.origin.lock().unwrap();
            state.opening -= 1;
            if !held {
                // Offering HTTP/2 is optional. No request has been sent yet.
                // Use a spare stream or the usual pool. If there is no
                // shared connection, stop probing this origin.
                state.source_offers = SourceOffers::Failed;
                if let Choice::Ready(socket) = state.best(false) {
                    socket.busy.fetch_add(1, Relaxed);
                    self.socket = Some(socket);
                } else if state.ready.is_empty() && state.opening == 0 {
                    state.use_http1();
                    drop(state);
                    pools.connect.ahead.http1(request.uri());
                }
            }
        } else if let (Some(opened), Some(pools)) = (opened, &self.opening) {
            let (ready, setup) = opened?;
            let socket = match ready {
                Ready::Shared(socket) => {
                    let ahead = &pools.connect.ahead;
                    ahead.http2(request.uri(), Socket::streams(&socket));
                    socket
                }
                Ready::Single(stream) => {
                    pools.connect.ahead.http1(request.uri());
                    self.origin.lock().unwrap().use_http1();
                    let handoff = (
                        request.uri().authority().unwrap().clone(),
                        Mutex::new(Some(stream)),
                    );
                    let response = http1(&usual, request, reuse, true);
                    return HTTP1.scope(handoff, response).await;
                }
            };
            Origin::add(&self.origin, socket.clone(), setup);
            self.opening = None;
            self.socket = Some(socket);
        }
        if held {
            note_wait(&request);
        }
        let (socket, mut sender, streams) = loop {
            let socket = match &self.socket {
                Some(socket) => socket,
                None => {
                    let first = self.first_free(request, &usual, reuse.clone(), held);
                    match first.await? {
                        Free::Sent(response) => return Ok(marked(response, held)),
                        Free::Stream(again, socket) => {
                            (request, held) = (again, true);
                            self.socket.insert(socket)
                        }
                    }
                }
            };
            // A closed connection can be replaced only before submission.
            // Once send_request succeeds the S3 retry policy owns any error.
            let mut sender = socket.sender.clone();
            let ready = poll_fn(|cx| sender.poll_ready(cx)).await;
            let streams = sender.current_max_send_streams();
            let drained = ready.is_err() || streams == 0;
            if drained {
                socket.retired.store(true, Relaxed);
            }
            if !drained {
                break (socket, sender, streams);
            }
            // If a replacement loses its spare stream before submission,
            // go through first_free as if all streams had been busy.
            // A substitute from first_free already waited for a port
            // (held), so don't restart that wait.
            if self.replacement && !held {
                self.origin.lock().unwrap().release(socket);
                self.socket = None;
                continue;
            }
            let patience = self.replacement || self.is_alone();
            let response = http1(&usual, request, reuse, patience).await?;
            return Ok(marked(response, held));
        };
        if let Some(capture) = request.extensions().get::<CaptureSmithyConnection>() {
            let weak = Arc::downgrade(socket);
            capture.set_connection_retriever(move || {
                let socket = weak.upgrade()?;
                let poison = move || socket.retired.store(true, Relaxed);
                Some(
                    ConnectionMetadata::builder()
                        .proxied(false)
                        .poison_fn(poison)
                        .build(),
                )
            });
        }
        // Keep credentials out of the connection's HPACK dynamic table.
        for name in [
            "authorization",
            "x-amz-security-token",
            "x-amz-server-side-encryption-customer-key",
            "x-goog-encryption-key",
        ] {
            if let Some(value) = request.headers_mut().get_mut(name) {
                value.set_sensitive(true);
            }
        }
        let upload = put_size(&request);
        let metadata = request.method() == Method::HEAD;
        signed_authority(&mut request)?;
        self.pending = true;
        *request.version_mut() = http::Version::HTTP_2;
        let in_flight = request.extensions().get::<UploadInFlight>().cloned();
        if let (Some(in_flight), Some(tcp)) = (&in_flight, &socket.tcp) {
            in_flight.goes_by(Line::Shared(tcp.clone()), upload.is_none());
        }
        let (head, body) = request.into_parts();
        let failure = |error: h2::Error| ConnectorError::io(error.into());
        let (response, mut stream) = sender
            .send_request(Request::from_parts(head, ()), upload.is_none())
            .map_err(failure)?;
        let response = if let Some(size) = upload {
            put(&mut stream, body, response, (size, in_flight)).await?
        } else {
            response.await.map_err(failure)?
        };
        let rejected = (upload.is_some() && !response.status().is_success()).then_some(stream);
        // Even doubling should add at most about one connection per
        // eight requests. A very small stream limit buys little sharing.
        if upload.is_none()
            && !metadata
            && response.status().is_success()
            && streams >= 8
            && socket.busy.load(Relaxed) > 1
            && small_object()
        {
            crate::s3::tuning::shared_read();
        }
        socket.responded.store(true, Relaxed);
        // For HEAD, Content-Length describes the object.
        // Preserve the header but report an empty body to the SDK.
        let remaining = if metadata {
            Some(0)
        } else {
            response
                .headers()
                .get(http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok()?.parse().ok())
        };
        let mut response = response;
        if held {
            response.extensions_mut().insert(ports::Held);
        }
        HttpResponse::try_from(response.map(|body| {
            SdkBody::from_body_1_x(Answer {
                body,
                rejected,
                remaining,
                data_done: false,
                turn: self,
            })
        }))
        .map_err(|error| ConnectorError::other(error.into(), None))
    }
}

/// Queuing a DATA frame doesn't mean the stream is making progress.
/// Use the bytes taken by the driver to time out a stalled upload.
struct UploadData(Bytes, Arc<Taken>);
/// What the driver has taken of an upload.
struct Taken {
    bytes: AtomicUsize,
    size: usize,
    in_flight: Option<UploadInFlight>,
}
impl bytes::Buf for UploadData {
    fn remaining(&self) -> usize {
        self.0.len()
    }
    fn chunk(&self) -> &[u8] {
        &self.0
    }
    fn advance(&mut self, n: usize) {
        self.0.advance(n);
        let taken = self.1.bytes.fetch_add(n, Relaxed) + n;
        if let Some(upload) = self.1.in_flight.as_ref().filter(|_| taken == self.1.size) {
            upload.is_whole();
        }
    }
}

/// Preserve a service rejection even if it resets the stream immediately
/// afterwards.
async fn put(
    stream: &mut h2::SendStream<UploadData>,
    mut body: SdkBody,
    mut response: h2::client::ResponseFuture,
    (size, in_flight): (usize, Option<UploadInFlight>),
) -> Result<http::Response<h2::RecvStream>, ConnectorError> {
    use futures_util::FutureExt;
    let failure = |error: h2::Error| ConnectorError::io(error.into());
    let sent = Arc::new(Taken {
        bytes: AtomicUsize::new(0),
        size,
        in_flight,
    });
    let send = async {
        // These bodies are already buffered and at most SMALL bytes.
        // Leave flow control and splitting frames to h2.
        loop {
            let frame = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await;
            let done = frame.is_none() || body.is_end_stream();
            let data = match frame {
                None => Bytes::new(),
                Some(frame) => frame
                    .map_err(ConnectorError::user)?
                    .into_data()
                    .map_err(|_| ConnectorError::user("unexpected upload trailers".into()))?,
            };
            stream
                .send_data(UploadData(data, sent.clone()), done)
                .map_err(failure)?;
            if done {
                break;
            }
        }
        // A peer can cut the stream count or stop granting credit at
        // any point. Bound inactivity, never the total upload duration
        // or the service's response time after all bytes have gone.
        let mut last = sent.bytes.load(Relaxed);
        while last < size {
            tokio::time::sleep(BODY_IDLE_TIMEOUT).await;
            let now = sent.bytes.load(Relaxed);
            if now == last {
                return Err(ConnectorError::timeout(
                    "HTTP/2 upload stopped making progress".into(),
                ));
            }
            last = now;
        }
        Ok(())
    };
    let response = tokio::select! {
        biased;
        received = &mut response => received,
        result = send => match result {
            Ok(()) => response.await,
            // A response can arrive between polling it and the send
            // failing on the reset. Check it once more in that case.
            Err(error) => response.now_or_never().ok_or(error)?,
        }
    }
    .map_err(failure)?;
    // h2 can still have DATA queued when the service replies, even
    // when it has read the entire request from the body. The driver
    // counts only bytes that made it past flow control.
    if response.status().is_success() && sent.bytes.load(Relaxed) < size {
        return Err(super::AcceptedEarly::error(response.headers()));
    }
    Ok(response)
}

impl Socket {
    /// Tells how many requests the peer allows at once now, as long as this is open.
    fn streams(this: &Arc<Self>) -> impl Fn() -> usize + Send + use<> {
        let socket = Arc::downgrade(this);
        move || {
            let open = socket.upgrade();
            let open = open.filter(|socket| !socket.retired.load(Relaxed));
            open.map_or(0, |socket| socket.sender.current_max_send_streams())
        }
    }
    pub(super) async fn start(stream: Stream) -> Result<Arc<Self>, ConnectorError> {
        let tcp = super::Socket::of(&stream.connected());
        let (sender, mut driver) = h2::client::Builder::new()
            .enable_push(false)
            .initial_max_send_streams(1)
            .initial_connection_window_size(5 << 20)
            .initial_window_size(2 << 20)
            .handshake(TokioIo::new(stream))
            .await
            .map_err(|error| ConnectorError::io(error.into()))?;
        let socket = Arc::new(Self {
            available: OnceLock::new(),
            sender,
            responded: AtomicBool::new(false),
            busy: AtomicUsize::new(1),
            retired: AtomicBool::new(false),
            idle: AtomicBool::new(false),
            tcp,
        });
        let weak = Arc::downgrade(&socket);
        let mut limit = 1;
        tokio::spawn(poll_fn(move |cx| {
            let result = Pin::new(&mut driver).poll(cx);
            if let Some(socket) = weak.upgrade() {
                if result.is_ready() {
                    socket.retired.store(true, Relaxed);
                } else {
                    let now = socket.sender.current_max_send_streams();
                    if now > limit {
                        if let Some(available) = socket.available.get() {
                            available.wake();
                        }
                    }
                    limit = now;
                }
            }
            result
        }));
        Ok(socket)
    }
}

/// Keep the stream counted through the response body and release it on
/// cancellation, even when the caller never reads it.
struct Answer {
    body: h2::RecvStream,
    rejected: Option<h2::SendStream<UploadData>>,
    remaining: Option<u64>,
    data_done: bool,
    turn: Turn,
}
impl Drop for Answer {
    fn drop(&mut self) {
        self.turn.pending = !self.body.is_end_stream();
        // A service can reject a PUT without granting any more credit
        // or resetting the stream. Cancel queued DATA after the SDK has
        // finished with the error body, so the stream slot is reusable.
        if let Some(stream) = &mut self.rejected {
            stream.send_reset(h2::Reason::CANCEL);
        }
    }
}
impl http_body::Body for Answer {
    type Data = Bytes;
    type Error = h2::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        if !self.data_done {
            if let Some(data) = ready!(self.body.poll_data(cx)) {
                let data = data?;
                self.body.flow_control().release_capacity(data.len())?;
                self.remaining = self.remaining.map(|n| n.saturating_sub(data.len() as u64));
                return Poll::Ready(Some(Ok(http_body::Frame::data(data))));
            }
            self.data_done = true;
        }
        Poll::Ready(
            ready!(self.body.poll_trailers(cx))
                .map(|h| h.map(http_body::Frame::trailers))
                .transpose(),
        )
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
    fn size_hint(&self) -> http_body::SizeHint {
        self.remaining
            .map(http_body::SizeHint::with_exact)
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests;
