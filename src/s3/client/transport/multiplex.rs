//! Spread concurrent small objects over several HTTP/2 connections.
//!
//! The request tuner still decides how much work to admit. As that number
//! grows, grow both the number of independent TCP connections and the number
//! of streams on each one. An opening takes a request slot too. Don't queue
//! a burst behind a stalled handshake or a peer's stream limit.
use super::{
    ahead::Ready, connect_to, http1, pool, CaptureSmithyConnection, Config, Connect,
    ConnectTimedOut, ConnectionMetadata, ConnectorError, HttpResponse, SdkBody, Stream, TokioIo,
    CONNECT_TIMEOUT,
};
use crate::s3::{client::BODY_IDLE_TIMEOUT, tuning::FIRST_TRIP as SMALL};
use bytes::Bytes;
use http::{uri::Authority, Method, Request, Uri};
use http_body::Body;
use hyper_util::client::legacy;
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
// A warm connection can take a full HTTP/2 DATA frame, a little
// more than fits in the first TCP window on a new connection.
const WARM_PUT: u64 = 16 * 1024;
// As in the usual pool, free connections that have been idle for 90 s.
const IDLE: Duration = Duration::from_secs(90);

tokio::task_local! {
    static OBJECT_SIZE: u64;
    // If the service chose HTTP/1.1, give the connection to hyper's usual
    // pool for this request. A connection already idle there may win.
    static HTTP1: (Authority, Mutex<Option<Box<Stream>>>);
}

/// Whole-object reads, their comparison HEADs and buffered PutObject
/// calls opt in. Ranges and streamed uploads stay on the ordinary path.
pub(in crate::s3) fn whole_object<F: Future>(
    size: u64,
    call: F,
) -> impl Future<Output = F::Output> {
    OBJECT_SIZE.scope(size, call)
}

pub(super) fn small_object() -> bool {
    OBJECT_SIZE.try_with(|&size| size <= SMALL).unwrap_or(false)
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

fn put_size(request: &Request<SdkBody>) -> Option<usize> {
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
        .filter(|&size| (1..=WARM_PUT as usize).contains(&size))
}

fn buffered_upload(request: &Request<SdkBody>) -> bool {
    let Some(length) = put_size(request) else {
        return false;
    };
    // A data helper only knows that a small object fits in the first
    // window. For a larger one require the exact whole-object size.
    if length <= SMALL as usize {
        return small_object();
    }
    OBJECT_SIZE
        .try_with(|&n| n == length as u64)
        .unwrap_or(false)
}

fn eligible(request: &Request<SdkBody>) -> bool {
    if request.uri().scheme_str() != Some("https") {
        return false;
    }
    let headers = request.headers();
    let small = match *request.method() {
        Method::GET | Method::HEAD => !headers.contains_key(http::header::RANGE) && small_object(),
        Method::PUT => {
            buffered_upload(request)
                && !headers.contains_key("x-amz-copy-source")
                && !request
                    .uri()
                    .query()
                    .is_some_and(|query| query.split('&').any(|pair| pair.starts_with("uploadId=")))
        }
        _ => false,
    };
    // Never let HTTP/2 silently strip a signed header.
    (small || listing(request))
        && ![
            "connection",
            "transfer-encoding",
            "keep-alive",
            "proxy-connection",
            "upgrade",
            "te",
        ]
        .iter()
        .any(|name| headers.contains_key(*name))
}

#[derive(Debug)]
pub(super) struct Pools {
    connect: Connect,
    pub(super) tls: Config,
    origins: Mutex<HashMap<Authority, Arc<Mutex<Origin>>>>,
}

#[derive(Default, Debug)]
struct Origin {
    active: usize,
    opening: usize,
    /// Check again for ready sockets at this many active requests.
    look_again: usize,
    http1: bool,
    sweeping: bool,
    available: Arc<Notify>,
    setup: Duration,
    ready: Vec<Arc<Socket>>,
}

impl Origin {
    /// Read the live SETTINGS value even on a connection idle since the
    /// previous request. It can fall to zero between two requests.
    fn best(&mut self, larger: bool) -> Option<Arc<Socket>> {
        self.ready.retain(|socket| !socket.retired.load(Relaxed));
        let mut best = None;
        let mut least = if larger {
            // Use the same square rule as for opening connections,
            // counting only those that can carry the larger PUTs.
            let paths = self
                .ready
                .iter()
                .filter(|s| s.can_share_larger_put())
                .count();
            if paths < 2 {
                return None;
            }
            paths
        } else {
            usize::MAX
        };
        for socket in &self.ready {
            // Reading the peer's limit takes the connection lock. Only
            // take it if the connection could improve on our choice.
            let busy = socket.busy.load(Relaxed);
            if busy < least
                && (!larger || socket.can_share_larger_put())
                && busy < socket.sender.current_max_send_streams()
            {
                best = Some(socket);
                least = busy;
                if busy == 0 {
                    break;
                }
            }
        }
        best.cloned()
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
        self.available.notify_one();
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
    available: OnceLock<Arc<Notify>>,
    sender: h2::client::SendRequest<UploadData>,
    responded: AtomicBool,
    credit: Arc<Credit>,
    busy: AtomicUsize,
    retired: AtomicBool,
    idle: AtomicBool,
}

pub(super) struct Turn {
    origin: Arc<Mutex<Origin>>,
    socket: Option<Arc<Socket>>,
    opening: Option<Arc<Pools>>,
    wait: Option<(Arc<Notify>, Duration)>,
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
        if !eligible(request) {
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
        // data requests. Listings made apart bypass this pool altogether.
        let list = listing(request);
        if state.http1 || (list && state.active != 0) {
            return None;
        }
        let reuse_only = request.method() == Method::PUT && !small_object();
        if request.method() == Method::PUT && !reuse_only {
            state.spread_uploads(|| self.prepared(request.uri()));
        }
        let best = state.best(reuse_only);
        // The larger PUT itself neither opens an HTTP/2 connection
        // nor waits for one. It contributes to the load a subsequent
        // small request sees, like every other stream.
        if reuse_only && best.is_none() {
            return None;
        }
        // A copy may switch from fetching missing files to checking many
        // existing ones. Use the same pool without making a metadata
        // request probe a new destination for protocol support.
        if request.method() == Method::HEAD && state.ready.is_empty() {
            return None;
        }
        if list && best.is_none() && !self.connect.ahead.first_of_copy(request.uri()) {
            return None;
        }
        state.active += 1;
        let mut turn = Turn {
            origin: origin.clone(),
            socket: None,
            opening: None,
            wait: None,
            pending: false,
        };
        // A square pool gives 16 paths for 256 requests and 64 for 4096.
        // When the peer allows fewer streams, open enough for its limit.
        // Try only one connection until ALPN has confirmed HTTP/2.
        let paths = state.ready.len() + state.opening;
        // The initial limit of one lets a connection send the first
        // request safely. Until SETTINGS or a reply confirms a limit,
        // don't turn that provisional value into a socket per object.
        // A connection opened ahead may be ready for its first request
        // while the peer's SETTINGS are still on the way.
        let mut opening = state.opening != 0;
        let limit = if best.is_none() {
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
        let grow = if state.ready.is_empty() {
            (list || state.active > INDEPENDENT) && state.opening == 0
        } else if paths.saturating_mul(paths) < state.active {
            true
        } else if let Some(limit) = limit {
            limit > 0 && (!opening || paths.saturating_mul(limit) < state.active)
        } else {
            false
        };
        if grow && !reuse_only {
            state.opening += 1;
            turn.opening = Some(self.clone());
        } else if let Some(socket) = best {
            socket.busy.fetch_add(1, Relaxed);
            turn.socket = Some(socket);
        } else if !state.ready.is_empty() && opening {
            // A whole burst needn't open one HTTP/1.1 connection per
            // request while its HTTP/2 connections are still on the way.
            turn.wait = Some((
                state.available.clone(),
                (2 * state.setup).min(Duration::from_secs(1)),
            ));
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
        let ready = Ready::start(stream, self.connect.ahead.round().unwrap_or_default()).await?;
        Ok((ready, started.elapsed()))
    }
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
            socket.busy.fetch_sub(1, Relaxed);
            socket.idle.store(false, Relaxed);
            state.available.notify_one();
        }
    }
}

impl Turn {
    async fn spare(&self, available: Arc<Notify>) -> Option<Arc<Socket>> {
        loop {
            let changed = available.notified();
            {
                let mut state = self.origin.lock().unwrap();
                if state.http1 {
                    return None;
                }
                if let Some(socket) = state.best(false) {
                    socket.busy.fetch_add(1, Relaxed);
                    // Pass the wakeup on while more requests might fit.
                    available.notify_one();
                    return Some(socket);
                }
            }
            changed.await;
        }
    }

    pub(super) async fn send(
        mut self,
        mut request: Request<SdkBody>,
        usual: legacy::Client<Connect, SdkBody>,
        reuse: Option<pool::Wait>,
    ) -> Result<HttpResponse, ConnectorError> {
        if let Some((available, wait)) = self.wait.take() {
            self.socket = tokio::time::timeout(wait, self.spare(available))
                .await
                .ok()
                .flatten();
        }
        if let Some(pools) = &self.opening {
            let (ready, setup) =
                tokio::time::timeout(CONNECT_TIMEOUT, Box::pin(pools.open(request.uri().clone())))
                    .await
                    .map_err(|_| ConnectorError::timeout(ConnectTimedOut.into()))??;
            let socket = match ready {
                Ready::Shared(socket) => socket,
                Ready::Single(stream) => {
                    pools.connect.ahead.http1(request.uri());
                    {
                        let mut state = self.origin.lock().unwrap();
                        state.http1 = true;
                        state.ready.clear();
                        state.available.notify_waiters();
                    }
                    let handoff = (
                        request.uri().authority().unwrap().clone(),
                        Mutex::new(Some(stream)),
                    );
                    return HTTP1.scope(handoff, http1(&usual, request, reuse)).await;
                }
            };
            Origin::add(&self.origin, socket.clone(), setup);
            self.opening = None;
            self.socket = Some(socket);
        }
        let Some(socket) = &self.socket else {
            return http1(&usual, request, reuse).await;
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
        ] {
            if let Some(value) = request.headers_mut().get_mut(name) {
                value.set_sensitive(true);
            }
        }
        // A closed connection can be replaced only before submission.
        // Once send_request succeeds the S3 retry policy owns any error.
        let mut sender = socket.sender.clone();
        let ready = poll_fn(|cx| sender.poll_ready(cx)).await;
        let streams = sender.current_max_send_streams();
        if ready.is_err() || streams == 0 {
            socket.retired.store(true, Relaxed);
            return http1(&usual, request, reuse).await;
        }
        let upload = put_size(&request);
        let metadata = request.method() == Method::HEAD;
        signed_authority(&mut request)?;
        self.pending = true;
        *request.version_mut() = http::Version::HTTP_2;
        let (head, body) = request.into_parts();
        let failure = |error: h2::Error| ConnectorError::io(error.into());
        let (response, mut stream) = sender
            .send_request(Request::from_parts(head, ()), upload.is_none())
            .map_err(failure)?;
        let response = if let Some(size) = upload {
            let credit = &socket.credit;
            let measure = !credit.round.is_zero() && !credit.large_window.load(Relaxed);
            put(&mut stream, body, response, size, measure.then_some(credit)).await?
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
        // For HEAD, Content-Length describes the object to compare.
        // Preserve the header but report an empty body to the SDK.
        let remaining = if metadata {
            Some(0)
        } else {
            response
                .headers()
                .get(http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok()?.parse().ok())
        };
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
struct UploadData {
    bytes: Bytes,
    sent: Arc<AtomicUsize>,
    credit: Option<Arc<Credit>>,
}

/// A peer can allow many streams but grant only the initial 65,535
/// bytes per round trip. A larger PUT can then queue for several
/// trips behind the others. Look for that window plus another full
/// frame getting through in less than a measured TCP round trip.
/// Slow replies can leave many PUTs in flight even on a small window.
#[derive(Debug, Default)]
struct Credit {
    round: Duration,
    burst: Mutex<Option<(Instant, usize)>>,
    large_window: AtomicBool,
}

impl Credit {
    fn advance(&self, n: usize) {
        let mut burst = self.burst.lock().unwrap();
        let now = Instant::now();
        let (start, bytes) = burst.get_or_insert((now, 0));
        if now.duration_since(*start) >= self.round {
            (*start, *bytes) = (now, 0);
        }
        *bytes += n;
        if *bytes > 65_535 + WARM_PUT as usize {
            self.large_window.store(true, Relaxed);
        }
    }
}

impl bytes::Buf for UploadData {
    fn remaining(&self) -> usize {
        self.bytes.len()
    }
    fn chunk(&self) -> &[u8] {
        &self.bytes
    }
    fn advance(&mut self, n: usize) {
        self.bytes.advance(n);
        self.sent.fetch_add(n, Relaxed);
        if let Some(credit) = &self.credit {
            credit.advance(n);
        }
    }
}

/// Preserve a service rejection even if it resets the stream immediately
/// afterwards.
async fn put(
    stream: &mut h2::SendStream<UploadData>,
    mut body: SdkBody,
    mut response: h2::client::ResponseFuture,
    size: usize,
    credit: Option<&Arc<Credit>>,
) -> Result<http::Response<h2::RecvStream>, ConnectorError> {
    use futures_util::FutureExt;
    let failure = |error: h2::Error| ConnectorError::io(error.into());
    let sent = Arc::new(AtomicUsize::new(0));
    let send = async {
        // These bodies are already buffered and at most WARM_PUT bytes.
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
                .send_data(
                    UploadData {
                        bytes: data,
                        sent: sent.clone(),
                        credit: credit.cloned(),
                    },
                    done,
                )
                .map_err(failure)?;
            if done {
                break;
            }
        }
        // A peer can cut the stream count or stop granting credit at
        // any point. Bound inactivity, never the total upload duration
        // or the service's response time after all bytes have gone.
        let mut last = sent.load(Relaxed);
        while last < size {
            tokio::time::sleep(BODY_IDLE_TIMEOUT).await;
            let now = sent.load(Relaxed);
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
    if response.status().is_success() && sent.load(Relaxed) < size {
        return Err(super::AcceptedEarly::error());
    }
    Ok(response)
}

impl Socket {
    fn can_share_larger_put(&self) -> bool {
        self.responded.load(Relaxed) && self.credit.large_window.load(Relaxed)
    }

    pub(super) async fn start(
        stream: Stream,
        round: Duration,
    ) -> Result<Arc<Self>, ConnectorError> {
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
            credit: Arc::new(Credit {
                round,
                ..Default::default()
            }),
            busy: AtomicUsize::new(1),
            retired: AtomicBool::new(false),
            idle: AtomicBool::new(false),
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
                            available.notify_one();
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
