//! The HTTP client for S3.
//!
//! Most requests have a connection each. Small objects can share several
//! HTTP/2 connections (see `multiplex`). Keeping independent connections for
//! large transfers lets each make progress through packet loss on the others.
//!
//! It bounds how long a connection takes, by `CONNECT_TIMEOUT` whatever a
//! request asks for, since all share one pool. `cancel::client` wraps it, and
//! bounds how long a response takes, except for that to an upload. The answer to a part
//! of one has a limit here, from when the service has all of it ([`Patience`]).
use super::{
    super::{
        dns::CoalescingDns,
        stall::{Line, UploadInFlight},
    },
    CONNECT_TIMEOUT, LONGEST_TIMEOUT, PART_TIMEOUT, STUCK_TIMEOUT,
};
use aws_smithy_runtime_api::{
    box_error::BoxError,
    client::{
        connection::{CaptureSmithyConnection, ConnectionMetadata},
        dns::{ResolveDns, ResolveDnsError},
        http::{
            HttpClient, HttpConnector, HttpConnectorFuture, HttpConnectorSettings,
            SharedHttpClient, SharedHttpConnector,
        },
        orchestrator::{HttpRequest, HttpResponse},
        result::{ConnectorError, SdkError},
        runtime_components::RuntimeComponents,
    },
};
use aws_smithy_types::{body::SdkBody, retry::ErrorKind};
use hyper::body::Body;
use hyper_rustls::{HttpsConnector, MaybeHttpsStream};
use hyper_util::{
    client::legacy::{
        self,
        connect::{capture_connection, CaptureConnection},
    },
    rt::{TokioExecutor, TokioIo, TokioTimer},
};
use std::{
    collections::{BTreeMap, VecDeque},
    error::Error,
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
        Arc, Mutex, OnceLock, Weak,
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{net::TcpStream, sync::Semaphore, time::Instant};
use tower_service::Service;

mod ahead;
mod multiplex;
mod pool;
mod ports;
mod tcp;
use ahead::Turn;
pub(in crate::s3) use ahead::{Ahead, Cost};
pub(in crate::s3) use multiplex::{
    callback_request, shares_header, shares_upload, source_metadata, whole_object,
};
pub(super) use multiplex::{shareable, short_object};
pub(in crate::s3) use ports::{is_shortage, pile_up, used, Held, Waited};
#[cfg(test)]
pub(in crate::s3) use tcp::{client_with, closed_port, left};
pub(in crate::s3) use tcp::{let_close, open_to, Socket};

/// Keep this distinct through the helper, where only a private error
/// code crosses the data path. Repeating the PUT can turn a premature
/// success into a misleading conflict.
#[derive(Debug)]
pub(super) struct AcceptedEarly {
    error: crate::s3::retry::Permanent,
    /// Whether the service named what it had stored.
    pub stored: bool,
}

impl AcceptedEarly {
    /// The answer had these `headers`.
    #[track_caller]
    pub(super) fn error(headers: &http::HeaderMap) -> ConnectorError {
        let content_type = headers.get(http::header::CONTENT_TYPE);
        let stored = crate::s3::surprises::names_what_is_stored(
            headers.contains_key(http::header::ETAG),
            content_type.map(http::HeaderValue::as_bytes),
        );
        crate::s3::surprises::accepted_early(stored);
        let error = crate::s3::retry::Permanent::new(
            "storage accepted an upload before all of it was sent",
        );
        ConnectorError::other(Box::new(Self { error, stored }), None)
    }
}

impl std::fmt::Display for AcceptedEarly {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.error, out)
    }
}
impl std::error::Error for AcceptedEarly {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

#[cfg(test)]
pub(in crate::s3) fn http_client() -> SharedHttpClient {
    http_client_for(Default::default(), None, false)
}

#[cfg(test)]
fn with_trust(config: rustls::ClientConfig) -> SharedHttpClient {
    http_client_for(Default::default(), Some(config), false)
}

/// Requests take the connections that are opened `ahead` of them. HTTPS goes by `tls`.
/// Without that, it loads the system's root certificates once it needs them.
pub(in crate::s3) fn http_client_for(
    ahead: Arc<Ahead>,
    tls: Option<rustls::ClientConfig>,
    short_of_memory: bool,
) -> SharedHttpClient {
    SharedHttpClient::new(transport(ahead, tls, short_of_memory))
}

pub(super) fn transport(
    ahead: Arc<Ahead>,
    tls: Option<rustls::ClientConfig>,
    short_of_memory: bool,
) -> Transport {
    over(Connect::new(ahead, tls, short_of_memory))
}

fn over(connect: Connect) -> Transport {
    let ahead = connect.ahead.clone();
    let (tcp, https) = (connect.tcp.clone(), connect.https.clone());
    let small = Arc::new(multiplex::Pools::new(connect.clone()));
    let http2 = small.tls.clone();
    ahead.opens_with(move |to, turn| {
        let offer = turn.shares().then(|| http2.clone());
        let tcp = Tcp {
            turn: Some(turn),
            ..tcp.clone()
        };
        let connect = connect_to(to, tcp, https.clone(), offer);
        Box::pin(async move { ports::within_time(None, connect).await? })
    });
    let pool = |idle: usize| {
        legacy::Client::builder(TokioExecutor::new())
            .pool_timer(TokioTimer::new())
            .pool_max_idle_per_host(idle)
            .build(connect.clone())
    };
    Transport {
        _ends: Arc::new(tcp::Ends(connect.tcp.end.clone())),
        usual: pool(usize::MAX),
        apart: pool(usize::MAX),
        fresh: pool(0),
        small,
        ahead,
        answers: Arc::default(),
    }
}

/// What the kernel takes of an upload before it can send it, where memory is
/// short. It would otherwise keep several megabytes for each connection, of parts
/// that are in memory already. What is on its way comes on top, so this does not
/// limit the speed of a long path.
#[cfg(target_os = "linux")]
static UNSENT: libc::c_int = 1 << 20;

fn keep_little_unsent(stream: &TcpStream) {
    #[cfg(target_os = "linux")]
    unsafe {
        use std::os::fd::AsRawFd;
        // Without it, the copy takes more memory, and still works.
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_NOTSENT_LOWAT,
            std::ptr::from_ref(&UNSENT).cast(),
            size_of_val(&UNSENT) as libc::socklen_t,
        );
    }
    #[cfg(not(target_os = "linux"))]
    let _ = stream;
}

tokio::task_local! {
    /// Present while the current task makes a request [`apart`].
    static APART: ();
}

/// Make `request` on a connection that only such requests use. A page of a
/// listing takes several round trips on a connection that has moved nothing but
/// small objects, and copies beside the listing would leave it no other.
pub(in crate::s3) fn apart<F: Future>(request: F) -> impl Future<Output = F::Output> {
    APART.scope((), request)
}

/// Preserve the copy's connection choice when the pool lives on a
/// different machine. The provider-side connector still checks whether
/// an individual request is eligible for multiplexing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Pool {
    Usual,
    Small,
    Callback,
    Apart,
    Fresh,
}

impl Pool {
    pub(super) fn current() -> Self {
        if super::super::tuning::is_second_try() {
            Self::Fresh
        } else if APART.try_with(|()| ()).is_ok() {
            Self::Apart
        } else if multiplex::callback() {
            Self::Callback
        } else if multiplex::small_object() {
            Self::Small
        } else {
            Self::Usual
        }
    }
}

/// The connections that are open, those for requests made [`apart`] by
/// themselves.
#[derive(Clone, Debug)]
pub(super) struct Transport {
    /// Goes first.
    _ends: Arc<tcp::Ends>,
    usual: legacy::Client<Connect, SdkBody>,
    apart: legacy::Client<Connect, SdkBody>,
    /// Opens a new one for each request.
    fresh: legacy::Client<Connect, SdkBody>,
    small: Arc<multiplex::Pools>,
    ahead: Arc<Ahead>,
    answers: Arc<Answers>,
}
impl HttpClient for Transport {
    fn http_connector(
        &self,
        _: &HttpConnectorSettings,
        _: &RuntimeComponents,
    ) -> SharedHttpConnector {
        SharedHttpConnector::new(self.clone())
    }
}
impl HttpConnector for Transport {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        self.send(request, Pool::current())
    }
}
impl Transport {
    pub(super) fn send(&self, request: HttpRequest, pool: Pool) -> HttpConnectorFuture {
        let mut request = match request.try_into_http1x() {
            Ok(request) => request,
            Err(error) => {
                return HttpConnectorFuture::ready(Err(ConnectorError::user(error.into())))
            }
        };
        say_empty(&mut request);
        announce(&mut request);
        // At a helper, the request tells it. Only there, this also ends whole files.
        let told = request.extensions().get::<Doubled>().copied();
        let is_part = is_part(&request);
        if is_part || told.is_some() {
            let doubled = told.or_else(Doubled::current);
            let length = super::path::content_length(request.headers());
            request.extensions_mut().insert(Patience {
                // Without that, nothing sends it again.
                doubled: doubled.unwrap_or(Doubled(u32::MAX)),
                length: length.unwrap_or_default(),
                answers: self.answers.clone(),
                is_part,
            });
        }
        // A copy can prune through this client too. Keep deletion
        // requests on the usual pool without making them wait.
        let reuse = self.ahead.asked(request.uri()).filter(|_| {
            matches!(
                *request.method(),
                http::Method::GET | http::Method::HEAD | http::Method::PUT
            )
        });
        let turn = match pool {
            Pool::Fresh => None,
            // The first page of a copy finds out for all that follows what the service speaks.
            Pool::Apart if !self.ahead.first_of_copy(request.uri()) => None,
            _ => self.small.choose(&request),
        };
        match turn {
            Some(turn) if pool == Pool::Apart => {
                HttpConnectorFuture::new(turn.send(request, self.apart.clone(), None))
            }
            Some(turn) => HttpConnectorFuture::new(turn.send(request, self.usual.clone(), reuse)),
            // A second try would wait for a port of its own, and its first one still goes on.
            None if pool == Pool::Fresh => http1(&self.fresh, request, None, false),
            None if pool == Pool::Apart => http1(&self.apart, request, None, true),
            None => http1(&self.usual, request, reuse, true),
        }
    }
}

/// Give a request that could have a body, but has none, a length of zero, as
/// HTTP asks for. Neither the SDK nor hyper does, and Google Cloud Storage
/// refuses such a request without it (HTTP 411): it starts an upload in parts
/// or copies an object.
fn say_empty(request: &mut http::Request<SdkBody>) {
    if matches!(*request.method(), http::Method::POST | http::Method::PUT)
        && request.body().content_length() == Some(0)
    {
        let length = request.headers_mut().entry(http::header::CONTENT_LENGTH);
        length.or_insert(http::HeaderValue::from_static("0"));
    }
}

/// Uploads of this size and more are [announced](announce). AWS's SDK for Go does so from here
/// on, too. With a megabyte, it made no difference.
const ANNOUNCED: u64 = 2 << 20;

/// Tell AWS with `Expect: 100-continue` that the contents of an upload follow. It answered 4 to
/// 8 MiB in a fifth less time then, and 2 or 16 MiB in a tenth less. Probably it reads them as
/// they come, and not only once it has looked at the request. They need not wait for its go-ahead
/// for that, which would take another round trip. hyper sends them at once, and skips that answer.
/// Google, Cloudflare and Tigris were no faster.
fn announce(request: &mut http::Request<SdkBody>) {
    let length = || super::path::content_length(request.headers());
    if request.method() == http::Method::PUT
        && length() >= Some(ANNOUNCED)
        && request
            .uri()
            .host()
            .is_some_and(crate::s3::aws::is_reached_at)
    {
        // The user can have asked for it already, and that is signed.
        let header = request.headers_mut().entry(http::header::EXPECT);
        header.or_insert(http::HeaderValue::from_static("100-continue"));
    }
}

const CHUNK: u64 = crate::s3::file_body::CHUNK as u64;

/// What a connection still has to take of an upload, and since when it has all.
struct Upload {
    left: AtomicU64,
    whole: OnceLock<Instant>,
    /// Whether the connection waits for the next piece.
    waits: AtomicBool,
    /// Whether the answer came too early.
    refused: AtomicBool,
}
struct Uploading {
    body: SdkBody,
    upload: Arc<Upload>,
    in_flight: Option<UploadInFlight>,
}
impl Body for Uploading {
    type Data = bytes::Bytes;
    type Error = BoxError;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, BoxError>>> {
        if self.upload.refused.load(Relaxed) {
            // The connection would go on with the rest otherwise.
            return Poll::Ready(Some(Err("the upload has failed".into())));
        }
        let frame = Pin::new(&mut self.body).poll_frame(cx);
        self.upload.waits.store(frame.is_pending(), Relaxed);
        let frame = std::task::ready!(frame);
        if let Some(data) = frame.iter().flatten().find_map(http_body::Frame::data_ref) {
            let left = self.upload.left.load(Relaxed);
            let left = left.saturating_sub(data.len() as u64);
            self.upload.left.store(left, Relaxed);
        }
        // The last piece can say so itself if nobody knows the length.
        let none_left = self.upload.left.load(Relaxed) == 0;
        if none_left || frame.is_none() || self.body.is_end_stream() {
            self.upload.whole.get_or_init(Instant::now);
            if let Some(upload) = &self.in_flight {
                upload.is_whole();
            }
        }
        Poll::Ready(frame)
    }
    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
    fn size_hint(&self) -> http_body::SizeHint {
        self.body.size_hint()
    }
}

/// Whether it sends a part of an object, and not one that the service has already.
pub(super) fn is_part(request: &http::Request<SdkBody>) -> bool {
    let (query, headers) = (request.uri().query().unwrap_or_default(), request.headers());
    let mut query = url::form_urlencoded::parse(query.as_bytes());
    let copies = ["x-amz-copy-source", "x-goog-copy-source"];
    request.method() == http::Method::PUT
        && query.any(|(name, _)| name == "partNumber")
        && !copies.iter().any(|name| headers.contains_key(*name))
}
tokio::task_local! {
    /// How often to double the time for the answer to the upload that the current task sends, and
    /// what follows if that fails.
    static TRY: (Doubled, Next);
}
/// What follows a try that fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::s3) enum Next {
    Retries,
    Nothing,
    /// The copy sends the file in another way.
    OtherWay,
}
impl Next {
    pub fn current() -> Self {
        TRY.try_with(|(_, next)| *next).unwrap_or(Self::Nothing)
    }
}
/// Make `call`, which sends an upload that has `failed` so often before. With `patience`, it has as
/// long as any.
pub(in crate::s3) fn upload_try<F: Future>(
    (failed, patience): (u32, bool),
    next: Next,
    call: F,
) -> impl Future<Output = F::Output> {
    let doubled = Doubled(if patience { u32::MAX } else { failed });
    TRY.scope((doubled, next), call)
}
/// The same with the request, as a helper needs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::s3) struct Doubled(pub u32);
impl Doubled {
    pub fn current() -> Option<Self> {
        TRY.try_with(|(doubled, _)| *doubled).ok()
    }
}

/// How many bytes the last uploads had, and how long the service has taken to answer them. For
/// parts, that is since a connection has taken all of them. One without an answer counts like one
/// that took as long. Many tiny ones must not push out what is known of larger ones, so there are
/// the last ones of each [`size`].
#[derive(Debug, Default)]
pub(in crate::s3) struct Answers(Mutex<BTreeMap<u32, VecDeque<(u64, Duration)>>>);
/// So many of them.
const LAST: usize = 32;
/// So many tell what is usual. If there are fewer of one size, others of about that size help.
const ENOUGH: usize = 8;
/// The power of two that `length` has reached.
fn size(length: u64) -> u32 {
    length.checked_ilog2().unwrap_or_default()
}
/// A part has so many times as long as is usual, if that is more than [`PART_TIMEOUT`].
const WAITS: u32 = 4;
impl Answers {
    pub fn add(&self, length: u64, took: Duration) {
        let mut sizes = self.0.lock().unwrap();
        let last = sizes.entry(size(length)).or_default();
        if last.len() == LAST {
            last.pop_front();
        }
        last.push_back((length, took));
    }
    /// How long it usually takes for one of `length` bytes, as far as anybody knows. A proxy can
    /// have many, and still be sending them on. It is done with a much shorter one long before, so
    /// that tells nothing. Larger ones take rather longer, and so come before smaller ones.
    pub fn usual(&self, length: u64) -> Option<Duration> {
        let (own, least) = (size(length), length / 2);
        let sizes = self.0.lock().unwrap();
        let of = |size: u32| sizes.get(&size).into_iter().flatten().rev();
        let mut took: Vec<_> = of(own).map(|(_, took)| *took).collect();
        let larger = sizes
            .range(own + 2..)
            .flat_map(|(_, last)| last.iter().rev());
        let others = of(own + 1).chain(of(own.wrapping_sub(1))).chain(larger);
        let others = others.filter(|(other, _)| *other >= least);
        let missing = ENOUGH.saturating_sub(took.len());
        took.extend(others.take(missing).map(|(_, took)| *took));
        drop(sizes);
        took.sort_unstable();
        took.get(took.len() / 2).copied()
    }
    /// How long one may take. As long as nobody knows, that is as long as any may.
    pub fn limit(&self, length: u64, Doubled(doubled): Doubled) -> Duration {
        let usual = self.usual(length).filter(|_| doubled < u32::MAX);
        let Some(usual) = usual else {
            return LONGEST_TIMEOUT;
        };
        let first = (usual * WAITS).clamp(PART_TIMEOUT, LONGEST_TIMEOUT);
        let doubled = first.saturating_mul(2_u32.saturating_pow(doubled));
        doubled.min(first.max(STUCK_TIMEOUT))
    }
}

/// How long to wait for the answer to a part.
#[derive(Clone, Debug)]
struct Patience {
    doubled: Doubled,
    length: u64,
    answers: Arc<Answers>,
    /// It is not a whole file. That has as long as it takes until the service has all of it.
    is_part: bool,
}
/// How often syq looks whether a part moves.
const LOOKS: Duration = Duration::from_secs(5);
impl Patience {
    /// Ends the `connection` of a part once the other end has confirmed all of it, and has sent nothing for
    /// too long, or if nothing at all has moved for [`STUCK_TIMEOUT`]. Returns the error for that,
    /// and the part comes again like after any other.
    async fn ends(&self, part: &Upload, connection: CaptureConnection) -> ConnectorError {
        // There is none until the part has a connection.
        let socket = || {
            let connected = connection.connection_metadata();
            connected.as_ref().and_then(Socket::of)
        };
        let (mut before, mut looks) = (None, 0);
        let error = loop {
            tokio::time::sleep(LOOKS).await;
            let socket = socket();
            let now = socket
                .as_ref()
                .and_then(|socket| Some((socket.confirmed()?, socket.written(), socket.received())))
                // Once all is there that the connection has got, it is up to syq to go on.
                .filter(|(confirmed, written, _)| confirmed < written || !part.waits.load(Relaxed));
            let Some((confirmed, written, received)) = now.filter(|_| now == before) else {
                (before, looks) = (now, 0);
                continue;
            };
            // If this process was paused, that is one look, and the answer may be there.
            looks += 1;
            let waited = LOOKS * looks;
            let there = part.whole.get().is_some() && confirmed == written;
            let (limit, error) = if there {
                let limit = self.answers.limit(self.length, self.doubled);
                (limit, NoAnswer::After(waited))
            } else if self.is_part {
                (STUCK_TIMEOUT, NoAnswer::Stuck)
            } else {
                continue;
            };
            let gives_up = || socket.is_none_or(|socket| socket.give_up(received));
            if waited >= limit && gives_up() {
                break error;
            }
        };
        if let NoAnswer::After(waited) = error {
            self.answers.add(self.length, waited);
        }
        // The pool must not give it to another request, whatever comes now.
        if let Some(connection) = connection.connection_metadata().as_ref() {
            connection.poison();
        }
        ConnectorError::timeout(error.into())
    }
}

/// Without `patience`, the request fails if there is no port for a connection of its own.
fn http1(
    pool: &legacy::Client<Connect, SdkBody>,
    mut request: http::Request<SdkBody>,
    reuse: Option<pool::Wait>,
    patience: bool,
) -> HttpConnectorFuture {
    let connection = capture_connection(&mut request);
    ask(pool, request, connection, reuse, patience.then_some(None))
}
/// `connection` tells which one the request gets. With `patience` it waits for a port, and
/// that tells while it does if somebody wants to know. An upload only succeeds once the
/// connection has taken all of it, and a part fails if there is no [`Patience`] left.
fn ask(
    pool: &legacy::Client<Connect, SdkBody>,
    request: http::Request<SdkBody>,
    connection: CaptureConnection,
    reuse: Option<pool::Wait>,
    patience: Option<Option<ports::Waits>>,
) -> HttpConnectorFuture {
    if let Some(capture) = request.extensions().get::<CaptureSmithyConnection>() {
        let connection = connection.clone();
        capture.set_connection_retriever(move || metadata(&connection));
    }
    let Waited(held) = request.extensions().get().cloned().unwrap_or_default();
    let (parts, body) = request.into_parts();
    // A body whose rate is limited does not know its length.
    let length = super::path::content_length(&parts.headers);
    // The answer to a small one cannot come much too early.
    let is_long = length.is_some_and(|length| length > CHUNK);
    let in_flight = parts.extensions.get::<UploadInFlight>().cloned();
    // The connection takes a small one that is in memory at once. Others can come in pieces,
    // also if they come from there, as where the rate is limited.
    let at_once = !is_long && (!body.is_streaming() || body.is_end_stream());
    if let Some(upload) = &in_flight {
        upload.goes_by(Line::Captured(connection.clone()), at_once);
    }
    let patience_for_part = parts.extensions.get::<Patience>().cloned();
    let is_part = patience_for_part.is_some();
    // Nothing asks for an empty body.
    let whole = body.is_end_stream().then(Instant::now);
    let upload = (is_long || is_part || in_flight.is_some() && !at_once).then(|| {
        Arc::new(Upload {
            left: length.unwrap_or(u64::MAX).into(),
            whole: whole.map_or_else(OnceLock::new, OnceLock::from),
            waits: false.into(),
            refused: false.into(),
        })
    });
    let sends = in_flight.clone();
    let body = match upload.clone() {
        Some(upload) => SdkBody::from_body_1_x(Uploading {
            body,
            upload,
            in_flight,
        }),
        None => body,
    };
    let response = pool.request(http::Request::from_parts(parts, body));
    HttpConnectorFuture::new(async move {
        let asks = pool::Asks {
            wait: reuse,
            capture: connection,
            patience: patience.map(|waits| (held.clone(), waits)),
        };
        // This must not look at the connection any more once the pool can give it to another
        // request.
        let part = patience_for_part.as_ref().zip(upload.as_deref());
        let connection = asks.capture.clone();
        let ends = async {
            match part {
                Some((patience, part)) => patience.ends(part, connection).await,
                None => std::future::pending().await,
            }
        };
        let response = tokio::select! {
            biased;
            response = asks.request(response) => response,
            error = ends => return Err(error),
        };
        // From here on, the pool can give the connection to another request.
        if let Some(upload) = sends {
            upload.lets_go();
        }
        let mut response = response.map_err(classify)?;
        if let Some(upload) = upload.as_deref().filter(|_| is_long) {
            if response.status().is_success() && upload.left.load(Relaxed) > 0 {
                upload.refused.store(true, Relaxed);
                return Err(AcceptedEarly::error(response.headers()));
            }
        }
        if let Some((patience, part)) = part.filter(|_| response.status().is_success()) {
            if let Some(whole) = part.whole.get() {
                patience.answers.add(patience.length, whole.elapsed());
            }
        }
        if held.load(Relaxed) {
            response.extensions_mut().insert(Held);
        }
        // Its connection is free once the task that runs it has noticed. The next
        // request would open another one before that.
        if response.body().is_end_stream() {
            tokio::task::yield_now().await;
        }
        HttpResponse::try_from(response.map(SdkBody::from_body_1_x))
            .map_err(|error| ConnectorError::other(error.into(), None))
    })
}

/// What the SDK needs to give up a connection after an error that may be its
/// fault.
fn metadata(connection: &CaptureConnection) -> Option<ConnectionMetadata> {
    let connection = connection.clone();
    connection.connection_metadata().as_ref()?;
    let poison = move || {
        if let Some(connection) = connection.connection_metadata().as_ref() {
            connection.poison();
        }
    };
    let metadata = ConnectionMetadata::builder().proxied(false);
    Some(metadata.poison_fn(poison).build())
}

/// The first cause of an `error` that is of this kind.
fn source<'a, E: Error + 'static>(error: &'a (dyn Error + 'static)) -> Option<&'a E> {
    let mut next = Some(error);
    while let Some(error) = next {
        if let Some(found) = error.downcast_ref() {
            return Some(found);
        }
        next = error.source();
    }
    None
}

/// How the SDK is to see an error of the connection: which of them pass, and
/// may be tried again, depends on it.
fn classify(error: legacy::Error) -> ConnectorError {
    if source::<ConnectTimedOut>(&error).is_some() {
        return ConnectorError::timeout(error.into());
    }
    let io = source::<std::io::Error>(&error).is_some();
    match source::<hyper::Error>(&error) {
        _ if source::<ResolveDnsError>(&error).is_some() => ConnectorError::io(error.into()),
        Some(hyper) if hyper.is_timeout() => ConnectorError::timeout(error.into()),
        Some(hyper) if hyper.is_user() => ConnectorError::user(error.into()),
        Some(hyper) if hyper.is_closed() || hyper.is_canceled() || io => {
            ConnectorError::io(error.into())
        }
        // The service closed the connection before it answered.
        Some(hyper) if hyper.is_incomplete_message() => {
            ConnectorError::other(error.into(), Some(ErrorKind::TransientError))
        }
        None if io || error.is_connect() => ConnectorError::io(error.into()),
        _ => ConnectorError::other(error.into(), None),
    }
}

#[derive(Debug)]
struct ConnectTimedOut;
impl std::fmt::Display for ConnectTimedOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "no connection within {CONNECT_TIMEOUT:?}")
    }
}
impl Error for ConnectTimedOut {}

/// Why a part has [ended](Patience::ends) without an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::s3) enum NoAnswer {
    /// The other end had all of it for so long.
    After(Duration),
    /// Nothing of it moved for [`STUCK_TIMEOUT`].
    Stuck,
}
impl std::fmt::Display for NoAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::After(waited) => write!(
                f,
                "all data was sent and confirmed, but there was no answer for {} s",
                waited.as_secs()
            ),
            Self::Stuck => {
                let seconds = STUCK_TIMEOUT.as_secs();
                write!(f, "no data of the upload moved for {seconds} s")
            }
        }
    }
}
impl Error for NoAnswer {}
/// Whether an upload had the longest time there is for its answer, and got none.
pub(in crate::s3) fn waited_longest<E>(error: &SdkError<E, HttpResponse>) -> bool {
    let SdkError::DispatchFailure(failure) = error else {
        return false;
    };
    let why = failure.as_connector_error().and_then(|error| source(error));
    matches!(why, Some(NoAnswer::After(time)) if *time >= LONGEST_TIMEOUT)
}

type Stream = MaybeHttpsStream<TokioIo<tcp::Listed>>;
type Config = Arc<OnceLock<Arc<rustls::ClientConfig>>>;
type Connecting<T> = Pin<Box<dyn Future<Output = Result<T, BoxError>> + Send>>;

/// Connects within `CONNECT_TIMEOUT`, TLS included, unless there is a connection
/// that was opened ahead.
#[derive(Clone, Debug)]
struct Connect {
    tcp: Tcp,
    https: Config,
    ahead: Arc<Ahead>,
}
impl Connect {
    fn new(ahead: Arc<Ahead>, tls: Option<rustls::ClientConfig>, short_of_memory: bool) -> Self {
        let tcp = Tcp {
            names: CoalescingDns::default(),
            short_of_memory,
            ahead: Arc::downgrade(&ahead),
            ports: Arc::new(ports::Ports::of_syq()),
            beside: false,
            patience: None,
            turn: None,
            end: Arc::default(),
        };
        let https = tls.map_or_else(OnceLock::new, |tls| OnceLock::from(with_http1(tls)));
        let https = Arc::new(https);
        Self { tcp, https, ahead }
    }
}
fn with_http1(mut tls: rustls::ClientConfig) -> Arc<rustls::ClientConfig> {
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(tls)
}
/// Lets the usual HTTPS connector go on with a TCP connection that is there.
struct Connected(Option<TokioIo<tcp::Listed>>);
impl Service<http::Uri> for Connected {
    type Response = TokioIo<tcp::Listed>;
    type Error = BoxError;
    type Future = std::future::Ready<Result<Self::Response, BoxError>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: http::Uri) -> Self::Future {
        std::future::ready(
            self.0
                .take()
                .ok_or_else(|| "connection already taken".into()),
        )
    }
}
fn uses_http2(stream: &Stream) -> bool {
    matches!(stream, Stream::Https(tls) if tls.inner().get_ref().1.alpn_protocol() == Some(b"h2"))
}
/// Plain HTTP connects over TCP without loading the system's TLS root
/// certificates; HTTPS uses pre-warmed TLS when supplied or initializes it
/// once on a blocking thread on first use.
async fn connect_to(
    uri: http::Uri,
    mut tcp: Tcp,
    https: Config,
    http2: Option<Config>,
) -> Result<Stream, BoxError> {
    match uri.scheme() {
        Some(scheme) if scheme == &http::uri::Scheme::HTTP => {
            return Ok(MaybeHttpsStream::Http(tcp.call(uri).await?));
        }
        Some(scheme) if scheme == &http::uri::Scheme::HTTPS => {}
        Some(scheme) => {
            let message = format!("unsupported scheme {scheme}");
            return Err(std::io::Error::other(message).into());
        }
        None => return Err(std::io::Error::other("missing scheme").into()),
    }
    let mut tls = certificates(&https).await?;
    let connected = tcp.call(uri.clone()).await?;
    let offers_http2 = || tcp.turn.as_ref().is_none_or(Turn::offers_http2);
    if let Some(http2) = http2.filter(|_| offers_http2()) {
        let negotiated = || {
            let mut config = (*tls).clone();
            config.alpn_protocols.insert(0, b"h2".to_vec());
            Arc::new(config)
        };
        tls = http2.get_or_init(negotiated).clone();
    }
    let secure = |connected| {
        let connected = Connected(Some(connected));
        HttpsConnector::from((connected, tls.clone())).call(uri.clone())
    };
    let first = secure(connected);
    let another = async {
        let _turn = ANOTHER.acquire().await?;
        tokio::time::sleep(LATE).await;
        let mut tcp = Tcp {
            beside: true,
            patience: None,
            turn: None,
            ..tcp.clone()
        };
        secure(tcp.call(uri.clone()).await?).await
    };
    tokio::select! {
        // If it fails, the request is sent again.
        result = first => result,
        Ok(stream) = another => {
            if let Some(turn) = &tcp.turn {
                turn.is_replaced();
            }
            REPLACED.fetch_add(1, Relaxed);
            Ok(stream)
        }
    }
}
/// A TLS handshake that takes longer than this gets another connection beside it. The copy
/// uses the one that is ready first. On about one new connection in 10,000, AWS doesn't
/// answer at all, and on the next one at once.
const LATE: Duration = Duration::from_secs(1);
/// Over a slow path, hundreds can take that long, and more connections would only add to
/// that. So one handshake is watched at a time, and there is at most one more in a second.
static ANOTHER: Semaphore = Semaphore::const_new(1);
static REPLACED: AtomicU64 = AtomicU64::new(0);
/// How many connections another one took the place of so far. What a request took says little
/// of the service if that has changed meanwhile.
pub(super) fn replaced() -> u64 {
    REPLACED.load(Relaxed)
}

async fn certificates(
    https: &OnceLock<Arc<rustls::ClientConfig>>,
) -> Result<Arc<rustls::ClientConfig>, BoxError> {
    Ok(match https.get() {
        Some(tls) => tls.clone(),
        None => {
            let tls = tokio::task::spawn_blocking(crate::tls::client_config).await?;
            https.get_or_init(|| with_http1(tls)).clone()
        }
    })
}
impl Service<http::Uri> for Connect {
    type Response = Stream;
    type Error = BoxError;
    type Future = Connecting<Stream>;
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        self.tcp.poll_ready(cx)
    }
    fn call(&mut self, uri: http::Uri) -> Self::Future {
        if let Some(stream) = multiplex::negotiated(&uri) {
            return Box::pin(async move { Ok(stream) });
        }
        let page = Pool::current() == Pool::Apart;
        let (ahead, mut opening) = (self.ahead.clone(), self.ahead.take(&uri, 0, page));
        let started = opening.is_some();
        let patience = pool::patience();
        let https = self.https.clone();
        let tcp = Tcp {
            patience: patience.clone(),
            ..self.tcp.clone()
        };
        let connect = async move {
            // The service may have refused or closed some of those that were opened ahead. Then
            // another that it has accepted is better than a new one.
            let any = async {
                while let Some(one) = opening {
                    if let Some(ahead::Ready::Single(mut stream)) = one.await {
                        if is_open(&mut stream) {
                            return Some(*stream);
                        }
                    }
                    opening = ahead.take(&uri, ahead::THERE, page);
                }
                None
            };
            // If they are stuck, there is time left for another.
            if let Ok(Some(stream)) = tokio::time::timeout(ahead.kept, any).await {
                return Ok(stream);
            }
            connect_to(uri, tcp, https, None).await
        };
        let connect = pool::open(connect, started);
        let end = self.tcp.end.clone();
        Box::pin(async move {
            tokio::select! {
                biased;
                connected = ports::within_time(patience.as_ref(), connect) => connected?,
                // The request took another connection. The pool lives for as long as this, and
                // the others cannot say goodbye before it lets go of them.
                () = end.comes() => Err("nothing needs it any more".into()),
            }
        })
    }
}
/// Whether the service has kept its end of a `stream` open that was not used yet. It
/// has nothing to say before it gets a request.
fn is_open(stream: &mut Stream) -> bool {
    let mut byte = [std::mem::MaybeUninit::uninit()];
    let mut byte = hyper::rt::ReadBuf::uninit(&mut byte);
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let said = hyper::rt::Read::poll_read(Pin::new(stream), &mut cx, byte.unfilled());
    said.is_pending()
}

/// Connects without TLS, and tells how far away the service is.
#[derive(Clone, Debug)]
struct Tcp {
    names: CoalescingDns,
    short_of_memory: bool,
    ahead: Weak<Ahead>,
    ports: Arc<ports::Ports>,
    /// Whether it is opened beside another one that is late.
    beside: bool,
    /// Without it, a connection fails if there is no port.
    patience: Option<ports::Patience>,
    turn: Option<Turn>,
    end: Arc<tcp::End>,
}
impl Tcp {
    /// Also returns how long this took once the address of the service was known.
    async fn connect(&self, uri: &http::Uri) -> Result<(TcpStream, Duration), BoxError> {
        let host = uri.host().ok_or("missing host")?.trim_matches(['[', ']']);
        let https = uri.scheme() == Some(&http::uri::Scheme::HTTPS);
        let port = uri.port_u16().unwrap_or(if https { 443 } else { 80 });
        let found = match host.parse() {
            Ok(address) => vec![address],
            Err(_) => self.names.resolve_dns(host).await?,
        };
        let addresses = found.into_iter().map(|ip| SocketAddr::new(ip, port));
        let began = Instant::now();
        let stream = tcp::connect(addresses.collect(), self.ports.lowest).await?;
        Ok((stream, began.elapsed()))
    }
}
impl Service<http::Uri> for Tcp {
    type Response = TokioIo<tcp::Listed>;
    type Error = BoxError;
    type Future = Connecting<TokioIo<tcp::Listed>>;
    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        Poll::Ready(Ok(()))
    }
    fn call(&mut self, uri: http::Uri) -> Self::Future {
        let tcp = self.clone();
        Box::pin(async move {
            if let Some(turn) = &tcp.turn {
                turn.starts();
            }
            // Those that are opened ahead of requests may never be needed.
            let asked = tcp.turn.is_none() && !tcp.beside;
            let connect = || tcp.connect(&uri);
            let (stream, took) = tcp
                .ports
                .connect(&uri, asked, tcp.patience.as_ref(), connect)
                .await?;
            if tcp.short_of_memory {
                keep_little_unsent(&stream);
            }
            if let Some(turn) = tcp.turn {
                turn.comes().await;
            } else if let Some(ahead) = tcp.ahead.upgrade().filter(|_| asked) {
                ahead.connected(&uri, took);
            }
            let sockets = tcp.ahead.upgrade().map(|ahead| ahead.sockets.clone());
            let mut stream = tcp::Listed::new(stream, sockets.unwrap_or_default());
            if uri.scheme() == Some(&http::uri::Scheme::HTTPS) {
                stream = stream.with_tls(tcp.end, took);
            }
            Ok(TokioIo::new(stream))
        })
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(in crate::s3) use tests::certified;
