//! Spread concurrent small objects over several HTTP/2 connections.
//!
//! The request tuner still decides how much work to admit. As that number
//! grows, grow both the number of independent TCP connections and the number
//! of streams on each one. An opening takes a request slot too. Don't queue
//! a burst behind a handshake or a peer's stream limit.
use super::{
    certificates, http1, pool, BoxError, CaptureSmithyConnection, Connect, ConnectTimedOut,
    ConnectionMetadata, ConnectorError, HttpResponse, HttpsConnector, SdkBody, Service, Stream,
    TokioExecutor, CONNECT_TIMEOUT,
};
use crate::s3::tuning::FIRST_TRIP as SMALL;
use http::{uri::Authority, Method, Request, Uri};
use hyper::{body::Incoming, client::conn::http2};
use hyper_util::client::legacy::{self, connect::Connection};
use std::{
    collections::HashMap,
    future::{poll_fn, Future},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
        Arc, Mutex, OnceLock, Weak,
    },
    task::{Context, Poll},
    time::Duration,
};

// Don't pay for a separate pool when a handful of warm connections suffice.
const INDEPENDENT: usize = 8;
// As in the usual pool, free connections that have been idle for 90 s.
const IDLE: Duration = Duration::from_secs(90);

tokio::task_local! {
    static GET_SIZE: u64;
    // If the service chose HTTP/1.1, give the connection to hyper's usual
    // pool for this request. A connection already idle there may win.
    static HTTP1: (Authority, Mutex<Option<Box<Stream>>>);
}

/// Only the caller knows the expected length of a GET. An open-ended
/// stream and a part of a large file stay independent.
pub(in crate::s3) fn object_get<F: Future>(size: u64, call: F) -> impl Future<Output = F::Output> {
    GET_SIZE.scope(size, call)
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

fn eligible(request: &Request<SdkBody>) -> bool {
    if request.uri().scheme_str() != Some("https") {
        return false;
    }
    let headers = request.headers();
    let small = match *request.method() {
        Method::GET => GET_SIZE.try_with(|&size| size <= SMALL).unwrap_or(false),
        Method::PUT => {
            headers
                .get(http::header::CONTENT_LENGTH)
                .and_then(|length| length.to_str().ok()?.parse::<u64>().ok())
                .is_some_and(|size| size <= SMALL)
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
    tls: OnceLock<Arc<rustls::ClientConfig>>,
    origins: Mutex<HashMap<Authority, Arc<Mutex<Origin>>>>,
}

#[derive(Default, Debug)]
struct Origin {
    active: usize,
    opening: usize,
    http1: bool,
    sweeping: bool,
    ready: Vec<Arc<Socket>>,
}

impl Origin {
    fn add(origin: &Arc<Mutex<Self>>, socket: Arc<Socket>) {
        let mut state = origin.lock().unwrap();
        state.opening -= 1;
        if state.http1 {
            return;
        }
        state.ready.push(socket);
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
struct Socket {
    sender: http2::SendRequest<SdkBody>,
    driver: Weak<Mutex<http2::Connection<Stream, SdkBody, TokioExecutor>>>,
    busy: AtomicUsize,
    limit: AtomicUsize,
    retired: AtomicBool,
    idle: AtomicBool,
}

pub(super) struct Turn {
    origin: Arc<Mutex<Origin>>,
    socket: Option<Arc<Socket>>,
    opening: Option<Arc<Pools>>,
}

impl Pools {
    pub(super) fn new(connect: Connect) -> Self {
        Self {
            connect,
            tls: OnceLock::new(),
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
        if state.http1
            || (list
                && (state.active != 0
                    || (state.ready.is_empty()
                        && self.connect.ahead.connected_before(request.uri()))))
        {
            return None;
        }
        state.active += 1;
        let mut turn = Turn {
            origin: origin.clone(),
            socket: None,
            opening: None,
        };
        state.ready.retain(|socket| {
            !socket.sender.is_closed()
                && !socket.retired.load(Relaxed)
                && socket.limit.load(Relaxed) > 0
        });
        let best = state
            .ready
            .iter()
            .filter(|s| s.busy.load(Relaxed) < s.limit.load(Relaxed))
            .min_by_key(|s| s.busy.load(Relaxed));
        // A square pool gives 16 paths for 256 requests and 64 for 4096.
        // Count openings towards that goal, but use an already open socket
        // while those are on their way. Try just one until ALPN confirms h2.
        let paths = state.ready.len() + state.opening;
        let grow = if state.ready.is_empty() {
            (list || state.active > INDEPENDENT) && state.opening == 0
        } else {
            paths * paths < state.active || (best.is_none() && state.opening == 0)
        };
        if grow {
            state.opening += 1;
            turn.opening = Some(self.clone());
        } else if let Some(socket) = best {
            socket.busy.fetch_add(1, Relaxed);
            turn.socket = Some(socket.clone());
        }
        Some(turn)
    }

    async fn open(&self, uri: Uri) -> Result<Stream, BoxError> {
        let config = certificates(&self.connect.https).await?;
        let tls = self.tls.get_or_init(|| {
            let mut config = (*config).clone();
            config.alpn_protocols.insert(0, b"h2".to_vec());
            Arc::new(config)
        });
        HttpsConnector::from((self.connect.tcp.clone(), tls.clone()))
            .call(uri)
            .await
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
            socket.busy.fetch_sub(1, Relaxed);
            socket.idle.store(false, Relaxed);
        }
    }
}

impl Turn {
    pub(super) async fn send(
        mut self,
        mut request: Request<SdkBody>,
        usual: legacy::Client<Connect, SdkBody>,
        reuse: Option<pool::Wait>,
    ) -> Result<HttpResponse, ConnectorError> {
        if let Some(pools) = &self.opening {
            let stream =
                tokio::time::timeout(CONNECT_TIMEOUT, Box::pin(pools.open(request.uri().clone())))
                    .await
                    .map_err(|_| ConnectorError::timeout(ConnectTimedOut.into()))?
                    .map_err(ConnectorError::io)?;
            if !stream.connected().is_negotiated_h2() {
                {
                    let mut state = self.origin.lock().unwrap();
                    state.http1 = true;
                    state.ready.clear();
                }
                let handoff = (
                    request.uri().authority().unwrap().clone(),
                    Mutex::new(Some(Box::new(stream))),
                );
                return HTTP1.scope(handoff, http1(&usual, request, reuse)).await;
            }
            let socket = Box::pin(Socket::start(stream)).await?;
            Origin::add(&self.origin, socket.clone());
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
        let response = match socket.sender.clone().try_send_request(request).await {
            Ok(response) => response,
            Err(mut failure) => {
                socket.retired.store(true, Relaxed);
                // Only an untouched request can be sent elsewhere. Once
                // dispatched, the existing S3 retry budget owns the error.
                if let Some(untouched) = failure.take_message() {
                    return http1(&usual, untouched, reuse).await;
                }
                let error = failure.into_error();
                return Err(if error.is_user() {
                    ConnectorError::user(error.into())
                } else {
                    ConnectorError::io(error.into())
                });
            }
        };
        // Hyper reads SETTINGS in a separate task, which needn't wake the
        // sender. Sample the negotiated limit once headers have arrived.
        if let Some(driver) = socket.driver.upgrade() {
            socket
                .limit
                .store(driver.lock().unwrap().current_max_send_streams(), Relaxed);
        }
        HttpResponse::try_from(
            response.map(|body| SdkBody::from_body_1_x(Answer { body, _turn: self })),
        )
        .map_err(|error| ConnectorError::other(error.into(), None))
    }
}

impl Socket {
    async fn start(stream: Stream) -> Result<Arc<Self>, ConnectorError> {
        let (sender, driver) = http2::handshake(TokioExecutor::new(), stream)
            .await
            .map_err(|error| ConnectorError::io(error.into()))?;
        let driver = Arc::new(Mutex::new(driver));
        let socket = Arc::new(Self {
            sender,
            driver: Arc::downgrade(&driver),
            busy: AtomicUsize::new(1),
            limit: AtomicUsize::new(1),
            retired: AtomicBool::new(false),
            idle: AtomicBool::new(false),
        });
        tokio::spawn(poll_fn(move |cx| {
            Pin::new(&mut *driver.lock().unwrap()).poll(cx)
        }));
        Ok(socket)
    }
}

/// Keep the stream counted through the response body and release it on
/// cancellation, even when the caller never reads it.
struct Answer {
    body: Incoming,
    _turn: Turn,
}
impl http_body::Body for Answer {
    type Data = bytes::Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
    fn size_hint(&self) -> http_body::SizeHint {
        self.body.size_hint()
    }
}

#[cfg(test)]
mod tests;
