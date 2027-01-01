//! Multiplex signed requests on one syq data path. The endpoint still
//! uses syq's ordinary HTTP/1.1 and HTTP/2 pools to reach the provider.
//! Small objects can share a stream in either direction. A group never
//! shares credentials, outcomes or the provider's request slots.
mod bulk;
use super::{
    continuations,
    transport::{self, Pool},
};
use crate::{
    bwlimit::BandwidthLimit,
    data_path::{mux, Pipe},
    s3::{
        retry::{self, Permanent},
        stall::Flight,
        tuning,
    },
};
use anyhow::{Context, Result};
use aws_smithy_runtime_api::client::{
    http::{
        http_client_fn, HttpClient, HttpConnector, HttpConnectorFuture, SharedHttpClient,
        SharedHttpConnector,
    },
    orchestrator::{HttpRequest, HttpResponse},
    result::ConnectorError,
};
use aws_smithy_types::body::SdkBody;
use bytes::Bytes;
use futures_util::FutureExt as _;
use h2::{client::SendRequest, RecvStream, SendStream};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;
use std::{
    io::Write,
    pin::Pin,
    sync::atomic::{AtomicBool, Ordering},
    sync::{Arc, Mutex},
    task::{ready, Context as TaskContext, Poll},
};

pub(crate) struct Gateway {
    pipe: Mutex<Option<Pipe>>,
    pub(crate) paced: bool,
    pub(in crate::s3) capacity: usize,
    client: tokio::sync::OnceCell<SharedHttpClient>,
}
impl std::fmt::Debug for Gateway {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("storage data path")
    }
}
impl Gateway {
    pub(crate) fn new(mut pipe: Pipe) -> Result<Arc<Self>> {
        let mut bytes = [0; 2];
        pipe.read_setup(&mut bytes)
            .context("read storage helper capacity")?;
        let capacity = usize::from(u16::from_be_bytes(bytes));
        anyhow::ensure!(
            (1..=tuning::small_object_room(1)).contains(&capacity),
            "invalid storage helper capacity"
        );
        Ok(Arc::new(Self {
            paced: pipe.path_rate != 0,
            capacity,
            pipe: Mutex::new(Some(pipe)),
            client: Default::default(),
        }))
    }

    pub(super) async fn client(&self) -> Result<SharedHttpClient> {
        self.client
            .get_or_try_init(|| async {
                let pipe = self
                    .pipe
                    .lock()
                    .unwrap()
                    .take()
                    .context("storage data path already closed")?;
                let send = mux::client(pipe).await?;
                let connector = SharedHttpConnector::new(Connector {
                    queue: (!self.paced).then(|| bulk::Queue::new(send.clone())),
                    channel: send,
                });
                Ok::<_, anyhow::Error>(http_client_fn(move |_, _| connector.clone()))
            })
            .await
            .cloned()
    }
}

#[derive(Clone, Debug)]
struct Connector {
    channel: SendRequest<Bytes>,
    queue: Option<bulk::Queue>,
}

// Private to the exact-build link. Append our value last and remove just
// that value before contacting storage, preserving any signed namesake.
const POOL: &str = "syq-pool";

fn push_pool(headers: &mut http::HeaderMap, pool: Pool) {
    let value = match pool {
        Pool::Usual => "usual",
        Pool::Small => "small",
        Pool::Callback => "callback",
        Pool::Fresh => "fresh",
        Pool::Apart => "apart",
    };
    headers.append(POOL, http::HeaderValue::from_static(value));
}

fn pop_pool(headers: &mut http::HeaderMap) -> Result<Pool> {
    let mut values = headers.get_all(POOL).iter().cloned().collect::<Vec<_>>();
    let choice = values.pop().context("missing storage connection choice")?;
    headers.remove(POOL);
    for value in values {
        headers.append(POOL, value);
    }
    match choice.as_bytes() {
        b"usual" => Ok(Pool::Usual),
        b"small" => Ok(Pool::Small),
        b"callback" => Ok(Pool::Callback),
        b"fresh" => Ok(Pool::Fresh),
        b"apart" => Ok(Pool::Apart),
        _ => anyhow::bail!("unknown storage connection choice"),
    }
}

/// With a response, private to the link as well: the request had to wait for a port at the
/// other end ([`transport::Held`]).
const HELD: &str = "syq-held";

fn send_held(parts: &mut http::response::Parts) {
    parts.headers.remove(HELD);
    if parts.extensions.get::<transport::Held>().is_some() {
        let yes = http::HeaderValue::from_static("1");
        parts.headers.insert(HELD, yes);
    }
}

fn receive_held(mut response: HttpResponse) -> HttpResponse {
    if response.headers_mut().remove(HELD).is_some() {
        response.add_extension(transport::Held);
    }
    response
}

impl HttpConnector for Connector {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let channel = self.channel.clone();
        let queue = self.queue.clone();
        let pool = Pool::current();
        HttpConnectorFuture::new(async move {
            let request = request
                .try_into_http1x()
                .map_err(|e| ConnectorError::user(e.into()))?;
            let queue = queue.filter(|_| bulk::eligible(&request, pool));
            let _ticket = queue.as_ref().map(bulk::Queue::enter);
            if let Some(queue) = queue.as_ref().filter(|queue| queue.busy()) {
                return queue.submit(request, pool).await.map(receive_held);
            }
            let result = individual(channel, request, pool).await?;
            HttpResponse::try_from(result)
                .map(receive_held)
                .map_err(|e| ConnectorError::other(e.into(), None))
        })
    }
}

async fn individual(
    channel: SendRequest<Bytes>,
    request: http::Request<SdkBody>,
    pool: Pool,
) -> Result<http::Response<SdkBody>, ConnectorError> {
    // The shared connection is the link to the helper. The helper
    // may use either version of HTTP to reach storage.
    let listing = continuations::interested() && continuations::listing(&request);
    let (mut parts, body) = request.into_parts();
    // The request is already signed. No profile, service credentials,
    // or permission to sign another request goes over the wire.
    parts.version = http::Version::HTTP_2;
    push_pool(&mut parts.headers, pool);
    for (name, value) in &mut parts.headers {
        if matches!(name.as_str(), "authorization" | "x-amz-security-token") {
            value.set_sensitive(true);
        }
    }
    let end = body.is_end_stream();
    let mut channel = channel.ready().await.map_err(link_error)?;
    let follow =
        (listing && end && channel.current_max_send_streams() > 1).then(tokio::time::Instant::now);
    if follow.is_none() && continuations::previewing() {
        return std::future::pending().await;
    }
    let (response, sender) = channel
        .send_request(http::Request::from_parts(parts, ()), end)
        .map_err(link_error)?;
    if follow.is_some() {
        continuations::submitted().await;
    }
    let result = if end {
        response.await.map_err(link_error)?
    } else {
        upload(response, body, sender).await?
    };
    if continuations::can_watch(follow, &result) && !result.body().is_end_stream() {
        Ok(result.map(|stream| SdkBody::from_body_1_x(continuations::watch(Incoming(stream)))))
    } else {
        Ok(result.map(incoming))
    }
}

async fn upload(
    response: impl std::future::Future<Output = Result<http::Response<RecvStream>, h2::Error>>,
    body: SdkBody,
    sender: SendStream<Bytes>,
) -> Result<http::Response<RecvStream>, ConnectorError> {
    let mut response = std::pin::pin!(response);
    tokio::select! {
        biased;
        result = &mut response => result,
        written = send_body(body, sender) => match written {
            Ok(()) => response.await,
            // A reset can arrive between the two polls. It may say that
            // the service already accepted this PUT. Never lose that
            // information by treating it as an ordinary interrupted send.
            Err(_) => response.now_or_never().ok_or_else(|| {
                ConnectorError::io(std::io::Error::other("storage data path upload interrupted").into())
            })?,
        }
    }.map_err(link_error)
}

// Private reset codes on our exact-build connection. A provider URL
// (which may itself grant access) must never be in a diagnostic.
const PROVIDER_IO: u32 = 0x53590001;
const PROVIDER_TIMEOUT: u32 = 0x53590002;
const PROVIDER_TLS: u32 = 0x53590003;
const PROVIDER_DNS: u32 = 0x53590004;
const PROVIDER_REJECTED: u32 = 0x53590005;
const ACCEPTED_EARLY: u32 = 0x53590006;

fn provider_error(error: &ConnectorError) -> h2::Reason {
    for cause in retry::causes(error) {
        if cause.is::<super::transport::AcceptedEarly>() {
            return ACCEPTED_EARLY.into();
        }
        if cause.is::<rustls::Error>()
            || cause
                .downcast_ref::<std::io::Error>()
                .and_then(std::io::Error::get_ref)
                .is_some_and(|inner| inner.is::<rustls::Error>())
        {
            return PROVIDER_TLS.into();
        }
        if cause.is::<aws_smithy_runtime_api::client::dns::ResolveDnsError>() {
            return PROVIDER_DNS.into();
        }
    }
    if error.is_user() || retry::marked_permanent(error) {
        PROVIDER_REJECTED.into()
    } else if error.is_timeout() {
        PROVIDER_TIMEOUT.into()
    } else {
        PROVIDER_IO.into()
    }
}

fn link_error(error: h2::Error) -> ConnectorError {
    if !error.is_reset() {
        // The helper session cannot be reopened midway through a copy.
        return Permanent::connector("the storage data path closed");
    }
    reset_error(error.reason().unwrap_or(h2::Reason::INTERNAL_ERROR))
}

fn reset_error(reason: h2::Reason) -> ConnectorError {
    match u32::from(reason) {
        ACCEPTED_EARLY => Permanent::connector(
            "storage accepted an upload before all of it was sent by the helper",
        ),
        PROVIDER_TLS => {
            Permanent::connector("the storage helper could not establish TLS with the service")
        }
        PROVIDER_REJECTED => Permanent::connector("the storage helper could not send the request"),
        PROVIDER_DNS => {
            ConnectorError::io("the storage helper could not resolve the service name".into())
        }
        PROVIDER_TIMEOUT => {
            ConnectorError::timeout("the storage helper timed out contacting the service".into())
        }
        PROVIDER_IO => ConnectorError::io(
            "the storage helper lost its connection to the service or could not connect".into(),
        ),
        _ if reason == h2::Reason::REFUSED_STREAM => Permanent::connector(
            "the storage helper refused a request outside the selected service",
        ),
        _ => ConnectorError::io("the storage helper interrupted this request".into()),
    }
}

fn incoming(stream: RecvStream) -> SdkBody {
    if stream.is_end_stream() {
        SdkBody::empty()
    } else {
        SdkBody::from_body_1_x(Incoming(stream))
    }
}

/// The sender's completion check ends at the tunnel. Check the last
/// handoff too, including a short body buffered ahead of the provider.
struct Outgoing {
    body: SdkBody,
    remaining: Option<u64>,
    sent: Arc<AtomicBool>,
    flight: Option<Flight>,
}

pub(super) fn outgoing(
    body: SdkBody,
    length: Option<u64>,
    flight: Option<Flight>,
) -> (SdkBody, Option<Arc<AtomicBool>>) {
    if body.is_end_stream() && length.unwrap_or_default() == 0 {
        return (body, None);
    }
    let sent = Arc::new(AtomicBool::new(length == Some(0)));
    let done = sent.clone();
    // The request may have to look for a connection more than once.
    let body = body.map_preserve_contents(move |body| {
        SdkBody::from_body_1_x(Outgoing {
            body,
            remaining: length,
            sent: done.clone(),
            flight: flight.clone(),
        })
    });
    (body, Some(sent))
}

impl Body for Outgoing {
    type Data = Bytes;
    type Error = aws_smithy_types::body::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let frame = ready!(Pin::new(&mut self.body).poll_frame(cx)).transpose()?;
        if let (Some(left), Some(bytes)) =
            (self.remaining, frame.as_ref().and_then(Frame::data_ref))
        {
            self.remaining = Some(
                left.checked_sub(bytes.len() as u64)
                    .ok_or("storage upload exceeds its declared length")?,
            );
        }
        let all = self.remaining.map_or_else(
            || frame.is_none() || self.body.is_end_stream(),
            |left| left == 0,
        );
        if all {
            self.sent.store(true, Ordering::Release);
        }
        if let Some(flight) = &self.flight {
            flight.taken(all);
        }
        Poll::Ready(frame.map(Ok))
    }
    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}
struct Incoming(RecvStream);
impl Body for Incoming {
    type Data = Bytes;
    type Error = h2::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if let Some(data) = ready!(self.0.poll_data(cx)) {
            let data = data?;
            self.0.flow_control().release_capacity(data.len())?;
            return Poll::Ready(Some(Ok(Frame::data(data))));
        }
        Poll::Ready(ready!(self.0.poll_trailers(cx))?.map(|headers| Ok(Frame::trailers(headers))))
    }
    fn is_end_stream(&self) -> bool {
        self.0.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

async fn send_body(mut body: SdkBody, mut sender: SendStream<Bytes>) -> Result<()> {
    loop {
        let frame = tokio::select! {
            biased;
            _ = std::future::poll_fn(|cx| sender.poll_reset(cx)) => anyhow::bail!("storage stream cancelled"),
            frame = body.frame() => frame,
        };
        let Some(frame) = frame else { break };
        let frame = frame.map_err(anyhow::Error::from_boxed)?;
        let data = match frame.into_data() {
            Ok(data) => data,
            Err(frame) => {
                if let Ok(headers) = frame.into_trailers() {
                    sender.send_trailers(headers)?;
                    return Ok(());
                }
                continue;
            }
        };
        if !data.is_empty() {
            let end = body.is_end_stream();
            mux::send(&mut sender, data, end).await?;
            if end {
                return Ok(());
            }
        }
    }
    sender.send_data(Bytes::new(), true)?;
    Ok(())
}

/// A remote transfer engine must never choose where a different machine
/// sends HTTP requests. The command machine installs the endpoint from the
/// signer, over its own control login, before either end starts work.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct Target {
    pub endpoint: String,
    pub bucket: String,
    pub read_only: bool,
}

struct Origin {
    base: http::Uri,
    prefix: String,
    read_only: bool,
}

impl Target {
    fn origin(self) -> Result<Origin> {
        let url = url::Url::parse(&self.endpoint)?;
        let base = url[..url::Position::BeforePath].parse::<http::Uri>()?;
        Ok(Origin {
            base,
            prefix: format!("{}/{}/", url.path().trim_end_matches('/'), self.bucket),
            read_only: self.read_only,
        })
    }
}

impl Origin {
    fn allows<B>(&self, request: &http::Request<B>) -> bool {
        let base = &self.base;
        let uri = request.uri();
        let allowed = matches!(*request.method(), http::Method::GET | http::Method::HEAD)
            || !self.read_only
                && matches!(
                    *request.method(),
                    http::Method::PUT | http::Method::POST | http::Method::DELETE
                );
        allowed
            && uri.scheme() == base.scheme()
            && uri.authority() == base.authority()
            && uri.path().starts_with(&self.prefix)
            && request
                .headers()
                .get_all(http::header::HOST)
                .iter()
                .all(|value| {
                    base.authority()
                        .is_some_and(|host| value.as_bytes() == host.as_str().as_bytes())
                })
    }
}

/// An engine next to a provider has no tunnel on that side. Meter it at
/// the same boundary, independently of the connection to the other service.
pub(super) fn limited(inner: SharedHttpClient, rate: u64) -> SharedHttpClient {
    if rate == 0 {
        return inner;
    }
    let budget = Arc::new(BandwidthLimit::new(rate));
    http_client_fn(move |settings, components| {
        SharedHttpConnector::new(Limited {
            inner: inner.http_connector(settings, components),
            budget: budget.clone(),
        })
    })
}

struct Limited {
    inner: SharedHttpConnector,
    budget: Arc<BandwidthLimit>,
}
impl std::fmt::Debug for Limited {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("paced storage connection")
    }
}

impl HttpConnector for Limited {
    fn call(&self, mut request: HttpRequest) -> HttpConnectorFuture {
        let length = request
            .headers()
            .get("content-length")
            .and_then(|n| n.parse().ok());
        let body = std::mem::replace(request.body_mut(), SdkBody::empty());
        let (body, delivered) = outgoing(paced(body, Some(&self.budget)), length, None);
        *request.body_mut() = body;
        let reply = self.inner.call(request);
        let budget = self.budget.clone();
        HttpConnectorFuture::new(async move {
            let mut response = reply.await?;
            if response.status().is_success()
                && delivered.is_some_and(|sent| !sent.load(Ordering::Acquire))
            {
                return Err(Permanent::connector(
                    "storage accepted an upload before all of it was sent",
                ));
            }
            let body = std::mem::replace(response.body_mut(), SdkBody::empty());
            *response.body_mut() = paced(body, Some(&budget));
            Ok(response)
        })
    }
}

/// Charge actual service body bytes at the provider connection. Keep
/// trailers intact, and do not count private framing or tunnel headers.
fn paced(body: SdkBody, limit: Option<&Arc<BandwidthLimit>>) -> SdkBody {
    let Some(limit) = limit.filter(|_| !body.is_end_stream()).cloned() else {
        return body;
    };
    body.map_preserve_contents(move |body| pace(body, limit.clone()))
}
fn pace(body: SdkBody, limit: Arc<BandwidthLimit>) -> SdkBody {
    use futures_util::StreamExt as _;
    let state = (body, Bytes::new(), limit);
    let frames = futures_util::stream::unfold(state, |(mut body, mut data, limit)| async move {
        if data.is_empty() {
            let frame = body.frame().await?;
            data = match frame {
                Ok(frame) => match frame.into_data() {
                    Ok(bytes) => bytes,
                    Err(other) => return Some((Ok(other), (body, data, limit))),
                },
                Err(error) => return Some((Err(error), (body, data, limit))),
            };
        }
        let piece = data.split_to(
            data.len()
                .min(limit.request_bytes().min(tuning::PATH_BUFFER) as usize),
        );
        let now = tokio::time::Instant::now().into_std();
        let at = limit.reserve(now, piece.len() as u64);
        if at > now {
            tokio::time::sleep_until(at.into()).await;
        }
        Some((Ok(Frame::data(piece)), (body, data, limit)))
    });
    // The SDK may poll the body one last time for trailers after EOF.
    SdkBody::from_body_1_x(http_body_util::StreamBody::new(frames.fuse()))
}

/// A batch can outgrow the helper's current request limit even with
/// plenty of spare sockets. Header deadlines already run in this queue.
/// Admit waiters in order so new arrivals cannot starve them. Release
/// the lock before sending so all admitted requests run concurrently.
struct ProviderRequests {
    room: Arc<tuning::Budget>,
    order: Option<tokio::sync::Mutex<()>>,
}
impl ProviderRequests {
    fn new(capacity: usize, callback_batch: bool) -> Self {
        let room = Arc::new(tuning::Budget::new(None, Some(capacity)));
        let (initial, gradual) = tuning::small_object_requests(false);
        room.configure(initial, capacity, gradual);
        Self {
            room,
            order: callback_batch.then(|| tokio::sync::Mutex::new(())),
        }
    }

    async fn acquire(&self) -> tuning::Permit {
        let _turn = match &self.order {
            Some(order) => Some(order.lock().await),
            None => None,
        };
        self.room.acquire().await
    }
}

/// Both kinds of WAN stream use the same provider admission, pacing, connection
/// pools and early-success check. Only the helper counts provider service time.
struct Provider {
    target: Option<Origin>,
    limit: Option<Arc<BandwidthLimit>>,
    room: ProviderRequests,
    transport: transport::Transport,
    grouped: tokio::sync::Semaphore,
}

struct Receipt {
    // A short error response still occupies the storage connection. Hold
    // admission until its body is done, but count only successful transfers.
    slot: Option<tuning::Permit>,
    transferred: Option<u64>,
}

impl Receipt {
    fn complete(self) {
        if let (Some(mut slot), Some(bytes)) = (self.slot, self.transferred) {
            slot.completed(bytes);
        }
    }
}

impl Provider {
    fn allows<B>(&self, request: &http::Request<B>) -> bool {
        self.target
            .as_ref()
            .is_none_or(|target| target.allows(request))
    }

    async fn individual(
        &self,
        mut request: http::Request<SdkBody>,
        pool: Pool,
    ) -> Result<(http::Response<SdkBody>, Receipt)> {
        // Waiting streams mustn't tie up the WAN receive window. Long
        // bodies instead use the copy's own part and object admission.
        let permit = if request.body().is_end_stream() {
            Some(self.room.acquire().await)
        } else if content_length(request.headers()).is_some_and(|n| n <= tuning::PATH_BUFFER) {
            let body = std::mem::replace(request.body_mut(), SdkBody::empty());
            let data = http_body_util::Limited::new(body, tuning::PATH_BUFFER as usize)
                .collect()
                .await
                .map_err(|_| anyhow::anyhow!("short body interrupted"))?;
            anyhow::ensure!(
                data.trailers().is_none(),
                "unexpected trailers in a short storage request"
            );
            *request.body_mut() = data.to_bytes().into();
            Some(self.room.acquire().await)
        } else {
            None
        };
        self.request(request, pool, permit).await
    }

    async fn request(
        &self,
        request: http::Request<SdkBody>,
        pool: Pool,
        mut permit: Option<tuning::Permit>,
    ) -> Result<(http::Response<SdkBody>, Receipt)> {
        let (mut parts, body) = request.into_parts();
        parts.version = http::Version::HTTP_11;
        let length = content_length(&parts.headers);
        let (body, delivered) = outgoing(paced(body, self.limit.as_ref()), length, None);
        let request = HttpRequest::try_from(http::Request::from_parts(parts, body))?;
        let attempt = async {
            tuning::sends(request.method());
            let send = async { self.transport.send(request, pool).await };
            let reply = match pool {
                Pool::Small => transport::whole_object(0, send).await,
                Pool::Callback => transport::callback_request(true, send).await,
                _ => send.await,
            };
            let status = reply.as_ref().ok().map(|r| r.status().as_u16());
            let wait = reply
                .as_ref()
                .ok()
                .filter(|_| matches!(status, Some(429 | 503)))
                .and_then(crate::s3::retry::server_delay)
                .unwrap_or_default();
            tuning::attempted(status, wait);
            reply.map_err(anyhow::Error::from)
        };
        let reply = match &permit {
            Some(slot) => slot.run(attempt).await?,
            None => attempt.await?,
        };
        let (mut parts, body) = reply.try_into_http1x()?.into_parts();
        let bytes = length
            .unwrap_or_default()
            .saturating_add(if body.is_end_stream() {
                0
            } else {
                content_length(&parts.headers).unwrap_or_default()
            });
        let success = parts.status.is_success();
        if success && delivered.is_some_and(|sent| !sent.load(Ordering::Acquire)) {
            return Err(transport::AcceptedEarly::error().into());
        }
        // Large responses have their own range slots. A slow WAN must not
        // leave subsequent requests waiting here past their header deadline.
        if bytes > tuning::PATH_BUFFER {
            permit.take();
        }
        parts.version = http::Version::HTTP_2;
        strip_hop_headers(&mut parts.headers);
        send_held(&mut parts);
        let response = http::Response::from_parts(parts, paced(body, self.limit.as_ref()));
        Ok((
            response,
            Receipt {
                slot: permit,
                transferred: success.then_some(bytes),
            },
        ))
    }

    async fn single(
        &self,
        request: http::Request<RecvStream>,
        response: &mut h2::server::SendResponse<Bytes>,
    ) -> Result<()> {
        let mut request = request.map(incoming);
        let pool = pop_pool(request.headers_mut())?;
        let (reply, receipt) = tokio::select! {
            biased;
            _ = std::future::poll_fn(|cx| response.poll_reset(cx)) => return Ok(()),
            outcome = self.individual(request, pool) => outcome?,
        };
        let (parts, body) = reply.into_parts();
        let end = body.is_end_stream();
        let sender = response.send_response(http::Response::from_parts(parts, ()), end)?;
        if !end {
            send_body(body, sender).await?;
        }
        receipt.complete();
        Ok(())
    }
}

fn failure(error: &anyhow::Error) -> h2::Reason {
    // Don't report a provider URL, which may itself grant access.
    error
        .downcast_ref::<ConnectorError>()
        .map_or(h2::Reason::INTERNAL_ERROR, provider_error)
}

pub(crate) fn serve(
    mut pipe: Pipe,
    target: Option<Target>,
    bwlimit: u64,
    callback_batch: bool,
) -> Result<()> {
    let target = target.map(Target::origin).transpose()?;
    let limit = (bwlimit != 0).then(|| Arc::new(BandwidthLimit::new(bwlimit)));
    crate::s3::runtime()?.block_on(async {
        // Send the socket budget with the greeting, before the HTTP/2
        // preface. Short bodies can still queue here over the long link.
        let capacity = tuning::small_object_capacity(1).unwrap_or(4);
        pipe.output
            .write_all(&u16::try_from(capacity)?.to_be_bytes())?;
        pipe.output.flush()?;
        let (mut connection, _lifetime) = mux::server(pipe).await?;
        // A WAN's worth of requests queued over one link need far fewer
        // connections close to the provider. Use the same adaptive budget
        // as a copy made at this end and count only time at the provider.
        let provider = Arc::new(Provider {
            target,
            limit,
            room: ProviderRequests::new(capacity, callback_batch),
            transport: transport::transport(Default::default(), None, false),
            grouped: tokio::sync::Semaphore::new(bulk::CAPACITY),
        });
        while let Some(request) = connection.accept().await {
            let (request, mut response) = request?;
            let group = request.method().as_str() == bulk::METHOD;
            if !group && !provider.allows(&request) {
                response.send_reset(h2::Reason::REFUSED_STREAM);
                continue;
            }
            let provider = provider.clone();
            tokio::spawn(async move {
                if group {
                    let _ = bulk::serve(provider, request.into_body(), response).await;
                } else if let Err(error) = provider.single(request, &mut response).await {
                    response.send_reset(failure(&error));
                }
            });
        }
        Ok(())
    })
}

pub(crate) fn request_limit(rate: u64) -> usize {
    (rate.saturating_mul(4) / tuning::PATH_BUFFER).clamp(1, 65536) as usize
}

/// A cap above even the shortest requests' memory limit cannot bind an
/// automatic copy. Installing a shared ceiling would make each relay part
/// wait for its whole read before starting the write.
pub(crate) fn limits_requests(limit: usize) -> bool {
    limit < tuning::small_object_room(1)
}

pub(super) fn content_length(headers: &http::HeaderMap) -> Option<u64> {
    headers
        .get(http::header::CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .parse()
        .ok()
}

fn strip_hop_headers(headers: &mut http::HeaderMap) {
    for name in [
        "connection",
        "transfer-encoding",
        "keep-alive",
        "proxy-connection",
        "upgrade",
    ] {
        headers.remove(name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_link_tells_which_requests_had_to_wait_for_a_port() {
        for held in [true, false] {
            // The service has no say in this.
            let answer = http::Response::builder().header(HELD, "1");
            let mut answer = answer.body(SdkBody::empty()).unwrap();
            if held {
                answer.extensions_mut().insert(transport::Held);
            }
            let answer = HttpResponse::try_from(answer).unwrap();
            let (mut parts, body) = answer.try_into_http1x().unwrap().into_parts();
            send_held(&mut parts);
            // Only headers go over the link.
            let mut there = http::Response::new(body);
            *there.headers_mut() = parts.headers;
            let there = receive_held(HttpResponse::try_from(there).unwrap());
            assert_eq!(there.extension::<transport::Held>().is_some(), held);
            assert!(there.headers().get(HELD).is_none());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_distant_helper_with_room_can_start_the_next_page() {
        use crate::s3::{client::continuations::Continuations, listing::engine::Page};
        use http_body_util::BodyExt;
        use tokio::time::{sleep, Duration};

        const FIRST: &str = "<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>B</NextContinuationToken><Contents>";
        const END: &str = "<Key>item</Key></Contents></ListBucketResult>";
        for (lag_ms, streams, early) in [(0, 8, false), (50, 1, false), (50, 8, true)] {
            let (client, server) = tokio::io::duplex(8192);
            let peer = tokio::spawn(async move {
                let mut server = h2::server::Builder::new()
                    .max_concurrent_streams(streams)
                    .handshake::<_, Bytes>(server)
                    .await
                    .unwrap();
                let (first, mut reply) = server.accept().await.unwrap().unwrap();
                assert_eq!(
                    first.uri().query().unwrap(),
                    "list-type=2&continuation-token=A"
                );
                sleep(Duration::from_millis(lag_ms)).await;
                let mut body = reply.send_response(http::Response::new(()), false).unwrap();
                body.send_data(Bytes::from_static(FIRST.as_bytes()), false)
                    .unwrap();
                // Wait in virtual time while driving the connection. A page
                // started from the hint will arrive before the first ends.
                let second = tokio::select! {
                    request = server.accept() => Some(request.unwrap().unwrap()),
                    _ = sleep(Duration::from_secs(1)) => None,
                };
                assert_eq!(second.is_some(), early, "delay {lag_ms}, streams {streams}");
                body.send_data(Bytes::from_static(END.as_bytes()), true)
                    .unwrap();
                let (next, mut reply) = match second {
                    Some(next) => next,
                    None => server.accept().await.unwrap().unwrap(),
                };
                assert_eq!(
                    next.uri().query().unwrap(),
                    "list-type=2&continuation-token=B"
                );
                reply.send_response(http::Response::new(()), true).unwrap();
                assert!(server.accept().await.is_none());
            });
            let (channel, driver) = h2::client::handshake(client).await.unwrap();
            let driver = tokio::spawn(driver);
            let pages = Continuations::default();
            let send = |name: String| {
                let channel = channel.clone();
                async move {
                    let preview = continuations::previewing();
                    let request = http::Request::get(format!(
                        "https://example.test/?list-type=2&continuation-token={name}"
                    ))
                    .body(SdkBody::empty())
                    .unwrap();
                    let response = individual(channel, request, Pool::Usual).await.unwrap();
                    let data = response.into_body().collect().await.unwrap().to_bytes();
                    if name == "A" {
                        assert_eq!(data, format!("{FIRST}{END}"));
                        Ok(Page {
                            next: Some("B".into()),
                            ..Page::default()
                        })
                    } else {
                        // The server can't see a request queued behind its
                        // stream limit. Check when this attempt began too.
                        assert_eq!(preview, early, "delay {lag_ms}, streams {streams}");
                        assert!(data.is_empty());
                        Ok(Page {
                            complete: true,
                            ..Page::default()
                        })
                    }
                }
            };
            assert_eq!(
                pages.page("A", send).await.unwrap().next.as_deref(),
                Some("B")
            );
            assert!(pages.page("B", send).await.unwrap().complete);
            drop(pages);
            drop(channel);
            peer.await.unwrap();
            driver.await.unwrap().unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_constrained_helper_admits_waiting_requests_in_order() {
        assert!(ProviderRequests::new(2, false).order.is_none());
        assert!(ProviderRequests::new(256, true).order.is_some());
        let room = ProviderRequests::new(2, true);
        // Both provider requests can run together.
        let first = room.acquire().now_or_never().unwrap();
        let second = room.acquire().now_or_never().unwrap();
        let mut waiting = Box::pin(room.acquire());
        let mut cancelled = Box::pin(room.acquire());
        assert!(waiting.as_mut().now_or_never().is_none());
        assert!(cancelled.as_mut().now_or_never().is_none());

        // A new task polls before the waiter that the release just woke.
        drop(first);
        let mut late = Box::pin(room.acquire());
        assert!(late.as_mut().now_or_never().is_none());
        let admitted = waiting.now_or_never().unwrap();
        drop(second);
        // Cancelling the next waiter must pass the free slot along.
        drop(cancelled);
        let last = late.now_or_never().unwrap();
        drop((admitted, last));
    }

    #[test]
    fn a_premature_success_has_a_specific_reset_without_provider_details() {
        let error = transport::AcceptedEarly::error();
        assert_eq!(u32::from(provider_error(&error)), ACCEPTED_EARLY);
        let unrelated = Permanent::connector("request contains private details");
        assert_eq!(u32::from(provider_error(&unrelated)), PROVIDER_REJECTED);
    }

    #[tokio::test(start_paused = true)]
    async fn an_early_success_stays_permanent_when_the_sender_sees_the_reset_first() {
        let (client, server) = tokio::io::duplex(8192);
        let helper = tokio::spawn(async move {
            let mut server = h2::server::handshake(server).await.unwrap();
            let (_request, mut response) = server.accept().await.unwrap().unwrap();
            response.send_reset(ACCEPTED_EARLY.into());
            server.accept().await
        });
        let (mut client, connection) = h2::client::handshake(client).await.unwrap();
        let driver = tokio::spawn(connection);
        let (mut response, mut sender) = client
            .send_request(
                http::Request::put("https://fixture/key").body(()).unwrap(),
                false,
            )
            .unwrap();
        let reason = std::future::poll_fn(|cx| sender.poll_reset(cx))
            .await
            .unwrap();
        assert_eq!(u32::from(reason), ACCEPTED_EARLY);
        // Make the initial response poll miss the reset, as if it
        // arrived just before polling the upload.
        let mut first = true;
        let late = std::future::poll_fn(|cx| {
            if std::mem::take(&mut first) {
                Poll::Pending
            } else {
                response.poll_unpin(cx)
            }
        });
        let error = upload(late, SdkBody::from("body"), sender)
            .await
            .unwrap_err();
        assert!(retry::marked_permanent(&error), "{error:?}");
        assert!(retry::causes(&error).any(|e| e.to_string().contains("accepted an upload")));
        helper.abort();
        driver.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn a_cancelled_stream_releases_a_stalled_provider_body() {
        let (client, server) = tokio::io::duplex(8192);
        let handle = tokio::spawn(async move {
            let mut server = h2::server::handshake(server).await.unwrap();
            let (_, mut response) = server.accept().await.unwrap().unwrap();
            let stream = response
                .send_response(http::Response::new(()), false)
                .unwrap();
            let body = http_body_util::StreamBody::new(futures_util::stream::pending::<
                std::io::Result<Frame<Bytes>>,
            >());
            tokio::select! {
                next = server.accept() => panic!("unexpected request: {next:?}"),
                result = send_body(SdkBody::from_body_1_x(body), stream) => result,
            }
        });
        let (mut client, connection) = h2::client::handshake(client).await.unwrap();
        let driver = tokio::spawn(connection);
        let (response, mut request) = client
            .send_request(
                http::Request::get("https://fixture/key").body(()).unwrap(),
                true,
            )
            .unwrap();
        let response = response.await.unwrap();
        request.send_reset(h2::Reason::CANCEL);
        let result = tokio::time::timeout(std::time::Duration::from_secs(2), handle)
            .await
            .unwrap()
            .unwrap();
        assert!(result.unwrap_err().to_string().contains("cancelled"));
        drop(response);
        drop(client);
        driver.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn uploads_and_downloads_share_the_provider_body_limit() {
        let limit = Arc::new(BandwidthLimit::new(4096));
        let start = tokio::time::Instant::now();
        for value in [7, 11] {
            let input = vec![value; 4096];
            let bytes = paced(SdkBody::from(input.clone()), Some(&limit))
                .collect()
                .await
                .unwrap()
                .to_bytes();
            assert_eq!(bytes.as_ref(), input);
        }
        assert!(
            limit
                .reservations
                .load(std::sync::atomic::Ordering::Relaxed)
                > 2
        );
        assert!(start.elapsed() >= std::time::Duration::from_millis(1500));
    }

    /// A request can have to look for a connection to the service more than once.
    #[tokio::test]
    async fn a_short_upload_can_be_sent_again() {
        for limit in [None, Some(Arc::new(BandwidthLimit::new(1 << 20)))] {
            let body = paced(SdkBody::from("body"), limit.as_ref());
            let (body, sent) = outgoing(body, Some(4), None);
            let again = body.try_clone().unwrap();
            drop(body);
            let sent = sent.unwrap();
            assert!(!sent.load(Ordering::Acquire));
            assert_eq!(again.collect().await.unwrap().to_bytes(), "body");
            assert!(sent.load(Ordering::Acquire));
        }
    }

    #[test]
    fn the_link_preserves_connection_choice_and_all_original_headers() {
        for pool in [
            Pool::Usual,
            Pool::Small,
            Pool::Callback,
            Pool::Fresh,
            Pool::Apart,
        ] {
            for existing in [false, true] {
                let mut headers = http::HeaderMap::new();
                if existing {
                    headers.append(POOL, "signed".parse().unwrap());
                    headers.append(POOL, "also-signed".parse().unwrap());
                }
                let before = headers.clone();
                push_pool(&mut headers, pool);
                assert_eq!(pop_pool(&mut headers).unwrap(), pool);
                assert_eq!(headers, before);
            }
        }
    }

    #[test]
    fn a_delegated_reader_only_contacts_the_selected_service() {
        let origin = Target {
            endpoint: "https://objects.example:9011/api/".to_owned(),
            bucket: "images".to_owned(),
            read_only: true,
        }
        .origin()
        .unwrap();
        let url = "https://objects.example:9011/api/images/a%2Bb";
        assert!(origin.allows(&http::Request::get(url).body(()).unwrap()));
        for request in [
            http::Request::put(url),
            http::Request::delete(url),
            http::Request::get(url).header("host", "other.example"),
            http::Request::get("http://objects.example:9011/api/images/a"),
            http::Request::get("https://objects.example/api/images/a"),
            http::Request::get("https://objects.example:9011/api/images2/a"),
            http::Request::get("https://elsewhere.example:9011/api/images/a"),
        ] {
            assert!(!origin.allows(&request.body(()).unwrap()));
        }
    }
}
