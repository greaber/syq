//! Multiplex signed requests on one syq data path. The endpoint still
//! uses syq's ordinary HTTP/1.1 and HTTP/2 pools to reach the provider.
//! HTTP/2 between the two syq processes supplies independent streams,
//! cancellation, framing, and connection and per-stream flow control.
use super::transport::{self, Pool};
use crate::{
    bwlimit::BandwidthLimit,
    data_path::{mux, Pipe},
    s3::{
        retry::{self, Permanent},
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
    time::Duration,
};
use tokio::sync::Semaphore;

pub(crate) struct Gateway {
    pipe: Mutex<Option<Pipe>>,
    pub(crate) paced: bool,
    round_trip: Duration,
    sockets: Sockets,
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
            round_trip: pipe.round_trip,
            sockets: Sockets::new(capacity),
            pipe: Mutex::new(Some(pipe)),
            client: Default::default(),
        }))
    }

    /// A rate limit can make a greeting slow without leaving room
    /// for more requests. Keep the usual start on those paths.
    pub(crate) fn callback_delay(&self, provider_rate: u64) -> Duration {
        if self.paced || provider_rate != 0 {
            Duration::ZERO
        } else {
            self.round_trip
        }
    }

    pub(super) async fn client(
        &self,
        cancellation: Arc<crate::s3::cancel::Cancellation>,
    ) -> Result<SharedHttpClient> {
        let transport = self
            .client
            .get_or_try_init(|| async {
                let pipe = self
                    .pipe
                    .lock()
                    .unwrap()
                    .take()
                    .context("storage data path already closed")?;
                let connector = Connector {
                    send: mux::client(pipe).await?,
                };
                Ok::<_, anyhow::Error>(http_client_fn(move |_, _| {
                    SharedHttpConnector::new(connector.clone())
                }))
            })
            .await?;
        Ok(crate::s3::cancel::with_sockets(
            transport.clone(),
            cancellation,
            Some(self.sockets.clone()),
        ))
    }
}

#[derive(Clone, Debug)]
struct Connector {
    send: SendRequest<Bytes>,
}

/// Bound streamed bodies at the caller, before the header deadline
/// and before a queued upload can fill the HTTP/2 receive window.
/// Short requests can still share the entire path to the helper.
#[derive(Clone, Debug)]
pub(in crate::s3) struct Sockets {
    uploads: Arc<Semaphore>,
    downloads: Arc<Semaphore>,
}

impl Sockets {
    fn new(capacity: usize) -> Self {
        Self {
            uploads: Arc::new(Semaphore::new(capacity)),
            downloads: Arc::new(Semaphore::new(capacity)),
        }
    }

    pub(in crate::s3) fn queue(&self, request: &HttpRequest) -> Option<Arc<Semaphore>> {
        if !request.body().is_end_stream() {
            let length = request
                .headers()
                .get("content-length")
                .and_then(|n| n.parse().ok());
            return (!buffered(length)).then(|| self.uploads.clone());
        }
        if request.method() != "GET" {
            return None;
        }
        // A callback first asks for a small prefix even when the size
        // is unknown. A planned whole-object GET already knows its size.
        let short = match request.headers().get("range") {
            Some(range) => buffered(range_size(range)),
            None => Pool::current() == Pool::Small,
        };
        (!short).then(|| self.downloads.clone())
    }
}

fn range_size(range: &str) -> Option<u64> {
    let (start, end) = range.strip_prefix("bytes=")?.split_once('-')?;
    let bytes = end.parse::<u64>().ok()?.checked_sub(start.parse().ok()?)?;
    bytes.checked_add(1)
}

// Private to the exact-build link. Append our value last and remove just
// that value before contacting storage, preserving any signed namesake.
const POOL: &str = "syq-pool";

fn push_pool(headers: &mut http::HeaderMap, pool: Pool) {
    let value = match pool {
        Pool::Usual => "usual",
        Pool::Small => "small",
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
        b"fresh" => Ok(Pool::Fresh),
        b"apart" => Ok(Pool::Apart),
        _ => anyhow::bail!("unknown storage connection choice"),
    }
}
impl HttpConnector for Connector {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let channel = self.send.clone();
        let pool = Pool::current();
        HttpConnectorFuture::new(async move {
            let request = request
                .try_into_http1x()
                .map_err(|e| ConnectorError::user(e.into()))?;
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
            let (response, sender) = channel
                .send_request(http::Request::from_parts(parts, ()), end)
                .map_err(link_error)?;
            let result = if end {
                response.await.map_err(link_error)?
            } else {
                upload(response, body, sender).await?
            };
            HttpResponse::try_from(result.map(incoming))
                .map_err(|e| ConnectorError::other(e.into(), None))
        })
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
    match error.reason().map(u32::from) {
        Some(ACCEPTED_EARLY) => Permanent::connector(
            "storage accepted an upload before all of it was sent by the helper",
        ),
        Some(PROVIDER_TLS) => {
            Permanent::connector("the storage helper could not establish TLS with the service")
        }
        Some(PROVIDER_REJECTED) => {
            Permanent::connector("the storage helper could not send the request")
        }
        Some(PROVIDER_DNS) => {
            ConnectorError::io("the storage helper could not resolve the service name".into())
        }
        Some(PROVIDER_TIMEOUT) => {
            ConnectorError::timeout("the storage helper timed out contacting the service".into())
        }
        Some(PROVIDER_IO) => ConnectorError::io(
            "the storage helper lost its connection to the service or could not connect".into(),
        ),
        _ if error.reason() == Some(h2::Reason::REFUSED_STREAM) => Permanent::connector(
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
}

fn outgoing(body: SdkBody, length: Option<u64>) -> (SdkBody, Option<Arc<AtomicBool>>) {
    if body.is_end_stream() && length.unwrap_or_default() == 0 {
        return (body, None);
    }
    let sent = Arc::new(AtomicBool::new(length == Some(0)));
    let body = SdkBody::from_body_1_x(Outgoing {
        body,
        remaining: length,
        sent: sent.clone(),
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
        if self.remaining.map_or_else(
            || frame.is_none() || self.body.is_end_stream(),
            |left| left == 0,
        ) {
            self.sent.store(true, Ordering::Release);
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
        let (body, delivered) = outgoing(paced(body, Some(&self.budget)), length);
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
    use futures_util::StreamExt as _;
    let Some(limit) = limit.filter(|_| !body.is_end_stream()) else {
        return body;
    };
    let state = (body, Bytes::new(), limit.clone());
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

fn buffered(length: Option<u64>) -> bool {
    length.is_some_and(|n| n <= tuning::PATH_BUFFER)
}

pub(crate) fn serve(mut pipe: Pipe, target: Option<Target>, bwlimit: u64) -> Result<()> {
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
        let room = Arc::new(tuning::Budget::new(None, Some(capacity)));
        let (initial, gradual) = tuning::small_object_requests(false);
        room.configure(initial, capacity, gradual);
        let transport = transport::transport(Default::default(), None, false);
        while let Some(request) = connection.accept().await {
            let (request, mut response) = request?;
            if target
                .as_ref()
                .is_some_and(|target| !target.allows(&request))
            {
                response.send_reset(h2::Reason::REFUSED_STREAM);
                continue;
            }
            let room = room.clone();
            let transport = transport.clone();
            let limit = limit.clone();
            tokio::spawn(async move {
                let forward = async {
                    // Dropping the SDK request drops its provider connection
                    // too. In particular a reset while waiting for room must
                    // not start a PUT or DELETE later.
                    let provider = async {
                        let (mut parts, stream) = request.into_parts();
                        parts.version = http::Version::HTTP_11;
                        let pool = pop_pool(&mut parts.headers)?;
                        let length = content_length(&parts.headers);
                        let mut body = incoming(stream);
                        // Queued streams must never tie up the HTTP/2
                        // connection's entire receive window. Read a short
                        // body before it waits. The sender already reserved
                        // space for a streamed upload.
                        let permit = if body.is_end_stream() {
                            Some(room.acquire().await)
                        } else if buffered(length) {
                            let data =
                                http_body_util::Limited::new(body, tuning::PATH_BUFFER as usize)
                                    .collect()
                                    .await
                                    .map_err(|_| anyhow::anyhow!("short body interrupted"))?;
                            body = SdkBody::from_body_1_x(data);
                            Some(room.acquire().await)
                        } else {
                            None
                        };
                        let (body, sent) = outgoing(paced(body, limit.as_ref()), length);
                        let request =
                            HttpRequest::try_from(http::Request::from_parts(parts, body))?;
                        let attempt = async {
                            tuning::sends(request.method());
                            let reply = if pool == Pool::Small {
                                transport::whole_object(0, async {
                                    transport.send(request, pool).await
                                })
                                .await
                            } else {
                                transport.send(request, pool).await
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
                        anyhow::Ok((permit, reply, length.unwrap_or_default(), sent))
                    };
                    let (mut permit, reply, sent, delivered) = tokio::select! {
                        biased;
                        _ = std::future::poll_fn(|cx| response.poll_reset(cx)) => return Ok(()),
                        outcome = provider => outcome?,
                    };
                    let reply = reply.try_into_http1x()?;
                    let (mut parts, body) = reply.into_parts();
                    let bytes = sent.saturating_add(if body.is_end_stream() {
                        0
                    } else {
                        content_length(&parts.headers).unwrap_or_default()
                    });
                    let success = parts.status.is_success();
                    if success && delivered.is_some_and(|sent| !sent.load(Ordering::Acquire)) {
                        response.send_reset(ACCEPTED_EARLY.into());
                        return Ok(());
                    }
                    // This is the near-service small-object budget. A large
                    // response already occupies one of the copy's range
                    // slots. It can take longer than the header deadline of
                    // the next request to cross a slow link.
                    if bytes > tuning::PATH_BUFFER {
                        permit.take();
                    }
                    parts.version = http::Version::HTTP_2;
                    strip_hop_headers(&mut parts.headers);
                    let end = body.is_end_stream();
                    let sender =
                        response.send_response(http::Response::from_parts(parts, ()), end)?;
                    if !end {
                        send_body(paced(body, limit.as_ref()), sender).await?;
                    }
                    if let Some(mut slot) = permit.filter(|_| success) {
                        slot.completed(bytes);
                    }
                    Ok::<_, anyhow::Error>(())
                };
                if let Err(error) = forward.await {
                    // A reset is scoped to this request. A signed URI or
                    // provider error containing one must not reach stderr.
                    response.send_reset(
                        error
                            .downcast_ref::<ConnectorError>()
                            .map_or(h2::Reason::INTERNAL_ERROR, provider_error),
                    );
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

fn content_length(headers: &http::HeaderMap) -> Option<u64> {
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
    use crate::s3::cancel::{self, Cancellation};
    use aws_smithy_runtime_api::client::{
        http::HttpConnectorSettings, runtime_components::RuntimeComponentsBuilder,
    };

    fn constrained(
        send: SendRequest<Bytes>,
        sockets: &Sockets,
        cancelled: Arc<Cancellation>,
    ) -> SharedHttpConnector {
        let transport =
            http_client_fn(move |_, _| SharedHttpConnector::new(Connector { send: send.clone() }));
        let client = cancel::with_sockets(transport, cancelled, Some(sockets.clone()));
        let settings = HttpConnectorSettings::builder()
            .read_timeout(super::super::HEADER_TIMEOUT)
            .build();
        client.http_connector(
            &settings,
            &RuntimeComponentsBuilder::for_tests().build().unwrap(),
        )
    }

    #[tokio::test(start_paused = true)]
    async fn a_paced_download_uses_a_socket_until_eof_before_the_next_header_wait_starts() {
        let (client, helper) = tokio::io::duplex(128 << 10);
        let (send, connection) = h2::client::handshake(client).await.unwrap();
        let driver = tokio::spawn(connection);
        let mut server = h2::server::handshake(helper).await.unwrap();
        let peer = tokio::spawn(async move {
            while let Some(request) = server.accept().await {
                let (request, mut response) = request.unwrap();
                match request.uri().path() {
                    "/slow" => {
                        let mut stream = response
                            .send_response(http::Response::new(()), false)
                            .unwrap();
                        tokio::spawn(async move {
                            let piece = Bytes::from(vec![1; 64 << 10]);
                            for second in 1..=128 {
                                tokio::time::sleep(Duration::from_secs(1)).await;
                                stream.send_data(piece.clone(), second == 128).unwrap();
                            }
                        });
                    }
                    "/stalled" => {
                        let _held = response;
                        std::future::pending::<()>().await;
                    }
                    _ => {
                        response
                            .send_response(http::Response::new(()), true)
                            .unwrap();
                    }
                }
            }
        });
        let sockets = Sockets::new(1);
        let cancelled = Arc::new(Cancellation::default());
        let connector = constrained(send, &sockets, cancelled.clone());
        let get = |name, range| {
            let request = http::Request::get(format!("https://fixture/{name}"))
                .header("range", range)
                .body(SdkBody::empty())
                .unwrap();
            connector.call(HttpRequest::try_from(request).unwrap())
        };
        let large = "bytes=0-8388607";
        let mut slow = get("slow", large).await.unwrap();
        let mut waiting = get("next", large);
        let start = tokio::time::Instant::now();
        assert!(futures_util::poll!(&mut waiting).is_pending());
        get("prefix", "bytes=0-16383").await.unwrap();
        assert_eq!(sockets.downloads.available_permits(), 0);
        let read = async {
            let data = slow.body_mut().collect().await.unwrap();
            assert_eq!(data.to_bytes().len(), 8 << 20);
        };
        let ((), response) = tokio::join!(read, async {
            let response = waiting.await.unwrap();
            assert!(start.elapsed() >= Duration::from_secs(128));
            response
        });
        assert_eq!(response.status().as_u16(), 200);
        assert_eq!(sockets.downloads.available_permits(), 1);
        let start = tokio::time::Instant::now();
        let error = get("stalled", large).await.unwrap_err();
        assert!(error.is_timeout());
        assert_eq!(start.elapsed(), super::super::HEADER_TIMEOUT);
        let _held = sockets.downloads.acquire().await.unwrap();
        let mut cancelled_get = get("cancelled", large);
        assert!(futures_util::poll!(&mut cancelled_get).is_pending());
        cancelled.cancel();
        assert!(cancelled_get.now_or_never().unwrap().is_err());
        driver.abort();
        peer.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn waiting_for_an_upload_socket_does_not_block_short_bodies() {
        let (client, helper) = tokio::io::duplex(128 << 10);
        let (send, connection) = h2::client::handshake(client).await.unwrap();
        let driver = tokio::spawn(connection);
        let mut server = h2::server::handshake(helper).await.unwrap();
        let sockets = Sockets::new(1);
        let connector = constrained(send, &sockets, Arc::default());
        let put = |name, size: usize| {
            let request = http::Request::put(format!("https://fixture/{name}"))
                .header("content-length", size)
                .body(SdkBody::from(vec![0; size]))
                .unwrap();
            connector.call(HttpRequest::try_from(request).unwrap())
        };
        let short = tuning::PATH_BUFFER as usize;
        let mut first = put("first", short + 1);
        assert!(futures_util::poll!(&mut first).is_pending());
        assert_eq!(sockets.uploads.available_permits(), 0);
        let mut waiting = put("waiting", short + 1);
        assert!(futures_util::poll!(&mut waiting).is_pending());
        let mut tiny = put("tiny", short);
        assert!(futures_util::poll!(&mut tiny).is_pending());
        let (request, _first) = server.accept().await.unwrap().unwrap();
        assert_eq!(request.uri().path(), "/first");
        let (request, _tiny) = server.accept().await.unwrap().unwrap();
        assert_eq!(request.uri().path(), "/tiny");
        // Cancelling a large upload releases the slot even before its
        // provider replies, so the queued request can open its stream.
        drop(first);
        assert!(futures_util::poll!(&mut waiting).is_pending());
        let (request, _waiting) = server.accept().await.unwrap().unwrap();
        assert_eq!(request.uri().path(), "/waiting");
        drop(waiting);
        assert_eq!(sockets.uploads.available_permits(), 1);
        driver.abort();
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

    #[test]
    fn the_link_preserves_connection_choice_and_all_original_headers() {
        for pool in [Pool::Usual, Pool::Small, Pool::Fresh, Pool::Apart] {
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
