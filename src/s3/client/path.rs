//! Multiplex signed requests on one syq data path. The endpoint still
//! uses syq's ordinary HTTP/1.1 and HTTP/2 pools to reach the provider.
//! HTTP/2 between the two syq processes supplies independent streams,
//! cancellation, framing, and connection and per-stream flow control.
use super::transport::{self, Pool};
use crate::{
    data_path::{mux, Pipe},
    s3::tuning,
};
use anyhow::{Context, Result};
use aws_smithy_runtime_api::client::{
    http::{
        http_client_fn, HttpConnector, HttpConnectorFuture, SharedHttpClient, SharedHttpConnector,
    },
    orchestrator::{HttpRequest, HttpResponse},
    result::ConnectorError,
};
use aws_smithy_types::body::SdkBody;
use bytes::Bytes;
use h2::{client::SendRequest, RecvStream, SendStream};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;
use std::{
    pin::Pin,
    sync::{Arc, Mutex},
    task::{ready, Context as TaskContext, Poll},
};

pub(crate) struct Gateway {
    pipe: Mutex<Option<Pipe>>,
    client: tokio::sync::OnceCell<SharedHttpClient>,
}
impl std::fmt::Debug for Gateway {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("storage data path")
    }
}
impl Gateway {
    pub(crate) fn new(pipe: Pipe) -> Arc<Self> {
        Arc::new(Self {
            pipe: Mutex::new(Some(pipe)),
            client: Default::default(),
        })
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
                Ok::<_, anyhow::Error>(http_client_fn(move |_, _| {
                    SharedHttpConnector::new(Connector(send.clone()))
                }))
            })
            .await
            .cloned()
    }
}

#[derive(Clone, Debug)]
struct Connector(SendRequest<Bytes>);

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
        let channel = self.0.clone();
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
            let mut response = std::pin::pin!(response);
            let result = if end {
                response.await
            } else {
                tokio::select! {
                    result = &mut response => result,
                    written = send_body(body, sender) => {
                        written.map_err(|_| ConnectorError::io(std::io::Error::other("storage data path upload interrupted").into()))?;
                        response.await
                    }
                }
            };
            let result = result.map_err(link_error)?;
            HttpResponse::try_from(result.map(incoming))
                .map_err(|e| ConnectorError::other(e.into(), None))
        })
    }
}

fn link_error(error: h2::Error) -> ConnectorError {
    ConnectorError::io(std::io::Error::other(format!("storage data path: {error}")).into())
}

fn incoming(stream: RecvStream) -> SdkBody {
    if stream.is_end_stream() {
        SdkBody::empty()
    } else {
        SdkBody::from_body_1_x(Incoming(stream))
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
    while let Some(frame) = body.frame().await {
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

pub(crate) fn serve(pipe: Pipe, target: Option<Target>) -> Result<()> {
    let target = target.map(Target::origin).transpose()?;
    crate::s3::runtime()?.block_on(async {
        let (mut connection, _lifetime) = mux::server(pipe).await?;
        // A WAN's worth of requests queued over one link need far fewer
        // connections close to the provider. Use the same adaptive budget
        // as a copy made at this end and count only time at the provider.
        let capacity = tuning::small_object_capacity(1).unwrap_or(4);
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
                        // body before it waits. Larger bodies stream under
                        // the copy's own part and object admission limits.
                        let permit = if body.is_end_stream() {
                            Some(room.acquire().await)
                        } else if length.is_some_and(|n| n <= tuning::PATH_BUFFER) {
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
                            reply.map_err(|_| anyhow::anyhow!("object service request failed"))
                        };
                        let reply = match &permit {
                            Some(slot) => slot.run(attempt).await?,
                            None => attempt.await?,
                        };
                        anyhow::Ok((permit, reply, length.unwrap_or_default()))
                    };
                    let (permit, reply, sent) = tokio::select! {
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
                    parts.version = http::Version::HTTP_2;
                    strip_hop_headers(&mut parts.headers);
                    let end = body.is_end_stream();
                    let sender =
                        response.send_response(http::Response::from_parts(parts, ()), end)?;
                    if !end {
                        send_body(body, sender).await?;
                    }
                    if let Some(mut slot) = permit.filter(|_| success) {
                        slot.completed(bytes);
                    }
                    Ok::<_, anyhow::Error>(())
                };
                if forward.await.is_err() {
                    // A reset is scoped to this request. A signed URI or
                    // provider error containing one must not reach stderr.
                    response.send_reset(h2::Reason::INTERNAL_ERROR);
                }
            });
        }
        Ok(())
    })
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
