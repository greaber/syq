//! Multiplex signed requests on one syq data path. The endpoint still
//! speaks ordinary HTTP/1.1 to each provider with syq's connection pool.
//! HTTP/2 between the two syq processes supplies independent streams,
//! cancellation, framing, and connection and per-stream flow control.
use super::transport;
use crate::data_path::Pipe;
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
    future::poll_fn,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{ready, Context as TaskContext, Poll},
};

// The helper's active HTTP connections are capped separately. Queued
// requests can fill a long pipe even for objects a few KiB across.
const CONNECTION_WINDOW: u32 = 64 << 20;
const STREAM_WINDOW: u32 = 8 << 20;
const STREAMS: u32 = 8192;
const FRAME: u32 = 128 << 10;
const HEADERS: u32 = 256 << 10;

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
                let (io, lifetime) = pipe.into_async()?;
                let (send, connection) = h2::client::Builder::new()
                    .initial_window_size(STREAM_WINDOW)
                    .initial_connection_window_size(CONNECTION_WINDOW)
                    .initial_max_send_streams(STREAMS as usize)
                    .max_frame_size(FRAME)
                    .max_header_list_size(HEADERS)
                    .max_send_buffer_size(FRAME as usize)
                    .enable_push(false)
                    .handshake(io)
                    .await?;
                tokio::spawn(async move {
                    let _lifetime = lifetime;
                    let _ = connection.await;
                });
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
impl HttpConnector for Connector {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let channel = self.0.clone();
        HttpConnectorFuture::new(async move {
            let request = request
                .try_into_http1x()
                .map_err(|e| ConnectorError::user(e.into()))?;
            let (mut parts, body) = request.into_parts();
            // The request is already signed. No profile, service credentials,
            // or permission to sign another request goes over the wire.
            parts.version = http::Version::HTTP_2;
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
        let mut data = match frame.into_data() {
            Ok(data) => data,
            Err(frame) => {
                if let Ok(headers) = frame.into_trailers() {
                    sender.send_trailers(headers)?;
                    return Ok(());
                }
                continue;
            }
        };
        while !data.is_empty() {
            sender.reserve_capacity(data.len().min(FRAME as usize));
            if sender.capacity() == 0 {
                poll_fn(|cx| sender.poll_capacity(cx))
                    .await
                    .context("storage stream closed")??;
                continue;
            }
            let chunk = data.split_to(data.len().min(sender.capacity()));
            let end = data.is_empty() && body.is_end_stream();
            sender.send_data(chunk, end)?;
            if end {
                return Ok(());
            }
        }
    }
    sender.send_data(Bytes::new(), true)?;
    Ok(())
}

pub(crate) fn serve(pipe: Pipe) -> Result<()> {
    crate::s3::runtime()?.block_on(async {
        let (io, _lifetime) = pipe.into_async()?;
        let mut connection = h2::server::Builder::new()
            .initial_window_size(STREAM_WINDOW)
            .initial_connection_window_size(CONNECTION_WINDOW)
            .max_concurrent_streams(STREAMS)
            .max_frame_size(FRAME)
            .max_header_list_size(HEADERS)
            .max_send_buffer_size(FRAME as usize)
            .handshake(io)
            .await?;
        let capacity = crate::s3::tuning::small_object_capacity(1).unwrap_or(4);
        let room = Arc::new(tokio::sync::Semaphore::new(capacity));
        let transport = transport::transport(Default::default(), None, false);
        while let Some(request) = connection.accept().await {
            let (request, mut response) = request?;
            let room = room.clone();
            let transport = transport.clone();
            tokio::spawn(async move {
                let forward = async {
                    let _permit = room.acquire().await?;
                    let (mut parts, stream) = request.into_parts();
                    parts.version = http::Version::HTTP_11;
                    let request =
                        HttpRequest::try_from(http::Request::from_parts(parts, incoming(stream)))?;
                    let reply = transport
                        .call(request)
                        .await
                        .map_err(|_| anyhow::anyhow!("object service request failed"))?;
                    let reply = reply.try_into_http1x()?;
                    let (mut parts, body) = reply.into_parts();
                    parts.version = http::Version::HTTP_2;
                    strip_hop_headers(&mut parts.headers);
                    let end = body.is_end_stream();
                    let sender =
                        response.send_response(http::Response::from_parts(parts, ()), end)?;
                    if !end {
                        send_body(body, sender).await?;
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
