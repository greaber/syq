//! The HTTP client for S3, with a connection for each request in flight.
//!
//! The SDK's own client takes HTTP/2 wherever a service offers it, and then
//! sends all requests over one connection. They share its congestion window,
//! all wait for a packet that one of them lost, and are held back together by
//! what either end allows to be under way on a connection. How many requests
//! are in flight then hardly matters, although syq tunes the speed of a copy
//! by it. So this client only speaks HTTP/1.1, and each request in flight has
//! a connection of its own.
//!
//! It bounds how long a connection takes, by `CONNECT_TIMEOUT` whatever a
//! request asks for, since all share one pool. `cancel::client` wraps it, and
//! bounds how long a response takes.
use super::{super::dns::CoalescingDns, CONNECT_TIMEOUT};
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
        result::ConnectorError,
        runtime_components::RuntimeComponents,
    },
};
use aws_smithy_types::{body::SdkBody, retry::ErrorKind};
use hyper_rustls::{HttpsConnector, MaybeHttpsStream};
use hyper_util::{
    client::legacy::{
        self,
        connect::{
            capture_connection, dns::Name, CaptureConnection, HttpConnector as TcpConnector,
        },
    },
    rt::{TokioExecutor, TokioIo, TokioTimer},
};
use std::{
    error::Error,
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll},
};
use tokio::net::TcpStream;
use tower_service::Service;

#[cfg(test)]
pub(in crate::s3) fn http_client() -> SharedHttpClient {
    http_client_for(false)
}

pub(in crate::s3) fn http_client_for(short_of_memory: bool) -> SharedHttpClient {
    client(Connect::new(short_of_memory))
}

pub(in crate::s3) fn http_client_with_tls(
    config: rustls::ClientConfig,
    short_of_memory: bool,
) -> SharedHttpClient {
    client(Connect::with_tls(config, short_of_memory))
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

#[cfg(test)]
fn with_trust(config: rustls::ClientConfig) -> SharedHttpClient {
    http_client_with_tls(config, false)
}

fn tcp_connector() -> TcpConnector<Names> {
    let mut tcp = TcpConnector::new_with_resolver(Names(CoalescingDns::default()));
    tcp.set_nodelay(true);
    // `Connect` handles both HTTP and HTTPS addresses and enforces the scheme.
    tcp.enforce_http(false);
    tcp
}

fn https_connector(
    tcp: TcpConnector<Names>,
    mut config: rustls::ClientConfig,
) -> HttpsConnector<TcpConnector<Names>> {
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let mut connector = HttpsConnector::from((tcp, config));
    connector.enforce_https();
    connector
}

fn client(connect: Connect) -> SharedHttpClient {
    let pool = || {
        legacy::Client::builder(TokioExecutor::new())
            .pool_timer(TokioTimer::new())
            .build(connect.clone())
    };
    SharedHttpClient::new(Transport {
        usual: pool(),
        apart: pool(),
    })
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

/// The connections that are open, those for requests made [`apart`] by
/// themselves.
#[derive(Clone, Debug)]
struct Transport {
    usual: legacy::Client<Connect, SdkBody>,
    apart: legacy::Client<Connect, SdkBody>,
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
        let mut request = match request.try_into_http1x() {
            Ok(request) => request,
            Err(error) => {
                return HttpConnectorFuture::ready(Err(ConnectorError::user(error.into())))
            }
        };
        let connection = capture_connection(&mut request);
        if let Some(capture) = request.extensions().get::<CaptureSmithyConnection>() {
            capture.set_connection_retriever(move || metadata(&connection));
        }
        let pool = match APART.try_with(|()| ()) {
            Ok(()) => &self.apart,
            Err(_) => &self.usual,
        };
        let response = pool.request(request);
        HttpConnectorFuture::new(async move {
            let response = response.await.map_err(classify)?;
            HttpResponse::try_from(response.map(SdkBody::from_body_1_x))
                .map_err(|error| ConnectorError::other(error.into(), None))
        })
    }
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

/// How the SDK is to see an error of the connection: which of them pass, and
/// may be tried again, depends on it.
fn classify(error: legacy::Error) -> ConnectorError {
    fn source<E: Error + 'static>(error: &legacy::Error) -> Option<&E> {
        let mut next: Option<&(dyn Error + 'static)> = Some(error);
        while let Some(error) = next {
            if let Some(found) = error.downcast_ref() {
                return Some(found);
            }
            next = error.source();
        }
        None
    }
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

/// Connects within `CONNECT_TIMEOUT`, TLS included.
///
/// Plain HTTP connects over TCP without loading the system's TLS root
/// certificates; HTTPS uses pre-warmed TLS when supplied or initializes it
/// once on a blocking thread on first use.
#[derive(Clone, Debug)]
struct Connect {
    tcp: TcpConnector<Names>,
    https: Arc<OnceLock<HttpsConnector<TcpConnector<Names>>>>,
    short_of_memory: bool,
}
impl Connect {
    fn new(short_of_memory: bool) -> Self {
        Self {
            tcp: tcp_connector(),
            https: Arc::new(OnceLock::new()),
            short_of_memory,
        }
    }

    fn with_tls(config: rustls::ClientConfig, short_of_memory: bool) -> Self {
        let tcp = tcp_connector();
        let https = https_connector(tcp.clone(), config);
        Self {
            tcp,
            https: Arc::new(OnceLock::from(https)),
            short_of_memory,
        }
    }
}

async fn connect_with_timeout<F>(
    connecting: F,
    short_of_memory: bool,
) -> Result<MaybeHttpsStream<TokioIo<TcpStream>>, BoxError>
where
    F: Future<Output = Result<MaybeHttpsStream<TokioIo<TcpStream>>, BoxError>>,
{
    let stream = tokio::time::timeout(CONNECT_TIMEOUT, connecting)
        .await
        .map_err(|_| ConnectTimedOut)??;
    if short_of_memory {
        keep_little_unsent(match &stream {
            MaybeHttpsStream::Http(tcp) => tcp.inner(),
            MaybeHttpsStream::Https(tls) => tls.inner().get_ref().0.inner().inner(),
        });
    }
    Ok(stream)
}

type Connecting<T, E> = Pin<Box<dyn Future<Output = Result<T, E>> + Send>>;
impl Service<http::Uri> for Connect {
    type Response = MaybeHttpsStream<TokioIo<TcpStream>>;
    type Error = BoxError;
    type Future = Connecting<Self::Response, Self::Error>;
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.tcp.poll_ready(cx).map_err(Into::into)
    }
    fn call(&mut self, uri: http::Uri) -> Self::Future {
        let short_of_memory = self.short_of_memory;
        match uri.scheme() {
            Some(scheme) if scheme == &http::uri::Scheme::HTTP => {
                let tcp = self.tcp.call(uri);
                Box::pin(connect_with_timeout(
                    async move { Ok(MaybeHttpsStream::Http(tcp.await?)) },
                    short_of_memory,
                ))
            }
            Some(scheme) if scheme == &http::uri::Scheme::HTTPS => {
                if let Some(mut https) = self.https.get().cloned() {
                    Box::pin(connect_with_timeout(https.call(uri), short_of_memory))
                } else {
                    let tcp = self.tcp.clone();
                    let https = self.https.clone();
                    Box::pin(connect_with_timeout(
                        async move {
                            let config =
                                tokio::task::spawn_blocking(crate::tls::client_config).await?;
                            let mut connector =
                                https.get_or_init(|| https_connector(tcp, config)).clone();
                            connector.call(uri).await
                        },
                        short_of_memory,
                    ))
                }
            }
            Some(scheme) => {
                let message = format!("unsupported scheme {scheme}");
                Box::pin(async move { Err(std::io::Error::other(message).into()) })
            }
            None => Box::pin(async move { Err(std::io::Error::other("missing scheme").into()) }),
        }
    }
}

/// Looks up the names of services.
#[derive(Clone, Debug)]
struct Names(CoalescingDns);
impl Service<Name> for Names {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = BoxError;
    type Future = Connecting<Self::Response, Self::Error>;
    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
    fn call(&mut self, name: Name) -> Self::Future {
        let dns = self.0.clone();
        Box::pin(async move {
            let found = dns.resolve_dns(name.as_str()).await?;
            // The connector sets the port.
            let addresses = found.into_iter().map(|ip| SocketAddr::new(ip, 0));
            Ok(addresses.collect::<Vec<_>>().into_iter())
        })
    }
}

#[cfg(test)]
mod tests;
