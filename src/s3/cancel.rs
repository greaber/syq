//! Cancel every S3 request and streaming response.
use super::multipart::Place;
use aws_sdk_s3::{error::SdkError, operation::abort_multipart_upload::AbortMultipartUploadError};
use aws_smithy_runtime_api::client::{
    http::{
        http_client_fn, HttpClient, HttpConnector, HttpConnectorFuture, HttpConnectorSettings,
        SharedHttpClient, SharedHttpConnector,
    },
    orchestrator::HttpRequest,
    result::ConnectorError,
};
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::sync::Notify;

#[derive(Debug, Default)]
struct State {
    /// When the copy was cancelled.
    cancelled: Option<tokio::time::Instant>,
}

/// How long a multipart upload's abort may still run after cancellation.
/// Without it, an upload that has no recovery record stays on the server,
/// and nothing would find it again. Requests can wait a minute or more for a
/// response, so the grace is what keeps cancellation prompt when the server
/// does not answer.
pub(super) const ABORT_GRACE: Duration = Duration::from_secs(5);

/// The longest that the SDK waits between two attempts: its own longest backoff,
/// and five seconds more if the server asks for them. The limit it sets for
/// loading credentials is longer, at least twice the time a connection may take.
const LONGEST_BACKOFF: Duration = Duration::from_secs(25);

tokio::task_local! {
    /// Present while the current task begins or aborts a multipart upload, or
    /// removes what one has left behind, and false if it begins one.
    static ABORTING: bool;
}

/// Abort multipart `upload` of `key`, unless it is gone, as when it was completed and the
/// answer to that was lost. Cancellation ends all other requests and their waits at once, but
/// leaves this one `ABORT_GRACE`.
pub(super) async fn abort_upload(
    client: &aws_sdk_s3::Client,
    bucket: &str,
    key: &str,
    upload: &str,
) -> Result<(), SdkError<AbortMultipartUploadError>> {
    let place = Place::of(key, upload);
    let abort = client
        .abort_multipart_upload()
        .bucket(bucket)
        .key(&*place.key)
        .upload_id(place.id)
        .send();
    // Another 404 can come from something on the way, or be about the bucket.
    let gone = |error: &SdkError<_>| {
        let error = error.as_service_error();
        error.is_some_and(AbortMultipartUploadError::is_no_such_upload)
    };
    match cleaning_up(abort).await {
        Err(error) if !gone(&error) => Err(error),
        _ => {
            // It may have ended because it is complete.
            super::multipart::remove_leftover(client, bucket, key, upload).await;
            Ok(())
        }
    }
}

/// Leave the requests of `cleanup`, which removes what a failed copy would leave
/// behind, `ABORT_GRACE` after cancellation.
pub(super) fn cleaning_up<F: Future>(cleanup: F) -> impl Future<Output = F::Output> {
    ABORTING.scope(true, cleanup)
}

/// Let `request` go on for `ABORT_GRACE` after cancellation if it is under way
/// then: it creates something at the service that only its answer names.
pub(super) fn to_its_end<F: Future>(request: F) -> impl Future<Output = F::Output> {
    ABORTING.scope(false, request)
}

/// How long the current task's request may go on after cancellation, if at all.
/// It is `under_way` if it was sent before that.
fn grace(under_way: bool) -> Option<Duration> {
    let aborting = ABORTING.try_with(|aborting| *aborting).ok()?;
    (aborting || under_way).then_some(ABORT_GRACE)
}

#[derive(Debug, Default)]
pub(in crate::s3) struct Cancellation {
    state: Mutex<State>,
    changed: Arc<Notify>,
}

fn interrupted() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "S3 copy cancelled")
}

fn stalled_headers(limit: Duration) -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        format!(
            "S3 response headers stalled for {}s without receiving a response",
            limit.as_secs()
        ),
    )
}

fn stalled(limit: Duration) -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        format!(
            "S3 response body stalled for {}s without receiving data",
            limit.as_secs()
        ),
    )
}

impl Cancellation {
    pub fn cancel(&self) {
        self.state
            .lock()
            .unwrap()
            .cancelled
            .get_or_insert_with(tokio::time::Instant::now);
        self.changed.notify_waiters();
    }

    /// Resolves when a request must stop: at cancellation, or `grace` after
    /// it.
    async fn stopped(self: Arc<Self>, grace: Option<Duration>) {
        loop {
            let changed = self.changed.clone().notified_owned();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let cancelled = self.state.lock().unwrap().cancelled;
            if let Some(cancelled) = cancelled {
                if let Some(grace) = grace {
                    tokio::time::sleep_until(cancelled + grace).await;
                }
                return;
            }
            changed.await;
        }
    }

    fn wrap(
        self: &Arc<Self>,
        mut request: HttpRequest,
        header_timeout: Option<Duration>,
        body_idle_timeout: Option<Duration>,
        send: impl FnOnce(HttpRequest) -> HttpConnectorFuture,
    ) -> HttpConnectorFuture {
        let get = request.method() == "GET";
        // Look closer only once any request has failed.
        let again = super::stall::any_failed()
            && (super::tuning::is_sent_again() || sdk_sends_again(&request));
        let again = again.then(super::stall::sent_again);
        let in_flight = super::stall::in_flight(&mut request, super::tuning::tries());
        if get {
            super::listing::sent(&request);
        }
        if let Some(super::stall::InFlight::Upload(upload)) = &in_flight {
            super::tuning::sends_upload(upload);
        }
        let request = send(request);
        let under_way = self.state.lock().unwrap().cancelled.is_none();
        let mut stop: Stop = Box::pin(self.clone().stopped(grace(under_way)));
        HttpConnectorFuture::new(async move {
            let header_wait = async {
                match header_timeout {
                    Some(limit) => {
                        tokio::time::sleep(limit).await;
                        limit
                    }
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                biased;
                _ = &mut stop => Err(ConnectorError::other(interrupted().into(), None)),
                result = request => {
                    let mut response = result?;
                    let brings_data = get && response.status().is_success();
                    let body = std::mem::replace(response.body_mut(), aws_smithy_types::body::SdkBody::empty());
                    let goes_on = !http_body::Body::is_end_stream(&body);
                    *response.body_mut() = aws_smithy_types::body::SdkBody::from_body_1_x(ResponseBody {
                        body,
                        stop: Some(stop),
                        idle_timeout: body_idle_timeout,
                        deadline: None,
                        armed: false,
                        brings_data,
                        _again: again.filter(|_| brings_data),
                        _in_flight: in_flight.answered(goes_on),
                        unread: goes_on.then(super::stall::unread),
                    });
                    Ok(response)
                },
                limit = header_wait => Err(ConnectorError::timeout(stalled_headers(limit).into())),
            }
        })
    }
}

/// The SDK numbers the attempts at a request, unless syq retries it.
fn sdk_sends_again(request: &HttpRequest) -> bool {
    let attempt = request.headers().get("amz-sdk-request");
    attempt.is_some_and(|text| !text.contains("attempt=1;"))
}

type Stop = Pin<Box<dyn Future<Output = ()> + Send + Sync>>;

/// Wraps `transport` so that `cancellation` stops each of its requests and
/// response bodies, header waits honor each request's `read_timeout`, and
/// stalled response bodies time out when idle while being read.
pub(super) fn client(
    transport: SharedHttpClient,
    cancellation: Arc<Cancellation>,
) -> SharedHttpClient {
    http_client_fn(move |settings, components| {
        let header_timeout = settings.read_timeout();
        let body_idle_timeout = Some(header_timeout.unwrap_or(super::client::BODY_IDLE_TIMEOUT));
        // The wait for headers is bounded here, whatever the transport does.
        let mut inner_settings = HttpConnectorSettings::builder();
        inner_settings.set_connect_timeout(settings.connect_timeout());
        SharedHttpConnector::new(Connector {
            inner: transport.http_connector(&inner_settings.build(), components),
            cancellation: cancellation.clone(),
            header_timeout,
            body_idle_timeout,
        })
    })
}

#[derive(Clone, Debug)]
struct Connector {
    inner: SharedHttpConnector,
    cancellation: Arc<Cancellation>,
    header_timeout: Option<Duration>,
    body_idle_timeout: Option<Duration>,
}
impl HttpConnector for Connector {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        self.cancellation.wrap(
            request,
            self.header_timeout,
            self.body_idle_timeout,
            |request| self.inner.call(request),
        )
    }
}

/// The SDK's sleeps, such as its retry backoff, for a client this cancels.
/// A request that was refused may be sent again before or after that time,
/// when its turn comes.
/// Cancellation ends them, and the next attempt is then refused at once. Only
/// an abort still waits as long as it should, but not past its grace, so one
/// that the server asks to retry later cannot hold up cancellation.
/// Credentials that are being loaded get the grace as well: all requests share
/// them, so an abort may need them, and any other would load them again.
#[derive(Debug)]
pub(in crate::s3) struct Sleep(pub Arc<Cancellation>);
impl aws_sdk_s3::config::AsyncSleep for Sleep {
    fn sleep(&self, duration: Duration) -> aws_sdk_s3::config::Sleep {
        let loads_credentials = duration > LONGEST_BACKOFF;
        let grace = loads_credentials
            .then_some(ABORT_GRACE)
            .or_else(|| grace(false));
        let stopped = self.0.clone().stopped(grace);
        let sleep = super::tuning::back_off(duration);
        aws_sdk_s3::config::Sleep::new(async move {
            // The SDK asks for this before each request, and polls it only if it has to load them.
            let _waits = loads_credentials.then(super::stall::waits_on_purpose);
            tokio::select! {
                biased;
                () = stopped => {}
                () = sleep => {}
            }
        })
    }
}

// Keep cancellation and idle-stall protection active after headers arrive,
// including SDK deserialization of control responses and streaming GET bodies.
// The idle deadline arms only while a poll is pending on the network and clears
// on every received frame, so bandwidth pacing or slow local writes between
// polls never count as a network stall.
struct ResponseBody {
    body: aws_smithy_types::body::SdkBody,
    /// `None` once the request had to stop.
    stop: Option<Stop>,
    idle_timeout: Option<Duration>,
    deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    armed: bool,
    /// Whether what comes is what the request was for, and not an error or nothing.
    brings_data: bool,
    /// Until then, one that failed before.
    _again: Option<super::stall::SentAgain>,
    /// While more of it can come.
    _in_flight: Option<super::stall::Counts>,
    /// In that time, while nobody waits for more.
    unread: Option<super::stall::Counts>,
}
impl ResponseBody {
    fn progresses(&mut self) {
        if self.brings_data {
            super::stall::progress();
            self._again = None;
        }
    }
}
impl http_body::Body for ResponseBody {
    type Data = bytes::Bytes;
    type Error = aws_smithy_types::body::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        if self
            .stop
            .as_mut()
            .is_none_or(|stop| stop.as_mut().poll(cx).is_ready())
        {
            self.stop = None;
            self.armed = false;
            (self._in_flight, self.unread) = (None, None);
            return Poll::Ready(Some(Err(interrupted().into())));
        }
        match Pin::new(&mut self.body).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if frame.data_ref().is_none_or(|data| !data.is_empty()) {
                    self.armed = false;
                    self.progresses();
                }
                if self._in_flight.is_some() {
                    self.unread.get_or_insert_with(super::stall::unread);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(None) => {
                self.armed = false;
                (self._in_flight, self.unread) = (None, None);
                self.progresses();
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(error))) => {
                self.armed = false;
                let failure = super::stall::Failure::new(None, error.as_ref());
                (self._again, self._in_flight, self.unread) = (None, None, None);
                super::stall::failed(failure);
                super::diagnostics::no_data(failure);
                Poll::Ready(Some(Err(error)))
            }
            Poll::Pending => {
                self.unread = None;
                if let Some(limit) = self.idle_timeout {
                    let this = self.get_mut();
                    let deadline = match &mut this.deadline {
                        Some(sleep) => {
                            if !this.armed {
                                sleep.as_mut().reset(tokio::time::Instant::now() + limit);
                                this.armed = true;
                            }
                            sleep
                        }
                        None => {
                            this.armed = true;
                            this.deadline.insert(Box::pin(tokio::time::sleep(limit)))
                        }
                    };
                    if deadline.as_mut().poll(cx).is_ready() {
                        this.armed = false;
                        this._in_flight = None;
                        super::client::body_stalled();
                        return Poll::Ready(Some(Err(stalled(limit).into())));
                    }
                }
                Poll::Pending
            }
        }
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
