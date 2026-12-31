//! Says when a copy gets nowhere, and why.
//!
//! A request that fails is sent again after a pause, and an upload may take any
//! time to be answered. So a copy can stand still for minutes before it goes on or
//! gives up. Nobody could tell then what it waits for.
//!
//! - The copy makes progress when the service accepts a request, or answers it with
//!   an error that is final, or sends more of an object.
//! - Requests that failed and are to be sent again hold it up. Backoffs between
//!   tries of one request add up to at most three seconds for the first four, so
//!   a hiccup is over within [`PATIENCE`]. After as long without an accepted
//!   request, the request limit takes a service that refuses them for down, too
//!   (`tuning::pressure`).
//! - A copy inside the service can be at work for minutes and show nothing. So can
//!   an upload that waits for a slow disk or a bandwidth limit. While there is
//!   one, failures of other requests have [`LONG_PATIENCE`].
//! - If nothing fails, only uploads can wait for long, as they have no time limit.
//!   They have the time within which other requests must be answered.
//!
//! An upload hands over a megabyte at a time, which may take minutes to arrive if
//! many share a slow link. Only the system knows that it still moves. So before this
//! says anything, it asks how much each connection has moved. That does not count
//! if every upload in flight has failed before and requests go on failing: a service
//! may take all of an upload each time, and then fail.
//!
//! It costs next to nothing while requests succeed: they set a flag, and once a
//! second a task looks at it.
use super::{
    client,
    file_body::{ReadFailure, CHUNK},
    outage::transient_status,
    retry,
};
use aws_credential_types::provider::error::CredentialsError;
use aws_smithy_runtime_api::{
    box_error::BoxError,
    client::{
        dns::ResolveDnsError,
        interceptors::{
            context::{
                BeforeDeserializationInterceptorContextMut, BeforeTransmitInterceptorContextMut,
                BeforeTransmitInterceptorContextRef, FinalizerInterceptorContextRef,
            },
            Intercept,
        },
        orchestrator::HttpRequest,
        result::ConnectorError,
        retries::classifiers::RetryAction,
        runtime_components::RuntimeComponents,
    },
};
use aws_smithy_types::{
    body::SdkBody,
    config_bag::{ConfigBag, Storable, StoreReplace},
    timeout::TimeoutConfig,
};
use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};
use std::{
    collections::HashMap,
    error::Error,
    hash::{DefaultHasher, Hash, Hasher},
    io,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
        Arc, Mutex, Weak,
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::Instant;

const PATIENCE: Duration = Duration::from_secs(10);
const LONG_PATIENCE: Duration = client::HEADER_TIMEOUT;
const OFTEN: Duration = Duration::from_secs(1);
/// A request that failed is sent again within this time, or not at all.
const LONGEST_BACKOFF: Duration = Duration::from_secs(30);
/// How often one copy says that it gets nowhere.
const MOST_NOTICES: u32 = 5;

/// What each connection of this process has moved.
type Sockets = HashMap<crate::conn::SocketId, u64>;

/// What a copy knows about its requests.
pub(in crate::s3) struct Watch {
    tell: Box<dyn Fn(String) + Send + Sync>,
    sockets: Box<dyn Fn() -> Sockets + Send + Sync>,
    /// Whether the copy has made progress since the last look, and whether a
    /// connection has taken more of an upload.
    progress: AtomicBool,
    sent: AtomicBool,
    /// Requests in flight, with downloads until their end. Those of them that may
    /// take any time or long to be answered, and bodies of uploads for which the
    /// source has given nothing more yet.
    in_flight: AtomicUsize,
    uploads: AtomicUsize,
    long: AtomicUsize,
    starved: AtomicUsize,
    /// How often a request that fails is sent again.
    retries: u32,
    /// How many `failed` holds.
    failing: AtomicUsize,
    failed: Mutex<Failed>,
}
#[derive(Default)]
struct Failed {
    /// Requests whose last attempt failed, and that have retries left.
    requests: HashMap<u64, Again>,
    last: Option<(Instant, String)>,
}
struct Again {
    since: Instant,
    failures: u32,
    /// What it is, if it has been sent again.
    sent: Option<Kind>,
}
impl std::fmt::Debug for Watch {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("stall watch")
    }
}

impl Watch {
    /// The watch of a copy that is about to begin, whose requests are sent again up to
    /// `retries` times. It ends with the copy.
    pub(in crate::s3) fn start(quiet: bool, retries: u32) -> Option<Arc<Self>> {
        let tells = !quiet || crate::output::debug();
        (tells || super::diagnostics::enabled()).then(|| {
            Self::with(
                move |message| {
                    if tells {
                        crate::output::diagnostic!("syq: {message}");
                    }
                },
                crate::conn::moved_by_each_socket,
                retries,
            )
        })
    }

    fn with(
        tell: impl Fn(String) + Send + Sync + 'static,
        sockets: impl Fn() -> Sockets + Send + Sync + 'static,
        retries: u32,
    ) -> Arc<Self> {
        let watch = Arc::new(Self {
            tell: Box::new(tell),
            sockets: Box::new(sockets),
            progress: Default::default(),
            sent: Default::default(),
            in_flight: Default::default(),
            uploads: Default::default(),
            long: Default::default(),
            starved: Default::default(),
            retries,
            failing: Default::default(),
            failed: Default::default(),
        });
        tokio::spawn(look(Arc::downgrade(&watch)));
        watch
    }

    fn failed(&self) -> std::sync::MutexGuard<'_, Failed> {
        // It holds no invariant that a panic could break.
        self.failed.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// An attempt at `request` begins.
    fn sends(self: &Arc<Self>, request: u64, limit: Option<Duration>, get: bool) -> Attempt {
        let kind = match limit {
            None => Kind::Upload,
            Some(limit) if limit > client::HEADER_TIMEOUT => Kind::Long,
            Some(_) => Kind::Short,
        };
        self.in_flight.fetch_add(1, Relaxed);
        if let Some(count) = self.count(kind) {
            count.fetch_add(1, Relaxed);
        }
        if self.failing.load(Relaxed) > 0 {
            if let Some(again) = self.failed().requests.get_mut(&request) {
                again.sent = Some(kind);
            }
        }
        Attempt {
            watch: self.clone(),
            request,
            kind,
            get,
            ended: AtomicBool::new(false),
        }
    }
    fn count(&self, kind: Kind) -> Option<&AtomicUsize> {
        match kind {
            Kind::Upload => Some(&self.uploads),
            Kind::Long => Some(&self.long),
            Kind::Short => None,
        }
    }

    fn progresses(&self) {
        // Many threads can read a flag at once, but not write it.
        if !self.progress.load(Relaxed) {
            self.progress.store(true, Relaxed);
        }
    }
    /// Nothing more is to come of `request`, unless it is made anew.
    fn settles(&self, request: u64) {
        if self.failing.load(Relaxed) > 0 {
            let mut failed = self.failed();
            failed.requests.remove(&request);
            self.failing.store(failed.requests.len(), Relaxed);
        }
    }
    /// `request` failed, and is sent again if it has retries left.
    fn fails(&self, request: u64, failure: Failure) {
        let since = Instant::now();
        let mut failed = self.failed();
        let again = failed.requests.entry(request).or_insert(Again {
            since,
            failures: 0,
            sent: None,
        });
        (again.since, again.sent) = (since, None);
        again.failures += 1;
        if again.failures > self.retries {
            failed.requests.remove(&request);
        }
        failed.last = Some((since, failure.words));
        self.failing.store(failed.requests.len(), Relaxed);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// It has no time limit.
    Upload,
    /// The service may work on it for minutes before it answers.
    Long,
    Short,
}

/// One attempt at a request, kept with it until the next.
#[derive(Debug)]
struct Attempt {
    watch: Arc<Watch>,
    request: u64,
    kind: Kind,
    get: bool,
    ended: AtomicBool,
}
impl Storable for Attempt {
    type Storer = StoreReplace<Self>;
}
impl Attempt {
    fn ends(&self) -> bool {
        let ends = !self.ended.swap(true, Relaxed);
        if ends {
            self.watch.in_flight.fetch_sub(1, Relaxed);
            if let Some(count) = self.watch.count(self.kind) {
                count.fetch_sub(1, Relaxed);
            }
        }
        ends
    }
}
impl Drop for Attempt {
    fn drop(&mut self) {
        if self.ends() {
            // Syq does not need it any more.
            self.watch.settles(self.request);
        }
    }
}

/// Tells requests apart, and knows one that is sent again. A download may have got
/// a part of its range by then, and asks for the rest.
fn identity(request: &HttpRequest) -> u64 {
    let mut hash = DefaultHasher::new();
    request.method().hash(&mut hash);
    request.uri().hash(&mut hash);
    let end = request.headers().get("range").map(|range| {
        let end = range.rsplit_once('-');
        end.map_or(range, |(_, end)| end)
    });
    end.hash(&mut hash);
    hash.finish()
}

/// Every request passes this, whoever retries it.
#[derive(Debug)]
pub(in crate::s3) struct Observe(pub Arc<Watch>);
impl Intercept for Observe {
    fn name(&self) -> &'static str {
        "SyqS3Stall"
    }
    fn read_before_attempt(
        &self,
        context: &BeforeTransmitInterceptorContextRef<'_>,
        _: &RuntimeComponents,
        cfg: &mut ConfigBag,
    ) -> Result<(), BoxError> {
        let request = context.request();
        let limit = cfg.load::<TimeoutConfig>().and_then(|t| t.read_timeout());
        let get = request.method() == "GET";
        let attempt = self.0.sends(identity(request), limit, get);
        cfg.interceptor_state().store_put(attempt);
        Ok(())
    }
    fn modify_before_transmit(
        &self,
        context: &mut BeforeTransmitInterceptorContextMut<'_>,
        _: &RuntimeComponents,
        cfg: &mut ConfigBag,
    ) -> Result<(), BoxError> {
        let request = context.request_mut();
        // A small body is in memory, so it never waits for its source.
        let length = request.headers().get("content-length");
        let small = length
            .and_then(|length| length.parse().ok())
            .is_some_and(|length: u64| length <= CHUNK as u64);
        if request.method() == "PUT" && !small && cfg.load::<Attempt>().is_some() {
            let watch = self.0.clone();
            let body = std::mem::replace(request.body_mut(), SdkBody::empty());
            *request.body_mut() = body.map_preserve_contents(move |body| {
                SdkBody::from_body_1_x(Sending {
                    body,
                    watch: watch.clone(),
                    starved: false,
                })
            });
        }
        Ok(())
    }
    fn modify_before_deserialization(
        &self,
        context: &mut BeforeDeserializationInterceptorContextMut<'_>,
        _: &RuntimeComponents,
        cfg: &mut ConfigBag,
    ) -> Result<(), BoxError> {
        let Some(attempt) = cfg.load::<Attempt>().filter(|attempt| attempt.get) else {
            return Ok(());
        };
        let response = context.response_mut();
        if response.status().is_success() && !response.body().is_end_stream() {
            let body = std::mem::replace(response.body_mut(), SdkBody::empty());
            self.0.in_flight.fetch_add(1, Relaxed);
            *response.body_mut() = SdkBody::from_body_1_x(Arriving {
                body,
                watch: self.0.clone(),
                request: attempt.request,
            });
        }
        Ok(())
    }
    fn read_after_attempt(
        &self,
        context: &FinalizerInterceptorContextRef<'_>,
        components: &RuntimeComponents,
        cfg: &mut ConfigBag,
    ) -> Result<(), BoxError> {
        let Some(attempt) = cfg.load::<Attempt>().filter(|attempt| attempt.ends()) else {
            return Ok(());
        };
        let status = context.response().map(|r| r.status().as_u16());
        let error = context.output_or_error().and_then(Result::err);
        let error = error.filter(|_| match status {
            // S3 also says so if it waited too long for the body of an upload.
            Some(400) => matches!(
                aws_smithy_runtime::client::retries::classifiers::run_classifiers_on_ctx(
                    components.retry_classifiers(),
                    context.inner(),
                ),
                RetryAction::RetryIndicated(_)
            ),
            // An answer that begins with 200 can end with an error.
            Some(status) => transient_status(status) || (200..300).contains(&status),
            None => true,
        });
        let Some(error) = error else {
            self.0.settles(attempt.request);
            self.0.progresses();
            return Ok(());
        };
        let failure = Failure::new(status, error);
        if failure.passes {
            self.0.fails(attempt.request, failure);
        } else {
            self.0.settles(attempt.request);
        }
        Ok(())
    }
}

/// The body of an upload on its way out.
struct Sending {
    body: SdkBody,
    watch: Arc<Watch>,
    starved: bool,
}
impl Sending {
    fn starves(&mut self, starved: bool) {
        if std::mem::replace(&mut self.starved, starved) != starved {
            match starved {
                true => self.watch.starved.fetch_add(1, Relaxed),
                false => self.watch.starved.fetch_sub(1, Relaxed),
            };
        }
    }
}
impl Drop for Sending {
    fn drop(&mut self) {
        self.starves(false);
    }
}
impl Body for Sending {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let frame = Pin::new(&mut self.body).poll_frame(cx);
        self.starves(frame.is_pending());
        if matches!(frame, Poll::Ready(Some(Ok(_)))) && !self.watch.sent.load(Relaxed) {
            self.watch.sent.store(true, Relaxed);
        }
        frame
    }
    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        Body::size_hint(&self.body)
    }
}

/// What a download gets.
struct Arriving {
    body: SdkBody,
    watch: Arc<Watch>,
    request: u64,
}
impl Drop for Arriving {
    fn drop(&mut self) {
        self.watch.in_flight.fetch_sub(1, Relaxed);
    }
}
impl Body for Arriving {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let frame = Pin::new(&mut self.body).poll_frame(cx);
        match &frame {
            Poll::Ready(Some(Ok(_))) => self.watch.progresses(),
            Poll::Ready(Some(Err(error))) => {
                let failure = Failure::new(None, error.as_ref());
                super::diagnostics::body_failed(&failure);
                if failure.passes {
                    self.watch.fails(self.request, failure);
                }
            }
            _ => {}
        }
        frame
    }
    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        Body::size_hint(&self.body)
    }
}

/// Why an attempt failed.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Failure {
    /// For diagnostics, which must not say more.
    pub class: &'static str,
    pub os_error: Option<i32>,
    /// For the user.
    words: String,
    /// Whether the request is to be sent again for it. Syq itself can end one.
    passes: bool,
}
impl Failure {
    /// The service answered with `status`, if it did, and that led to `error`.
    pub(super) fn new(status: Option<u16>, error: &(dyn Error + 'static)) -> Self {
        let mut failure = Self::known(status, error);
        for cause in causes(error) {
            if let Some(connector) = cause.downcast_ref::<ConnectorError>() {
                failure.passes &= !retry::marked_permanent(connector);
            }
            failure.passes &= !matches!(
                cause.downcast_ref(),
                Some(CredentialsError::CredentialsNotLoaded(_))
                    | Some(CredentialsError::InvalidConfiguration(_))
            );
        }
        failure
    }

    /// Syq ended the attempt itself.
    pub(super) fn given_up() -> Self {
        Self {
            class: "given_up",
            os_error: None,
            words: String::new(),
            passes: false,
        }
    }

    fn known(status: Option<u16>, error: &(dyn Error + 'static)) -> Self {
        let failure = |class, words: String| Self {
            class,
            os_error: None,
            words,
            passes: true,
        };
        match status {
            Some(429) => {
                let words = "the service asks for fewer requests (HTTP 429)";
                return failure("refused_by_service", words.into());
            }
            Some(503) => {
                let words = "the service refuses requests for now (HTTP 503)";
                return failure("refused_by_service", words.into());
            }
            Some(status) if !(200..300).contains(&status) => {
                let words = format!("the service answered with an error (HTTP {status})");
                return failure("service_error", words);
            }
            _ => {}
        }
        let (mut timeout, mut user, mut last) = (false, false, error);
        for cause in causes(error) {
            last = cause;
            // The error in an `io::Error` is not one of its causes.
            let io = cause.downcast_ref::<io::Error>();
            let inner = io.and_then(io::Error::get_ref);
            let tls = cause.downcast_ref::<rustls::Error>();
            let tls = tls.or_else(|| inner.and_then(|inner| inner.downcast_ref()));
            if let Some(tls) = tls {
                let words = format!("no secure connection to the service ({tls})");
                return failure("tls", words);
            }
            if let Some(read) = cause.downcast_ref::<ReadFailure>() {
                let words = format!("a source file could not be read ({read})");
                return failure("source_read", words);
            }
            if cause.is::<ResolveDnsError>() {
                let words = "the name of the service could not be looked up";
                return failure("name_lookup", words.into());
            }
            if cause.is::<CredentialsError>() {
                let words = "the credentials could not be loaded";
                return failure("credentials", words.into());
            }
            let lost =
                |e: &hyper::Error| e.is_incomplete_message() || e.is_closed() || e.is_canceled();
            if cause.downcast_ref().is_some_and(lost) {
                return failure("connection_lost", LOST.into());
            }
            if let Some(connector) = cause.downcast_ref::<ConnectorError>() {
                timeout |= connector.is_timeout();
                user |= connector.is_user();
            }
            if let Some((class, words)) = io.and_then(from_system) {
                let os_error = io.and_then(io::Error::raw_os_error);
                let passes = class != "cancelled";
                return Self {
                    os_error,
                    passes,
                    ..failure(class, words)
                };
            }
        }
        if timeout {
            return failure("timeout", TIMED_OUT.into());
        }
        if status.is_some() {
            let words = "the service began an answer and then failed";
            return failure("service_error", words.into());
        }
        Self {
            // Syq ends an upload's body to send it again.
            passes: !user,
            ..failure("other", last.to_string())
        }
    }
}

fn causes<'a>(error: &'a (dyn Error + 'static)) -> impl Iterator<Item = &'a (dyn Error + 'static)> {
    std::iter::successors(Some(error), |error| {
        let error: &'a (dyn Error + 'static) = *error;
        error.source()
    })
}

const LOST: &str = "a connection to the service was lost";
const TIMED_OUT: &str = "the service took too long to accept a connection or to answer";

/// The class and the words for an error of the system, or of syq in its place.
fn from_system(error: &io::Error) -> Option<(&'static str, String)> {
    use io::ErrorKind::*;
    if matches!(error.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) {
        let words = format!("{} lets syq open no more files", crate::open_files::here());
        return Some(("open_files", words));
    }
    let (class, words) = match error.kind() {
        AddrNotAvailable => {
            let here = crate::open_files::here();
            let words = format!("{here} has no free network port for another connection");
            return Some(("no_local_port", words));
        }
        ConnectionRefused => (
            "connection_refused",
            "the service's address refused a connection",
        ),
        ConnectionReset | ConnectionAborted | BrokenPipe | UnexpectedEof | NotConnected => {
            ("connection_lost", LOST)
        }
        NetworkUnreachable | HostUnreachable | NetworkDown => {
            ("unreachable", "there is no network route to the service")
        }
        TimedOut => ("timeout", TIMED_OUT),
        Interrupted => ("cancelled", "the copy was cancelled"),
        _ => return None,
    };
    Some((class, words.into()))
}

/// What the task knows that looks after a copy.
struct Look {
    /// Since when there has been no progress while requests were under way.
    since: Instant,
    sockets: Option<Sockets>,
    /// Whether the user knows about this stall, and how often one was told.
    told: bool,
    notices: u32,
}

async fn look(watch: Weak<Watch>) {
    let mut look = Look {
        since: Instant::now(),
        sockets: None,
        told: false,
        notices: 0,
    };
    loop {
        tokio::time::sleep(OFTEN).await;
        let Some(watch) = watch.upgrade() else {
            return;
        };
        if let Some(message) = look.at(&watch, Instant::now()) {
            look.told = true;
            look.notices += 1;
            let last = if look.notices == MOST_NOTICES {
                ". Syq won't report this again"
            } else {
                ""
            };
            (watch.tell)(format!("{message}{last}"));
        }
    }
}

impl Look {
    /// What to say now, if anything.
    fn at(&mut self, watch: &Watch, now: Instant) -> Option<String> {
        let sent = watch.sent.swap(false, Relaxed);
        if watch.progress.swap(false, Relaxed) {
            self.since = now;
            self.sockets = None;
            self.told = false;
            return None;
        }
        let uploads = watch.uploads.load(Relaxed);
        let starved = watch.starved.load(Relaxed);
        let long = watch.long.load(Relaxed);
        let (failing, again, last) = if watch.failing.load(Relaxed) > 0 {
            let mut failed = watch.failed();
            // Syq can also decide not to send one again.
            failed
                .requests
                .retain(|_, again| again.sent.is_some() || now - again.since < LONGEST_BACKOFF);
            watch.failing.store(failed.requests.len(), Relaxed);
            let again = |kind| {
                let requests = failed.requests.values();
                requests.filter(|again| again.sent == Some(kind)).count()
            };
            let again = (again(Kind::Upload), again(Kind::Long));
            (failed.requests.len(), again, failed.last.clone())
        } else {
            (0, (0, 0), None)
        };
        if failing + watch.in_flight.load(Relaxed) == 0 {
            // It may be busy on this machine.
            self.since = now;
        }
        if failing + uploads == 0 {
            // Any other request has a time limit, and fails once that is over.
            self.sockets = None;
            return None;
        }
        if self.told || self.notices == MOST_NOTICES {
            return None;
        }
        let sockets = (watch.sockets)();
        let unseen = sockets.is_empty();
        let grows = |before: &Sockets| {
            let mut sockets = sockets.iter();
            sockets.any(|(id, moved)| before.get(id).is_some_and(|before| moved > before))
        };
        let moves = sent || self.sockets.as_ref().is_some_and(grows);
        self.sockets = Some(sockets);
        // An upload that has failed before may be sent in vain once more.
        let fresh = uploads > again.0;
        let lately = |(at, _): &(Instant, String)| now - *at < PATIENCE;
        let in_vain = failing > 0 && !fresh && last.as_ref().is_some_and(lately);
        if moves && !in_vain {
            self.since = now;
            return None;
        }
        let quiet = now - self.since;
        let seconds = quiet.as_secs();
        if failing > 0 {
            // Without connections of its own, as through a helper, syq cannot see
            // whether other uploads still move.
            let others = long > again.1 || starved > 0 || (unseen && fresh);
            let patience = if others { LONG_PATIENCE } else { PATIENCE };
            if quiet < patience {
                return None;
            }
            super::diagnostics::stall(quiet, failing, uploads);
            let (requests, are) = match failing {
                1 => ("request", "is"),
                _ => ("requests", "are"),
            };
            let why = last.map_or_else(String::new, |(_, why)| format!(". Last error: {why}"));
            return Some(format!(
                "no progress for {seconds} s: {failing} {requests} failed and {are} being tried again{why}"
            ));
        }
        let waiting = uploads.saturating_sub(starved);
        if waiting == 0 || quiet < LONG_PATIENCE {
            return None;
        }
        super::diagnostics::stall(quiet, 0, waiting);
        let s = if waiting == 1 { "" } else { "s" };
        Some(format!(
            "no progress for {seconds} s: the service has not answered {waiting} upload{s}, and nothing more reaches it. Syq keeps waiting; if you don't want to, interrupt the copy and rerun the command"
        ))
    }
}

#[cfg(test)]
mod tests;
