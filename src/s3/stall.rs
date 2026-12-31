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
//! It costs next to nothing while requests succeed: they set a flag and count
//! themselves, and once a second a task looks at that.
use super::{client, file_body::ReadFailure, outage::transient_status, retry};
use aws_credential_types::provider::error::CredentialsError;
use aws_smithy_runtime_api::{
    box_error::BoxError,
    client::{
        dns::ResolveDnsError,
        interceptors::context::FinalizerInterceptorContextRef,
        orchestrator::{HttpRequest, HttpResponse},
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
    shared: Arc<Shared>,
    /// One for each thread, or a few of them. A request uses that of the thread it began
    /// on. If all changed the same counters, each would wait for the others.
    counters: Vec<Arc<Counters>>,
}
const COUNTERS: usize = 32;
struct Shared {
    tell: Box<dyn Fn(String) + Send + Sync>,
    sockets: Box<dyn Fn() -> Sockets + Send + Sync>,
    /// Whether the copy has made progress since the last look, and whether a
    /// connection has taken more of an upload.
    progress: AtomicBool,
    sent: AtomicBool,
    /// How often a request that fails is sent again.
    retries: u32,
    /// How many `failed` holds.
    failing: AtomicUsize,
    failed: Mutex<Failed>,
}
/// How many requests are in flight, in sum. One of these alone may have gone below zero.
#[repr(align(128))]
struct Counters {
    /// Those that may take any time or long to be answered, and the others, with
    /// downloads until their end.
    uploads: AtomicUsize,
    long: AtomicUsize,
    short: AtomicUsize,
    /// Uploads of which no connection has taken anything yet, and those whose source
    /// has nothing more for theirs.
    unsent: AtomicUsize,
    starved: AtomicUsize,
    shared: Arc<Shared>,
}
impl Counters {
    fn of(&self, kind: Kind) -> &AtomicUsize {
        match kind {
            Kind::Upload => &self.uploads,
            Kind::Long => &self.long,
            Kind::Short => &self.short,
        }
    }
}
impl std::fmt::Debug for Counters {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("stall counters")
    }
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
        let shared = Arc::new(Shared {
            tell: Box::new(tell),
            sockets: Box::new(sockets),
            progress: Default::default(),
            sent: Default::default(),
            retries,
            failing: Default::default(),
            failed: Default::default(),
        });
        let counters = || Counters {
            uploads: Default::default(),
            long: Default::default(),
            short: Default::default(),
            unsent: Default::default(),
            starved: Default::default(),
            shared: shared.clone(),
        };
        let counters = (0..COUNTERS).map(|_| Arc::new(counters())).collect();
        let watch = Arc::new(Self { shared, counters });
        tokio::spawn(look(Arc::downgrade(&watch)));
        watch
    }

    /// Those of the current thread.
    fn counters(&self) -> &Arc<Counters> {
        static THREADS: AtomicUsize = AtomicUsize::new(0);
        thread_local! {
            static THREAD: usize = THREADS.fetch_add(1, Relaxed);
        }
        &self.counters[THREAD.with(|thread| *thread) % COUNTERS]
    }
    fn sum(&self, count: impl Fn(&Counters) -> &AtomicUsize) -> usize {
        let counts = self.counters.iter().map(|c| count(c).load(Relaxed));
        // Requests go on meanwhile, so it may miss that one began and see it end.
        let sum = counts.fold(0, usize::wrapping_add);
        (sum as isize).max(0) as usize
    }
}

impl Shared {
    fn failed(&self) -> std::sync::MutexGuard<'_, Failed> {
        // It holds no invariant that a panic could break.
        self.failed.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// An attempt at `request` begins.
    fn sends(&self, request: u64, kind: Kind) {
        if self.failing.load(Relaxed) > 0 {
            if let Some(again) = self.failed().requests.get_mut(&request) {
                again.sent = Some(kind);
            }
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
    counters: Arc<Counters>,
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
            self.counters.of(self.kind).fetch_sub(1, Relaxed);
        }
        ends
    }
}
impl Drop for Attempt {
    fn drop(&mut self) {
        if self.ends() {
            // Syq does not need it any more.
            self.counters.shared.settles(self.request);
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

/// What `client::Headers` calls for each attempt at each request, whoever retries it.
/// Another interceptor would cost more than all that this does.
impl Watch {
    pub(super) fn begins(&self, request: &HttpRequest, cfg: &mut ConfigBag) {
        let limit = cfg.load::<TimeoutConfig>().and_then(|t| t.read_timeout());
        let kind = match limit {
            None => Kind::Upload,
            Some(limit) if limit > client::HEADER_TIMEOUT => Kind::Long,
            Some(_) => Kind::Short,
        };
        let get = request.method() == "GET";
        let request = identity(request);
        self.shared.sends(request, kind);
        let counters = self.counters().clone();
        counters.of(kind).fetch_add(1, Relaxed);
        cfg.interceptor_state().store_put(Attempt {
            counters,
            request,
            kind,
            get,
            ended: AtomicBool::new(false),
        });
    }
    /// It goes to the transport next.
    pub(super) fn leaves(&self, request: &mut HttpRequest, cfg: &ConfigBag) {
        let upload = |attempt: &Attempt| attempt.kind == Kind::Upload;
        if request.method() == "PUT" && cfg.load::<Attempt>().is_some_and(upload) {
            let counters = self.counters().clone();
            counters.unsent.fetch_add(1, Relaxed);
            let body = std::mem::replace(request.body_mut(), SdkBody::empty());
            // The SDK keeps another copy of the body in case it sends it again.
            *request.body_mut() = SdkBody::from_body_1_x(Sending {
                body,
                counters,
                waits: Some(Waits::Connection),
            });
        }
    }
    /// The headers of an answer are there.
    pub(super) fn arrives(&self, response: &mut HttpResponse, cfg: &ConfigBag) {
        let Some(attempt) = cfg.load::<Attempt>().filter(|attempt| attempt.get) else {
            return;
        };
        if response.status().is_success() && !response.body().is_end_stream() {
            let body = std::mem::replace(response.body_mut(), SdkBody::empty());
            let counters = self.counters().clone();
            counters.short.fetch_add(1, Relaxed);
            *response.body_mut() = SdkBody::from_body_1_x(Arriving {
                body,
                counters,
                request: attempt.request,
            });
        }
    }
    pub(super) fn ends(
        &self,
        context: &FinalizerInterceptorContextRef<'_>,
        components: &RuntimeComponents,
        cfg: &ConfigBag,
    ) {
        let Some(attempt) = cfg.load::<Attempt>().filter(|attempt| attempt.ends()) else {
            return;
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
        let shared = &self.shared;
        let Some(error) = error else {
            shared.settles(attempt.request);
            return shared.progresses();
        };
        let failure = Failure::new(status, error);
        if failure.passes {
            shared.fails(attempt.request, failure);
        } else {
            shared.settles(attempt.request);
        }
    }
}

/// The body of an upload on its way out.
struct Sending {
    body: SdkBody,
    counters: Arc<Counters>,
    waits: Option<Waits>,
}
/// What an upload waits for before it can be sent.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Waits {
    Connection,
    Source,
}
impl Sending {
    fn waits(&mut self, waits: Option<Waits>) {
        let before = std::mem::replace(&mut self.waits, waits);
        if before == waits {
            return;
        }
        let count = |waits| match waits {
            Waits::Connection => &self.counters.unsent,
            Waits::Source => &self.counters.starved,
        };
        if let Some(before) = before {
            count(before).fetch_sub(1, Relaxed);
        }
        if let Some(waits) = waits {
            count(waits).fetch_add(1, Relaxed);
        }
    }
}
impl Drop for Sending {
    fn drop(&mut self) {
        self.waits(None);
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
        self.waits(frame.is_pending().then_some(Waits::Source));
        if matches!(frame, Poll::Ready(Some(Ok(_)))) && !self.counters.shared.sent.load(Relaxed) {
            self.counters.shared.sent.store(true, Relaxed);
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
    counters: Arc<Counters>,
    request: u64,
}
impl Drop for Arriving {
    fn drop(&mut self) {
        self.counters.short.fetch_sub(1, Relaxed);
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
            Poll::Ready(Some(Ok(_))) => self.counters.shared.progresses(),
            Poll::Ready(Some(Err(error))) => {
                let failure = Failure::new(None, error.as_ref());
                super::diagnostics::body_failed(&failure);
                if failure.passes {
                    self.counters.shared.fails(self.request, failure);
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
const TIMED_OUT: &str = "there was no connection to the service or no answer from it in time";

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
            (watch.shared.tell)(format!("{message}{last}"));
        }
    }
}

impl Look {
    /// What to say now, if anything.
    fn at(&mut self, watch: &Watch, now: Instant) -> Option<String> {
        let shared = &watch.shared;
        let sent = shared.sent.swap(false, Relaxed);
        if shared.progress.swap(false, Relaxed) {
            self.since = now;
            self.sockets = None;
            self.told = false;
            return None;
        }
        let uploads = watch.sum(|counters| &counters.uploads);
        let starved = watch.sum(|counters| &counters.starved);
        let long = watch.sum(|counters| &counters.long);
        let (failing, again, last) = if shared.failing.load(Relaxed) > 0 {
            let mut failed = shared.failed();
            // Syq can also decide not to send one again.
            failed
                .requests
                .retain(|_, again| again.sent.is_some() || now - again.since < LONGEST_BACKOFF);
            shared.failing.store(failed.requests.len(), Relaxed);
            let again = |kind| {
                let requests = failed.requests.values();
                requests.filter(|again| again.sent == Some(kind)).count()
            };
            let again = (again(Kind::Upload), again(Kind::Long));
            (failed.requests.len(), again, failed.last.clone())
        } else {
            (0, (0, 0), None)
        };
        let short = watch.sum(|counters| &counters.short);
        if failing + uploads + long + short == 0 {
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
        let sockets = (shared.sockets)();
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
        // The transport says by itself if it has to wait for a connection.
        let unsent = watch.sum(|counters| &counters.unsent);
        let waiting = uploads.saturating_sub(starved + unsent);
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
