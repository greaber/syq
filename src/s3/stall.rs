//! Says when a copy stands still, and why.
//!
//! A request that fails is sent again after a pause, and an upload may take any time to
//! be answered. So a copy can stand still for minutes before it goes on or gives up.
//!
//! - Each request that failed counts while it waits to be sent again, and then until its
//!   answer begins to arrive. What syq does in between, such as to keep to a bandwidth
//!   limit or to get a signature, is no stall. A wait for a local port is one. If there has been one all the time for
//!   [`FAILING`], and no request succeeded and no data came, the copy stands still. The
//!   first four backoffs of a request take three seconds at most, so a hiccup is over by
//!   then.
//! - If nothing fails, only uploads can wait for long, as they have no time limit. Once
//!   every request in flight is an upload that a connection has taken whole, and the
//!   service has confirmed all bytes, it is the service that keeps the copy waiting. After
//!   [`FAILING`], that is a stall too. Only Linux tells what was confirmed, and only of
//!   connections to the service, not of those to a helper.
//! - Otherwise, a slow connection may still be sending them. The requests that
//!   `tuning::overdue` follows know when a connection last took a piece of theirs, and the
//!   user hears of it after [`UNANSWERED`].
//!
//! While all is well, requests only count themselves here and read a few flags. A copy is a
//! process of its own, so all its requests share this, whichever service they are for.
use super::{
    client::{all_confirmed, is_shortage, HEADER_TIMEOUT},
    file_body::ReadFailure,
    outage::transient_status,
};
use aws_smithy_runtime_api::client::{
    dns::ResolveDnsError, orchestrator::HttpRequest, result::ConnectorError,
};
use aws_smithy_types::config_bag::{Storable, StoreReplace};
use std::{
    error::Error,
    io,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::time::Instant;

const FAILING: Duration = Duration::from_secs(10);
/// How long uploads may go without an answer or a sign that they still move. Other
/// requests have to be answered within this time.
pub(super) const UNANSWERED: Duration = HEADER_TIMEOUT;
const OFTEN: Duration = Duration::from_secs(1);
/// After more time between two looks, this process or the machine was paused.
const PAUSED: Duration = Duration::from_secs(5);
const MOST_NOTICES: u32 = 5;

static PROGRESS: AtomicBool = AtomicBool::new(false);
static ANY_FAILED: AtomicBool = AtomicBool::new(false);
static LAST: Mutex<Option<Failure>> = Mutex::new(None);
static AGAIN: AtomicUsize = AtomicUsize::new(0);
static UPLOADS: AtomicUsize = AtomicUsize::new(0);
static PORTS: AtomicUsize = AtomicUsize::new(0);
/// The requests in flight: uploads that a connection has taken whole, and others.
static WHOLE: AtomicUsize = AtomicUsize::new(0);
static OTHERS: AtomicUsize = AtomicUsize::new(0);
/// Whether a connection has taken anything of an upload since the last look.
static TAKEN: AtomicBool = AtomicBool::new(false);
/// Whether a request has waited for a port since the last look.
static NO_PORT: AtomicBool = AtomicBool::new(false);
static STALLED_MS: AtomicU64 = AtomicU64::new(0);
static WATCHED: AtomicBool = AtomicBool::new(false);

/// A request succeeded or has its final answer, or data came.
pub(super) fn progress() {
    // Many threads can read a flag at once, but not write it.
    if !PROGRESS.load(Relaxed) {
        PROGRESS.store(true, Relaxed);
    }
}
/// An attempt at a request failed.
pub(super) fn failed(failure: Failure) {
    *LAST.lock().unwrap() = Some(failure);
}
/// Whether any request had to be sent again so far.
pub(super) fn any_failed() -> bool {
    ANY_FAILED.load(Relaxed)
}
/// For how long in all requests kept failing or had no local port, and none succeeded, or
/// the service only had uploads to answer. Where a slow connection may still be sending them,
/// that is not in it.
pub(super) fn stalled() -> Duration {
    Duration::from_millis(STALLED_MS.load(Relaxed))
}
/// The same in milliseconds for the results of a copy to or from object storage.
pub(crate) fn stalled_ms() -> Option<u64> {
    WATCHED.load(Relaxed).then(|| STALLED_MS.load(Relaxed))
}
/// The line for `--stats`, if there is anything to tell.
pub(crate) fn stalled_line() -> Option<String> {
    let seconds = stalled().as_secs_f64().round();
    (seconds > 0.0).then(|| format!("stalled: {seconds} s"))
}

/// Counts something while it exists.
#[derive(Debug)]
pub(super) struct Counts(&'static AtomicUsize);
impl Counts {
    fn on(count: &'static AtomicUsize) -> Self {
        count.fetch_add(1, Relaxed);
        Self(count)
    }
}
impl Drop for Counts {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}
impl Storable for Counts {
    type Storer = StoreReplace<Self>;
}
/// A request that failed, while it waits to be sent again or for its answer after that.
pub(super) type Again = Counts;
pub(super) fn again() -> Again {
    ANY_FAILED.store(true, Relaxed);
    Counts::on(&AGAIN)
}
/// An upload that has waited for [`UNANSWERED`].
pub(super) type Unanswered = Counts;
pub(super) fn unanswered() -> Unanswered {
    Counts::on(&UPLOADS)
}
/// A request that waits for a local port. It fails if there is none for too long. Between
/// two waits it looks for one, which does not end the stall.
pub(super) fn waits_for_port() -> Counts {
    NO_PORT.store(true, Relaxed);
    Counts::on(&PORTS)
}

/// A request in flight, as what sends it knows it.
#[derive(Clone, Debug)]
pub(super) struct Flight(Arc<Mutex<Stage>>);
#[derive(Debug)]
enum Stage {
    Begun { _counts: Option<Counts> },
    Whole { _counts: Counts },
    Over,
}
impl Flight {
    /// A connection has taken more of the upload, or all that was left.
    pub fn taken(&self, all: bool) {
        if !TAKEN.load(Relaxed) {
            TAKEN.store(true, Relaxed);
        }
        if !all {
            return;
        }
        let mut stage = self.0.lock().unwrap();
        if matches!(*stage, Stage::Begun { .. }) {
            let _counts = Counts::on(&WHOLE);
            *stage = Stage::Whole { _counts };
        }
    }
}
#[cfg(test)]
impl Flight {
    pub fn is_whole(&self) -> bool {
        matches!(*self.0.lock().unwrap(), Stage::Whole { .. })
    }
}
/// Counts a request as in flight until its answer begins, or ends if it brings data.
pub(super) struct InFlight(Flight);
impl Drop for InFlight {
    fn drop(&mut self) {
        *self.0 .0.lock().unwrap() = Stage::Over;
    }
}
/// Count `request` as in flight where that can show a stall. While a `second_try` is under
/// way, the first one waits as before, so it only counts once it is whole.
pub(super) fn in_flight(request: &mut HttpRequest, second_try: bool) -> Option<InFlight> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let _counts = (!second_try).then(|| Counts::on(&OTHERS));
    let flight = Flight(Arc::new(Mutex::new(Stage::Begun { _counts })));
    if request.method() == "PUT" {
        request.add_extension(flight.clone());
    }
    Some(InFlight(flight))
}

/// Syq itself ended an attempt, to send the request again or because another one will do.
#[derive(Debug)]
pub(super) struct GivenUp(pub &'static str);
impl std::fmt::Display for GivenUp {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(self.0)
    }
}
impl Error for GivenUp {}

/// Look after the copy that is about to begin, until this process ends. If it is to be
/// `quiet`, only diagnostics hear of a stall.
pub(super) fn watch(quiet: bool) {
    if !WATCHED.swap(true, Relaxed) {
        let tells = !quiet || crate::output::debug();
        tokio::spawn(look(move |message| {
            if tells {
                crate::output::diagnostic!("syq: {message}");
            }
        }));
    }
}

async fn look(tell: impl Fn(String)) {
    let mut look = Look::new(Instant::now());
    loop {
        tokio::time::sleep(OFTEN).await;
        let progress = PROGRESS.swap(false, Relaxed);
        let one = usize::from(NO_PORT.swap(false, Relaxed));
        let moved = TAKEN.swap(false, Relaxed) || progress;
        let whole = WHOLE.load(Relaxed);
        let only = whole > 0 && !moved && OTHERS.load(Relaxed) == 0;
        let waiting = Waiting {
            again: AGAIN.load(Relaxed),
            ports: PORTS.load(Relaxed).max(one),
            unanswered: if only && all_confirmed() { whole } else { 0 },
            uploads: UPLOADS.load(Relaxed),
        };
        if let Some(message) = look.at(Instant::now(), progress, waiting) {
            super::diagnostics::stall(waiting);
            tell(message);
        }
    }
}

/// How many requests are sent again, how many wait for a local port, how many uploads the
/// service has if it has nothing else to do, and how many have had no answer for long.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Waiting {
    pub again: usize,
    pub ports: usize,
    pub unanswered: usize,
    pub uploads: usize,
}
struct Look {
    last: Instant,
    /// When the copy last made progress, since when requests have been failing or had no
    /// port, and since when the service only has uploads to answer.
    progress: Instant,
    failing: Instant,
    unanswered: Instant,
    /// Until when [`STALLED_MS`] has the time.
    counted: Instant,
    /// Whether the user knows about this stall, and how often one was told.
    told: bool,
    notices: u32,
}
impl Look {
    fn new(now: Instant) -> Self {
        Self {
            last: now,
            progress: now,
            failing: now,
            unanswered: now,
            counted: now,
            told: false,
            notices: 0,
        }
    }
    /// What to say now, if anything.
    fn at(&mut self, now: Instant, progress: bool, waiting: Waiting) -> Option<String> {
        let Waiting {
            again,
            ports,
            unanswered,
            uploads,
        } = waiting;
        let since = now - std::mem::replace(&mut self.last, now);
        if progress {
            self.told = false;
        }
        if progress || since > PAUSED {
            (self.progress, self.failing, self.unanswered) = (now, now, now);
        }
        if again + ports == 0 {
            self.failing = now;
        }
        if unanswered == 0 {
            self.unanswered = now;
        }
        let since = self.failing.min(self.unanswered);
        if now - since >= FAILING {
            let more = now - since.max(self.counted);
            self.counted = now;
            STALLED_MS.fetch_add(more.as_millis() as u64, Relaxed);
        }
        let (failing, silent) = (now - self.failing, now - self.progress);
        let ignored = now - self.unanswered;
        let what = if failing >= FAILING {
            let last = LAST.lock().unwrap();
            let why = last.as_ref().map(|last| format!(". Last error: {last}"));
            let why = why.unwrap_or_default();
            let what = match (again, ports) {
                (0, 1) => "1 waits for a local port".into(),
                (0, _) => format!("{ports} wait for a local port"),
                (1, _) => format!("1 failed and is being tried again{why}"),
                _ => format!("{again} failed and are being tried again{why}"),
            };
            format!(
                "no S3 request has succeeded for {} s: {what}",
                failing.as_secs()
            )
        } else if ignored >= FAILING {
            let (seconds, s) = (ignored.as_secs(), if unanswered == 1 { "" } else { "s" });
            format!("no S3 request has succeeded for {seconds} s: the service has received all of {unanswered} upload{s}, but hasn't answered")
        } else if uploads > 0 && silent >= UNANSWERED {
            let (seconds, s) = (silent.as_secs(), if uploads == 1 { "" } else { "s" });
            format!("still waiting for the service to answer {uploads} upload{s} after {seconds} s")
        } else {
            return None;
        };
        if self.told || self.notices == MOST_NOTICES {
            return None;
        }
        self.told = true;
        self.notices += 1;
        let last = self.notices == MOST_NOTICES;
        Some(
            what + if last {
                ". Syq won't report this again"
            } else {
                ""
            },
        )
    }
}

/// Why an attempt failed. It holds nothing that names a host or a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Failure {
    /// For diagnostics, and for the user.
    pub class: &'static str,
    words: &'static str,
    status: Option<u16>,
    pub os_error: Option<i32>,
}
impl std::fmt::Display for Failure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(self.words)?;
        match (self.status, self.os_error) {
            (Some(status), _) => write!(out, " (HTTP {status})"),
            (None, Some(code)) if self.class == "other" => write!(out, " (os error {code})"),
            _ => Ok(()),
        }
    }
}
impl Failure {
    const fn of(class: &'static str, words: &'static str) -> Self {
        Self {
            class,
            words,
            status: None,
            os_error: None,
        }
    }
    pub const TIMEOUT: Self = Self::of("timeout", "there was no connection or no answer in time");
    /// Syq needed the answer no more.
    pub const GIVEN_UP: Self = Self::of("given_up", "the request was given up");

    /// The service answered with `status`, if it did, and that led to `error`.
    pub fn new(status: Option<u16>, error: &(dyn Error + 'static)) -> Self {
        let (class, words) = match status {
            Some(429) => ("refused", "the service asks for fewer requests"),
            Some(503) => ("refused", "the service refuses requests for now"),
            Some(200..300) => (
                "service_error",
                "the service began to answer and then failed",
            ),
            Some(_) => ("service_error", "the service answered with an error"),
            None => ("other", "the request failed without an answer"),
        };
        let mut failure = Self {
            status: status.filter(|status| !(200..300).contains(status)),
            ..Self::of(class, words)
        };
        if failure.status.is_some() {
            return failure;
        }
        let (mut next, mut found) = (Some(error), None);
        while let Some(cause) = next {
            // An error in an `io::Error` is none of its causes.
            let inner = cause.downcast_ref().and_then(io::Error::get_ref);
            let inner = inner.map(|inner| inner as &(dyn Error + 'static));
            for cause in [Some(cause), inner].into_iter().flatten() {
                let http2 = cause.downcast_ref::<h2::Error>();
                let io = cause.downcast_ref().or_else(|| http2?.get_io());
                let code = io.and_then(io::Error::raw_os_error);
                failure.os_error = failure.os_error.or(code);
                found = found.or_else(|| known(cause, http2, io));
            }
            next = cause.source();
        }
        if let Some(found) = found {
            let os_error = failure.os_error;
            return Self { os_error, ..found };
        }
        failure
    }
}

fn known(
    cause: &(dyn Error + 'static),
    http2: Option<&h2::Error>,
    io: Option<&io::Error>,
) -> Option<Failure> {
    use io::ErrorKind::*;
    const LOST: Failure = Failure::of("connection_lost", "a connection was lost");
    let of = |class, words| Some(Failure::of(class, words));
    if cause.is::<GivenUp>() {
        return Some(Failure::GIVEN_UP);
    }
    if cause.is::<rustls::Error>() {
        return of("tls", "no secure connection could be set up");
    }
    if cause.is::<ReadFailure>() {
        return of("source_read", "a source file could not be read");
    }
    if cause.is::<ResolveDnsError>() {
        return of("name_lookup", "the service's name could not be looked up");
    }
    if cause.is::<aws_credential_types::provider::error::CredentialsError>() {
        return of("credentials", "the credentials could not be loaded");
    }
    if let Some(hyper) = cause.downcast_ref::<hyper::Error>() {
        let lost = hyper.is_incomplete_message() || hyper.is_closed() || hyper.is_canceled();
        return lost.then_some(LOST);
    }
    if cause.downcast_ref().is_some_and(ConnectorError::is_timeout) {
        return Some(Failure::TIMEOUT);
    }
    let Some(io) = io else {
        // The service, or something on the way, ended the stream or the connection.
        let lost = http2.is_some_and(|error| error.is_reset() || error.is_go_away());
        return lost.then_some(LOST);
    };
    if matches!(io.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) {
        return of("open_files", "no more files or connections may be open");
    }
    if is_shortage(io) {
        let words = "there was no local port to spare for another connection";
        return of("no_local_port", words);
    }
    match io.kind() {
        ConnectionRefused => of("connection_refused", "a connection was refused"),
        ConnectionReset | ConnectionAborted | BrokenPipe | UnexpectedEof | NotConnected => {
            Some(LOST)
        }
        NetworkUnreachable | HostUnreachable | NetworkDown => {
            of("unreachable", "the service cannot be reached")
        }
        TimedOut => Some(Failure::TIMEOUT),
        Interrupted => of("cancelled", "the copy was cancelled"),
        _ => http2.map(|_| LOST),
    }
}

/// Whether an answer with `status` settles its request, although it is an error.
pub(super) fn is_final(status: u16) -> bool {
    // S3 also answers 400 if the body of an upload took it too long to arrive.
    (300..600).contains(&status) && status != 400 && !transient_status(status)
}

#[cfg(test)]
pub(super) mod tests;
