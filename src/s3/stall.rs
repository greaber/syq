//! Says when a copy stands still, and why.
//!
//! A request that fails is sent again after a pause, and an upload may take any time to
//! be answered. So a copy can stand still for minutes before it goes on or gives up.
//!
//! - Each request that failed counts while it waits to be sent again, and then until its
//!   answer begins to arrive. What syq does in between, such as to keep to a bandwidth
//!   limit or to get a signature, is no stall. If there has been one all the time for [`FAILING`], and no
//!   request succeeded and no data came, the copy stands still. The first four backoffs
//!   of a request take three seconds at most, so a hiccup is over by then.
//! - If nothing fails, only uploads can wait for long, as they have no time limit. The
//!   requests that `tuning::overdue` follows know when a connection last took a piece of
//!   theirs.
//!
//! While all is well, requests only read two flags here. A copy is a process of its own,
//! so all its requests share this, whichever service they are for.
use super::{client::HEADER_TIMEOUT, file_body::ReadFailure, outage::transient_status};
use aws_smithy_runtime_api::client::{dns::ResolveDnsError, result::ConnectorError};
use aws_smithy_types::config_bag::{Storable, StoreReplace};
use std::{
    error::Error,
    io,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed},
        Mutex,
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
static SIGNING: AtomicUsize = AtomicUsize::new(0);
static UPLOADS: AtomicUsize = AtomicUsize::new(0);
static STALLED_MS: AtomicU64 = AtomicU64::new(0);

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
/// So many uploads have waited for [`UNANSWERED`].
pub(super) fn unanswered(uploads: usize) {
    UPLOADS.store(uploads, Relaxed);
}
/// For how long the copy has stood still in all.
pub(super) fn stalled() -> Duration {
    Duration::from_millis(STALLED_MS.load(Relaxed))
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
/// For a request that failed, while it waits to be sent again or for its answer after that.
pub(super) fn again() -> Counts {
    ANY_FAILED.store(true, Relaxed);
    Counts::on(&AGAIN)
}
/// For a request that another machine has to sign first.
pub(super) fn signing() -> Counts {
    Counts::on(&SIGNING)
}

/// Look after the copy that is about to begin, until this process ends. If it is to be
/// `quiet`, only diagnostics hear of a stall.
pub(super) fn watch(quiet: bool) {
    static WATCHED: AtomicBool = AtomicBool::new(false);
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
        // The service has nothing to do with those that wait for a signature.
        let again = AGAIN.load(Relaxed).saturating_sub(SIGNING.load(Relaxed));
        let uploads = UPLOADS.load(Relaxed);
        if let Some(message) = look.at(Instant::now(), progress, again, uploads) {
            super::diagnostics::stall(again, uploads);
            tell(message);
        }
    }
}

struct Look {
    last: Instant,
    /// When the copy last made progress, and since when requests have been failing.
    progress: Instant,
    failing: Instant,
    stalled: bool,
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
            stalled: false,
            told: false,
            notices: 0,
        }
    }
    /// What to say now, if anything. So many requests are sent `again`, and so many
    /// `uploads` have no answer.
    fn at(&mut self, now: Instant, progress: bool, again: usize, uploads: usize) -> Option<String> {
        let since = now - std::mem::replace(&mut self.last, now);
        if progress {
            self.told = false;
        }
        if progress || since > PAUSED {
            (self.progress, self.failing) = (now, now);
        }
        if again == 0 {
            self.failing = now;
        }
        let (failing, silent) = (now - self.failing, now - self.progress);
        let (quiet, what) = if failing >= FAILING {
            let last = LAST.lock().unwrap();
            let why = last.as_ref().map(|last| format!(". Last error: {last}"));
            let (why, are) = (
                why.unwrap_or_default(),
                if again == 1 { "is" } else { "are" },
            );
            let seconds = failing.as_secs();
            (failing, format!("no S3 request has succeeded for {seconds} s: {again} failed and {are} being tried again{why}"))
        } else if uploads > 0 && silent >= UNANSWERED {
            let (seconds, s) = (silent.as_secs(), if uploads == 1 { "" } else { "s" });
            (
                silent,
                format!(
                    "still waiting for the service to answer {uploads} upload{s} after {seconds} s"
                ),
            )
        } else {
            self.stalled = false;
            return None;
        };
        let new = !std::mem::replace(&mut self.stalled, true);
        let more = if new { quiet } else { since };
        STALLED_MS.fetch_add(more.as_millis() as u64, Relaxed);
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
        let mut next = Some(error);
        while let Some(cause) = next {
            // An error in an `io::Error` is none of its causes.
            let io = cause.downcast_ref::<io::Error>();
            failure.os_error = failure.os_error.or(io.and_then(io::Error::raw_os_error));
            if let Some((class, words)) = known(cause, io) {
                let os_error = failure.os_error;
                return Self {
                    os_error,
                    ..Self::of(class, words)
                };
            }
            next = cause.source();
        }
        failure
    }
}

fn known(
    cause: &(dyn Error + 'static),
    io: Option<&io::Error>,
) -> Option<(&'static str, &'static str)> {
    use io::ErrorKind::*;
    const LOST: (&str, &str) = ("connection_lost", "a connection was lost");
    const TIMEOUT: (&str, &str) = (Failure::TIMEOUT.class, Failure::TIMEOUT.words);
    let inner = io.and_then(io::Error::get_ref);
    if cause.is::<rustls::Error>() || inner.is_some_and(|inner| inner.is::<rustls::Error>()) {
        return Some(("tls", "no secure connection could be set up"));
    }
    if cause.is::<ReadFailure>() {
        return Some(("source_read", "a source file could not be read"));
    }
    if cause.is::<ResolveDnsError>() {
        return Some(("name_lookup", "the service's name could not be looked up"));
    }
    if cause.is::<aws_credential_types::provider::error::CredentialsError>() {
        return Some(("credentials", "the credentials could not be loaded"));
    }
    if let Some(hyper) = cause.downcast_ref::<hyper::Error>() {
        let lost = hyper.is_incomplete_message() || hyper.is_closed() || hyper.is_canceled();
        return lost.then_some(LOST);
    }
    if cause.downcast_ref().is_some_and(ConnectorError::is_timeout) {
        return Some(TIMEOUT);
    }
    let io = io?;
    if matches!(io.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) {
        return Some(("open_files", "no more files or connections may be open"));
    }
    Some(match io.kind() {
        AddrNotAvailable => (
            "no_local_port",
            "no local port was free for another connection",
        ),
        ConnectionRefused => ("connection_refused", "a connection was refused"),
        ConnectionReset | ConnectionAborted | BrokenPipe | UnexpectedEof | NotConnected => LOST,
        NetworkUnreachable | HostUnreachable | NetworkDown => {
            ("unreachable", "the service cannot be reached")
        }
        TimedOut => TIMEOUT,
        Interrupted => ("cancelled", "the copy was cancelled"),
        _ => return None,
    })
}

/// Whether an answer with `status` settles its request, although it is an error.
pub(super) fn is_final(status: u16) -> bool {
    // S3 also answers 400 if the body of an upload took it too long to arrive.
    (300..600).contains(&status) && status != 400 && !transient_status(status)
}

#[cfg(test)]
pub(super) mod tests;
