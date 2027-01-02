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
//! - If nothing fails, only uploads can wait for long. They may take any time to be sent,
//!   most whole objects any time to be answered, and parts some minutes. Once every request in
//!   flight is an upload that its connection has taken whole, and the other end has
//!   confirmed all of it, the copy can only wait for an answer. After [`FAILING`], that is
//!   a stall too. Syq only looks for that on Linux and macOS, and only on connections to the
//!   service, not on those to a helper.
//! - Otherwise, a slow connection may still be sending them. The requests that
//!   `tuning::overdue` follows know when a connection last took a piece of theirs, and the
//!   user hears of it after [`UNANSWERED`].
//!
//! While all is well, requests only count themselves here and read a few flags. A copy is a
//! process of its own, so all its requests share this, whichever service they are for.
use super::{
    client::{is_shortage, query_names, Socket, HEADER_TIMEOUT},
    file_body::ReadFailure,
    outage::transient_status,
};
use aws_smithy_runtime_api::client::{
    dns::ResolveDnsError, orchestrator::HttpRequest, result::ConnectorError,
};
use aws_smithy_types::config_bag::{Storable, StoreReplace};
use hyper_util::client::legacy::connect::CaptureConnection;
use std::{
    collections::BTreeMap,
    error::Error,
    io,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed},
        Arc, Mutex, Weak,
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
static OTHER_TRY: AtomicBool = AtomicBool::new(false);
static ANY_FAILED: AtomicBool = AtomicBool::new(false);
static LAST: Mutex<Option<Failure>> = Mutex::new(None);
static AGAIN: AtomicUsize = AtomicUsize::new(0);
/// Those of them that are in flight again.
static AGAIN_IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);
static UPLOADS: AtomicUsize = AtomicUsize::new(0);
static PORTS: AtomicUsize = AtomicUsize::new(0);
/// The requests in flight that are no uploads, and answers that still arrive.
static OTHERS: AtomicUsize = AtomicUsize::new(0);
/// Those of these answers for which nobody waits at the moment.
static UNREAD: AtomicUsize = AtomicUsize::new(0);
/// The requests so far.
static REQUESTS: AtomicUsize = AtomicUsize::new(0);
/// Waits on purpose for something else than an answer.
static ON_PURPOSE: AtomicUsize = AtomicUsize::new(0);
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
/// A connection has taken more of the second try at an upload. That does not end a stall, but
/// the upload may have its answer soon.
pub(super) fn other_try_moves() {
    if !OTHER_TRY.load(Relaxed) {
        OTHER_TRY.store(true, Relaxed);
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
/// there was nothing but uploads without an answer. Where a slow connection may still be
/// sending them, that is not in it.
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
/// The same while it is in flight, until its answer brings data.
pub(super) struct SentAgain {
    _again: Again,
    _in_flight: Counts,
}
pub(super) fn sent_again() -> SentAgain {
    SentAgain {
        _again: again(),
        _in_flight: Counts::on(&AGAIN_IN_FLIGHT),
    }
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

/// While a copy waits on purpose, though not for an answer: for a program that writes a mapping,
/// for a machine that signs its requests, or for its turn under a bandwidth limit.
pub(super) fn waits_on_purpose() -> Counts {
    Counts::on(&ON_PURPOSE)
}
/// An answer that still arrives, while nobody waits for more of it. It sets nothing going then.
pub(super) fn unread() -> Counts {
    Counts::on(&UNREAD)
}
/// How many requests there have been.
pub(super) fn requests() -> usize {
    REQUESTS.load(Relaxed)
}
/// Whether anything is under way that can set the copy going again.
pub(super) fn waits() -> bool {
    let more = |count: &AtomicUsize, than: &AtomicUsize| count.load(Relaxed) > than.load(Relaxed);
    [&PORTS, &ON_PURPOSE]
        .iter()
        .any(|count| count.load(Relaxed) > 0)
        || more(&AGAIN, &AGAIN_IN_FLIGHT)
        || more(&OTHERS, &UNREAD)
        || !UPLOADS_IN_FLIGHT.lock().unwrap().is_empty()
}

/// An upload in flight. What sends it says on which connection, and when that has taken all
/// of it.
#[derive(Clone, Debug)]
pub(super) struct UploadInFlight(Arc<Flying>);
#[derive(Debug)]
struct Flying {
    began: Instant,
    /// If it may have two tries.
    tries: Option<Tries>,
    state: Mutex<Sending>,
    /// Its [`InFlight`] is gone. Others may know of it for longer, such as a connection that still
    /// has some of it.
    over: AtomicBool,
}
/// What the two tries at an upload have in common.
#[derive(Clone, Debug, Default)]
pub(super) struct Tries(Arc<Mutex<Both>>);
#[derive(Debug, Default)]
struct Both {
    /// Since when one of them has waited for its answer.
    since: Option<Instant>,
    in_flight: Vec<Weak<Flying>>,
    /// The first one has another beside it, or is about to.
    beside: bool,
}
impl Tries {
    /// One of them has done so since `then`, and the other one may have for longer.
    fn wait(&self, then: Instant) -> Instant {
        let since = &mut self.0.lock().unwrap().since;
        *since.insert(since.map_or(then, |since| since.min(then)))
    }
    /// Whether those in flight can only wait for the service, which has confirmed all of them.
    pub fn are_there(&self) -> bool {
        // Each one notes what has come from there.
        let in_flight = self.in_flight().into_iter().map(UploadInFlight);
        let there = in_flight.map(|upload| upload.is_there().is_some());
        there.reduce(|one, other| one & other).unwrap_or_default()
    }
    /// Whether an answer to one of them has begun to come since it was first there, or since this
    /// was asked last.
    pub fn hear(&self) -> bool {
        let in_flight = self.in_flight();
        let hears = |upload: &Arc<Flying>| upload.state.lock().unwrap().hears();
        // Each one notes that.
        in_flight
            .iter()
            .map(hears)
            .fold(false, |one, other| one | other)
    }
    /// How many round trips the only one in flight still takes, if the service takes only
    /// [`LITTLE`] of it at a time.
    pub fn held_up(&self) -> Option<u32> {
        if self.has_one_beside() {
            return None;
        }
        let in_flight = self.in_flight();
        let [upload] = &in_flight[..] else {
            return None;
        };
        let sending = upload.socket()?.sending()?;
        (sending.held && sending.takes <= LITTLE).then_some(sending.rounds)
    }
    /// End those that are still in flight, as nobody waits for them any more. The service may have
    /// all of one and store it later, and then replace what somebody has stored since, or bring
    /// back what somebody has removed. It does so less often if the connection is gone, so this
    /// does not wait for a goodbye. One that other requests share goes on. Nothing happens to one
    /// that has its answer. Whoever calls this has to be the task that waits for all of them, or an
    /// answer could come just now.
    pub fn end_rest(&self) {
        for upload in self.in_flight() {
            let state = upload.state.lock().unwrap();
            match &state.line {
                None | Some(Line::Shared(_)) => continue,
                // The pool must not give it to another request, should an answer be there by now.
                Some(Line::Captured(connection)) => {
                    if let Some(connected) = connection.connection_metadata().as_ref() {
                        connected.poison();
                    }
                }
                #[cfg(test)]
                Some(Line::Known(_)) => {}
            }
            if let Some(socket) = state.socket() {
                socket.reset();
            }
        }
    }
    fn in_flight(&self) -> Vec<Arc<Flying>> {
        let both = self.0.lock().unwrap();
        let in_flight = both.in_flight.iter().filter_map(Weak::upgrade);
        in_flight
            .filter(|upload| !upload.over.load(Relaxed))
            .collect()
    }
    pub fn goes_beside(&self) {
        self.0.lock().unwrap().beside = true;
    }
    pub fn goes_alone(&self) {
        self.0.lock().unwrap().beside = false;
    }
    pub fn has_one_beside(&self) -> bool {
        self.0.lock().unwrap().beside
    }
}
#[derive(Debug, Default)]
struct Sending {
    line: Option<Line>,
    /// Since when a connection has had all of it.
    whole: Option<Instant>,
    /// How many bytes had come on which connection when its other end was first seen to have all
    /// of it.
    received: Option<(Socket, u64)>,
}
/// Services take about this much at a time of what comes over a new connection, and mostly more
/// after a few round trips.
const LITTLE: u32 = 128 << 10;
impl Flying {
    fn socket(&self) -> Option<Socket> {
        self.state.lock().unwrap().socket()
    }
}
impl Sending {
    /// Whether its connection [hears](Socket::hears) more than it was noted to. What comes over
    /// one that others use as well says nothing about this.
    fn hears(&mut self) -> bool {
        let socket = match &self.line {
            Some(Line::Shared(_)) => None,
            _ => self.socket(),
        };
        let Some(socket) = socket else {
            return false;
        };
        let received = socket.received();
        let noted = self.received.as_ref();
        let noted = noted.filter(|(noted, _)| noted.is(&socket));
        let hears = socket.hears(noted.map_or(received, |(_, received)| *received));
        // It may only be something of TLS.
        self.received = Some((socket, received));
        hears
    }
    fn socket(&self) -> Option<Socket> {
        match self.line.as_ref()? {
            Line::Shared(socket) => Some(socket.clone()),
            #[cfg(test)]
            Line::Known(socket) => Some(socket.clone()),
            Line::Captured(connection) => {
                let connected = connection.connection_metadata();
                Socket::of(connected.as_ref()?)
            }
        }
    }
}
/// How to find the connection of a request.
#[derive(Debug)]
pub(super) enum Line {
    /// It may still be looked for, and can change if it breaks before it was used.
    Captured(CaptureConnection),
    /// Other requests go by it at the same time.
    Shared(Socket),
    /// Its own one, which a test has opened.
    #[cfg(test)]
    Known(Socket),
}
impl UploadInFlight {
    /// Whether this is the same attempt as the `other`.
    pub fn is(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
    pub fn is_over(&self) -> bool {
        self.0.over.load(Relaxed)
    }
    /// It goes by this connection. `at_once` if that takes all of it with the request, which
    /// it does if that is little and is there already.
    pub fn goes_by(&self, line: Line, at_once: bool) {
        let whole = at_once.then_some(self.0.began);
        *self.0.state.lock().unwrap() = Sending {
            line: Some(line),
            whole,
            ..Sending::default()
        };
    }
    /// It has its answer, or failed. Another request may use its connection now.
    pub fn lets_go(&self) {
        self.0.state.lock().unwrap().line = None;
    }
    /// The connection has taken all of it.
    pub fn is_whole(&self) {
        let whole = &mut self.0.state.lock().unwrap().whole;
        whole.get_or_insert_with(Instant::now);
    }
    /// Since when it can only have waited for the service, which has confirmed all of it.
    pub fn is_there(&self) -> Option<Instant> {
        let mut state = self.0.state.lock().unwrap();
        let whole = state.whole?;
        let socket = state.socket()?;
        if !socket.is_confirmed() {
            return None;
        }
        let noted = state.received.as_ref();
        if !noted.is_some_and(|(noted, _)| noted.is(&socket)) {
            let received = socket.received();
            state.received = Some((socket, received));
        }
        Some(whole)
    }
}
static UPLOADS_IN_FLIGHT: Mutex<BTreeMap<usize, UploadInFlight>> = Mutex::new(BTreeMap::new());

/// Counts a request as in flight until its answer begins.
pub(super) enum InFlight {
    Upload(UploadInFlight),
    Other { _counts: Counts },
}
impl InFlight {
    fn number(upload: &UploadInFlight) -> usize {
        Arc::as_ptr(&upload.0).addr()
    }
    /// What there is of an answer that `goes_on` is another request in flight.
    pub fn answered(self, goes_on: bool) -> Option<Counts> {
        // There is always one of the two.
        let answer = goes_on.then(|| Counts::on(&OTHERS));
        drop(self);
        answer
    }
}
impl Drop for InFlight {
    fn drop(&mut self) {
        if let Self::Upload(upload) = self {
            upload.0.over.store(true, Relaxed);
            let mut uploads = UPLOADS_IN_FLIGHT.lock().unwrap();
            uploads.remove(&Self::number(upload));
        }
    }
}
/// Count `request` as in flight, and as an upload where syq can know whether the service has all
/// of it. It can be one of the two `tries` at it.
pub(super) fn in_flight(request: &mut HttpRequest, tries: Option<Tries>) -> InFlight {
    REQUESTS.fetch_add(1, Relaxed);
    if !cfg!(any(target_os = "linux", target_os = "macos")) || !is_upload(request) {
        let _counts = Counts::on(&OTHERS);
        return InFlight::Other { _counts };
    }
    let upload = Arc::new(Flying {
        began: Instant::now(),
        tries,
        state: Mutex::default(),
        over: false.into(),
    });
    if let Some(Tries(both)) = &upload.tries {
        let mut both = both.lock().unwrap();
        both.in_flight.push(Arc::downgrade(&upload));
    }
    let upload = UploadInFlight(upload);
    request.add_extension(upload.clone());
    let mut uploads = UPLOADS_IN_FLIGHT.lock().unwrap();
    uploads.insert(InFlight::number(&upload), upload.clone());
    InFlight::Upload(upload)
}
/// Whether it brings the contents of an object or of a part, and not a copy inside the service
/// or settings.
fn is_upload(request: &HttpRequest) -> bool {
    if request.method() != "PUT" {
        return false;
    }
    let (copies, headers) = (
        ["x-amz-copy-source", "x-goog-copy-source"],
        request.headers(),
    );
    // Those of a signature in a link begin like this as well.
    let extra = |name: &str| name.get(..2).is_some_and(|x| x.eq_ignore_ascii_case("x-"));
    let mut names = query_names(request.uri());
    names.all(|name| extra(&name) || matches!(&*name, "partNumber" | "uploadId"))
        && !copies.iter().any(|name| headers.contains_key(*name))
}
/// How many uploads the copy only waits for, and since when at most, if nothing else is in
/// flight and the service has confirmed all of them. Two tries are one upload, and it waits
/// once either of them does.
pub(super) fn only_unanswered() -> Option<(usize, Instant)> {
    if OTHERS.load(Relaxed) > 0 {
        return None;
    }
    let uploads = UPLOADS_IN_FLIGHT.lock().unwrap();
    let mut waiting = BTreeMap::<_, Option<Instant>>::new();
    for (number, upload) in &*uploads {
        let (mut number, mut there) = (*number, upload.is_there());
        if let Some(tries) = &upload.0.tries {
            number = Arc::as_ptr(&tries.0).addr();
            there = there.map(|since| tries.wait(since));
        }
        let since = waiting.entry(number).or_insert(there);
        *since = (*since).into_iter().chain(there).min();
    }
    let waiting: Vec<_> = waiting.into_values().collect::<Option<_>>()?;
    Some((waiting.len(), waiting.into_iter().max()?))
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
        let waiting = Waiting {
            again: AGAIN.load(Relaxed),
            ports: PORTS.load(Relaxed).max(one),
            unanswered: if progress { None } else { only_unanswered() },
            uploads: UPLOADS.load(Relaxed),
            moves: OTHER_TRY.swap(false, Relaxed),
        };
        if let Some(message) = look.at(Instant::now(), progress, waiting) {
            super::diagnostics::stall(waiting);
            tell(message);
        }
    }
}

/// How many requests are sent again, how many wait for a local port, how many uploads the copy
/// only waits for and since when, how many have had no answer for long, and whether another try
/// at one moves.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Waiting {
    pub again: usize,
    pub ports: usize,
    pub unanswered: Option<(usize, Instant)>,
    pub uploads: usize,
    pub moves: bool,
}
struct Look {
    last: Instant,
    /// When the copy last made progress, since when requests have been failing or had no
    /// port, and since when there were only uploads without an answer.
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
            moves,
        } = waiting;
        let since = now - std::mem::replace(&mut self.last, now);
        if progress {
            self.told = false;
        }
        if progress || since > PAUSED {
            (self.progress, self.failing, self.unanswered) = (now, now, now);
        }
        if moves {
            self.progress = now;
        }
        if again + ports == 0 {
            self.failing = now;
        }
        // One that was sent since then is progress as well.
        self.unanswered = unanswered.map_or(now, |(_, last)| last.max(self.unanswered));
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
            let uploads = unanswered.map_or(0, |(uploads, _)| uploads);
            let (seconds, s) = (ignored.as_secs(), if uploads == 1 { "" } else { "s" });
            format!("no S3 request has succeeded for {seconds} s: all data of {uploads} upload{s} was sent and confirmed, but there is no answer yet")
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
