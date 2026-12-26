//! Download one HTTP resource over several connections.
//!
//! The first connection asks for the whole file, as any client would, and
//! reads from the front. The others ask for ranges from the back, so that the
//! first can go on through everything before them. A server that refuses
//! ranges costs nothing but the refused requests.
//!
//! - The first connection is well under way when the others begin. So it has
//!   everything ahead of it until another takes a piece of that. How large a
//!   piece depends on how fast that one has been, and it takes none that the
//!   first would finish sooner.
//! - The first connection goes on past what is there, and joins others in what
//!   they have not finished. If it closed instead, it could leave the last part
//!   to one that is not up to speed yet. It also needs nothing more from a
//!   server that stops sending ranges.
//! - Where one connection fills a slow link, others only take from it. So before
//!   they ask for more than a little, it is seen what they add. If one seems
//!   to be enough, that holds as long as it stays fast.
//! - Once nothing else is left, an idle connection takes the end off the part
//!   that would take longest. If a part has been silent for long, it asks for
//!   the same, and whichever response comes first is used. Neither is given
//!   up for the other, so that a server with slow answers gets to give them.
//! - `Tuner` chooses the number of connections from the speed they reach.
//! - A connection that breaks gives back what it had not read. One that is
//!   refused also lowers the number of connections for a while.
//! - If the first connection breaks and the server sends no more ranges, the
//!   caller has to begin anew.
//!
//! Every range names the version of the file that the first response had. Its
//! response has to confirm that and come from the same address, so two
//! versions never mix. An address that the URL redirects to can be a signed link
//! that expires. Responses that have begun go on then, and for the others the URL
//! is asked for a new link.
use super::{
    content_length, http_date, request,
    resume::{named, Written},
};
use anyhow::{bail, Context, Error, Result};
use http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use std::{
    collections::BTreeMap,
    fs::File,
    io::Read as _,
    mem::ManuallyDrop,
    ops::Range,
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::fs::FileExt,
    },
    sync::{Arc, Condvar, Mutex, MutexGuard, RwLock},
    time::{Duration, Instant},
};
use tuner::Tuner;
use url::Url;

mod tuner;

/// Stands for the part that the first response, which holds the whole file,
/// is at. That is `Plan::first`.
const FIRST: usize = usize::MAX;
/// Connections to one server at most.
pub(super) const MOST: usize = 32;
/// What a connection needs to have to do.
const LEAST: u64 = 1 << 20;
/// What a new connection asks for, before its speed is known. On a link that
/// the first one fills, it brings that slowly, and the first has to read past
/// it.
const TRIAL: u64 = 128 << 10;
/// Less than this is not divided unless it was asked for some time ago. It
/// looks slow while it gets up to speed, and would be cut into ever smaller
/// pieces.
const SHRED: u64 = 256 << 10;
const YOUNG: Duration = Duration::from_secs(1);
/// Reads are written once they fill this much.
const CHUNK: usize = 256 * 1024;
/// Attempts in a row without a byte arriving before the download fails.
const ATTEMPTS: u32 = 5;
/// How long to go on trying at least when the server is busy, and the longest
/// time to wait that it can ask for. After that the download begins anew.
const PATIENCE: Duration = Duration::from_secs(20);
const LONGEST: Duration = Duration::from_secs(60);
/// Bytes of the first response are used after this long, also if they are few,
/// to see its speed before others join it. For later ones that would only make
/// a part that has just begun look slow.
const FLUSH: Duration = Duration::from_millis(20);
/// On a link with so many bytes a second or more, several connections do no
/// harm even if one would do. Where it is slower, what they fetch twice takes
/// long.
const SLOW: f64 = 10e6;
/// The least time that shows what several connections reach together.
const TRIED: Duration = Duration::from_millis(300);
/// The most that TLS holds back until it is complete. The first of all come
/// together with the headers, and do not show how fast the connection is.
const RECORD: u64 = 16 << 10;
/// How long to wait at most for more before others join.
const LOOK: Duration = Duration::from_millis(100);
/// How often to look for a signal.
const POLL: Duration = Duration::from_millis(100);
/// What comes sooner than that does not show how fast a connection is. The
/// first bytes are there together with the headers.
const EARLY: Duration = Duration::from_millis(50);
/// The time that shows how fast a connection is now.
const RECENT: Duration = Duration::from_millis(500);
/// How long it has to be silent for a connection beyond the limit to do that.
const SILENT: Duration = Duration::from_secs(2);
/// How long to wait at most until as many connections are at work as there
/// should be, before their speed is measured.
const PATIENT: Duration = Duration::from_secs(3);
/// How long to stay with a number of connections after more did not work.
const HOLD: Duration = Duration::from_secs(30);
/// How long a part has to be silent before another connection reads it too, at
/// least.
const STALLED: Duration = Duration::from_millis(200);

/// The header that tells versions of the file apart, and what it says.
pub(super) type Version = (HeaderName, HeaderValue);

/// How long to go on with an answer to where the file is. A link that is refused
/// sooner has not expired. The server may not allow more connections, or ranges.
fn lasting() -> Duration {
    // Tests do not wait that long.
    #[cfg(debug_assertions)]
    if let Ok(age) = std::env::var("SYQ_TEST_HTTP_LINK_LASTS_MS") {
        return Duration::from_millis(age.parse().expect("milliseconds"));
    }
    Duration::from_secs(10)
}

/// What every range has to belong to.
pub(super) struct Source {
    agent: ureq::Agent,
    /// What was asked for, and where the first response came from.
    url: Url,
    place: Url,
    /// See `named`.
    place_named: String,
    /// Where to ask for ranges, which can be a newer link to that place.
    link: Mutex<Url>,
    /// When the URL was last asked for one, and whether it had an answer. Held
    /// while it is asked.
    asked: Mutex<Option<(Instant, bool)>>,
    version: Version,
    size: u64,
    /// How long the first connection took to be answered.
    setup: Duration,
}

impl Source {
    pub fn place(&self) -> &Url {
        &self.place
    }
    /// `None` when the server does not offer ranges of a version that they can
    /// be held to.
    pub fn new(
        agent: &ureq::Agent,
        (url, place): (&Url, &Url),
        headers: &HeaderMap,
        size: u64,
        setup: Duration,
    ) -> Option<Self> {
        let ranges = headers.get_all(header::ACCEPT_RANGES).iter().any(|value| {
            value
                .to_str()
                .is_ok_and(|units| units.trim().eq_ignore_ascii_case("bytes"))
        });
        if !ranges || transformed(headers) {
            return None;
        }
        let version = version(headers)?;
        let mut url = url.clone();
        url.set_fragment(None);
        Some(Self {
            agent: agent.clone(),
            url,
            place: place.clone(),
            place_named: named(place),
            link: Mutex::new(place.clone()),
            asked: Mutex::new(None),
            version,
            size,
            setup,
        })
    }

    pub fn size(&self) -> u64 {
        self.size
    }
    pub fn version(&self) -> &Version {
        &self.version
    }

    /// Ask for `range`, and return its body and where that ends.
    fn open(&self, range: &Range<u64>) -> Result<(ureq::Body, u64)> {
        let began = Instant::now();
        let link = lock(&self.link).clone();
        let refused = match self.ask(Some(&link), range) {
            Err(error) if self.url != self.place && expired(&error) => error,
            result => return result.map(|(body, end, _)| (body, end)),
        };
        // One asks for a new link. The others wait for it: theirs expired, too.
        let mut asked = lock(&self.asked);
        let newer = lock(&self.link).clone();
        if newer != link {
            drop(asked);
            return self
                .ask(Some(&newer), range)
                .map(|(body, end, _)| (body, end));
        }
        // Another one may have asked just now, for this one as well.
        let known =
            |(at, answered): (Instant, bool)| at >= began || answered && at.elapsed() < lasting();
        if asked.is_some_and(known) {
            return Err(refused);
        }
        let renewed = self.ask(None, range);
        let answered = !renewed.as_ref().is_err_and(passing);
        *asked = Some((Instant::now(), answered));
        match renewed {
            Ok((body, end, link)) => {
                *lock(&self.link) = link;
                Ok((body, end))
            }
            // It leads elsewhere now, or to another version.
            Err(_) if answered => Err(refused),
            Err(error) => Err(error),
        }
    }

    /// Ask for `range` at `link`, or at the URL for a new link. Also returns
    /// where the response came from.
    fn ask(&self, link: Option<&Url>, range: &Range<u64>) -> Result<(ureq::Body, u64, Url)> {
        let bytes = format!("bytes={}-{}", range.start, range.end - 1);
        let headers = [
            (header::RANGE, HeaderValue::from_str(&bytes)?),
            (header::IF_RANGE, self.version.1.clone()),
        ];
        let mut from = link.unwrap_or(&self.url).clone();
        let (response, _) = request(&self.agent, &mut from, false, &headers)?;
        let end = self.accept(&from, response.status(), response.headers(), range)?;
        // A link does not lead to another one.
        if link.is_some_and(|link| from != *link) {
            return Err(Refusal::Unfit("from another address").into());
        }
        Ok((response.into_body(), end, from))
    }

    /// Where the response from `url` ends, if it holds the start of `range`
    /// in the version that the download began with.
    fn accept(
        &self,
        url: &Url,
        status: StatusCode,
        headers: &HeaderMap,
        range: &Range<u64>,
    ) -> Result<u64, Refusal> {
        if status != StatusCode::PARTIAL_CONTENT {
            // An error page has a version of its own.
            let (name, version) = &self.version;
            let other = headers.get(name).is_some_and(|sent| sent != version);
            return Err(match status {
                StatusCode::OK if other => Refusal::Changed,
                StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE => {
                    Refusal::Busy(status, retry_after(headers).unwrap_or_default())
                }
                _ => Refusal::Status(status),
            });
        }
        let content = headers
            .get(header::CONTENT_RANGE)
            .and_then(|value| content_range(value.to_str().ok()?));
        let Some((start, end, size)) = content else {
            return Err(Refusal::Unfit("without a valid Content-Range"));
        };
        if start != range.start || !(start + 1..=range.end).contains(&end) {
            return Err(Refusal::Unfit("other than the one requested"));
        }
        self.same_version(url, headers, end - start)?;
        if size != self.size {
            return Err(Refusal::Changed);
        }
        Ok(end)
    }

    /// Check that a response from `url` with `length` bytes belongs to the
    /// version that the download began with. The server may have ignored the
    /// condition, and an ETag only tells versions of one resource apart.
    fn same_version(&self, url: &Url, headers: &HeaderMap, length: u64) -> Result<(), Refusal> {
        let (name, version) = &self.version;
        match headers.get(name) {
            Some(sent) if sent == version => {}
            Some(_) => return Err(Refusal::Changed),
            None => return Err(Refusal::Unfit("without its version")),
        }
        if *url != self.place && named(url) != self.place_named {
            return Err(Refusal::Unfit("from another address"));
        }
        if transformed(headers) || content_length(headers).ok().flatten() != Some(length) {
            return Err(Refusal::Unfit("of another length than announced"));
        }
        Ok(())
    }
}

/// Whether the bytes of the file are sent in another form, so that the length
/// that is announced can be another one than theirs.
fn transformed(headers: &HeaderMap) -> bool {
    headers.contains_key(header::TRANSFER_ENCODING)
        || headers.contains_key(header::CONTENT_ENCODING)
}

/// A response that the download cannot use.
#[derive(Debug, PartialEq)]
enum Refusal {
    /// It is of another version than the one that the download began with.
    Changed,
    Status(StatusCode),
    /// The server wants to be left alone for as long as this.
    Busy(StatusCode, Duration),
    /// It holds a part of the file as described here.
    Unfit(&'static str),
}
impl std::error::Error for Refusal {}
impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Changed => f.write_str("HTTP source changed during the download; retry the copy"),
            Self::Status(status) | Self::Busy(status, _) => {
                write!(f, "HTTP source returned {status} for more of the file")
            }
            Self::Unfit(how) => write!(f, "HTTP source returned a part of the file {how}"),
        }
    }
}

/// Whether `error` can mean that a link has expired. Servers say so with
/// different codes.
fn expired(error: &Error) -> bool {
    matches!(error.downcast_ref(), Some(Refusal::Status(status)) if status.is_client_error())
}

/// Whether the same request can have an answer soon.
fn passing(error: &Error) -> bool {
    match error.downcast_ref() {
        None | Some(Refusal::Busy(..)) => true,
        Some(Refusal::Status(status)) => status.is_server_error(),
        Some(_) => false,
    }
}

/// The header that tells versions of the file apart, if there is one that
/// every change shows in.
fn version(headers: &HeaderMap) -> Option<Version> {
    if let Some(tag) = headers.get(header::ETAG) {
        // Beside a weak one, a time would not tell all versions apart either.
        let strong = tag.as_bytes().starts_with(b"\"");
        return strong.then(|| (header::ETAG, tag.clone()));
    }
    let modified = headers.get(header::LAST_MODIFIED)?;
    // A file can change twice within the second that a time names.
    let settled = http_date(headers.get(header::DATE)?)?.checked_sub(http_date(modified)?)?;
    (settled >= 60).then(|| (header::LAST_MODIFIED, modified.clone()))
}

/// How long the server wants to be left alone, which it gives in seconds or as
/// a time.
fn retry_after(headers: &HeaderMap) -> Option<Duration> {
    let value = headers.get(header::RETRY_AFTER)?;
    let seconds = value.to_str().ok()?.trim().parse().ok().or_else(|| {
        let left = http_date(value)?.checked_sub(http_date(headers.get(header::DATE)?)?)?;
        u64::try_from(left).ok()
    })?;
    Some(Duration::from_secs(seconds))
}

/// The start, end and full size in `bytes 0-9/100`.
fn content_range(value: &str) -> Option<(u64, u64, u64)> {
    let (range, size) = value.strip_prefix("bytes ")?.split_once('/')?;
    let (first, last) = range.split_once('-')?;
    let end = last.parse::<u64>().ok()?.checked_add(1)?;
    Some((first.parse().ok()?, end, size.parse().ok()?))
}

pub(super) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// What a connection is reading. Another one can help after it fell silent,
/// and the first one can come to it as well.
#[derive(Debug)]
struct Part {
    /// The next byte to claim, and where the part ends. Another connection
    /// can take the end off.
    next: u64,
    end: u64,
    readers: usize,
    /// When it was asked for, and the bytes claimed since then. Leaving the
    /// wait out would make a short part, which arrives in one burst, look
    /// much faster than a long one can be.
    began: Instant,
    read: u64,
    /// When the last full `RECENT` ended and what had been claimed by then, and
    /// the bytes a second in it.
    recent: (Instant, u64, f64),
    /// When bytes last arrived, or a reader joined.
    heard: Instant,
}
impl Part {
    fn new(range: &Range<u64>, now: Instant) -> Self {
        Self {
            next: range.start,
            end: range.end,
            readers: 1,
            began: now,
            read: 0,
            recent: (now, 0, f64::INFINITY),
            heard: now,
        }
    }
    fn left(&self) -> u64 {
        self.end - self.next
    }
    /// Take it to have brought so many bytes a second until now.
    fn assume(&mut self, pace: f64, now: Instant) {
        if let Some(began) = now.checked_sub(RECENT).filter(|_| pace > 0.0) {
            self.began = began;
            self.read = (pace * RECENT.as_secs_f64()) as u64;
            self.recent = (now, self.read, pace);
        }
    }
    /// Bytes a second, once any have arrived. A connection that has lost its
    /// speed is judged by what it does now.
    fn pace(&self, now: Instant) -> Option<f64> {
        let seconds = (now - self.began).max(EARLY).as_secs_f64();
        let (_, _, recent) = self.recent(now);
        (self.read > 0).then(|| (self.read as f64 / seconds).min(recent))
    }
    fn recent(&self, now: Instant) -> (Instant, u64, f64) {
        let (since, read, _) = self.recent;
        let passed = now - since;
        if passed < RECENT {
            return self.recent;
        }
        let bytes = (self.read - read) as f64;
        (now, self.read, bytes / passed.as_secs_f64())
    }
}

/// What a connection has learned about itself.
#[derive(Clone, Copy, Debug)]
struct Experience {
    /// Bytes a second in its last part, once it had one.
    pace: Option<f64>,
    /// How long its last request waited for an answer, or a new connection if
    /// it needs one.
    wait: Duration,
}

/// The number of connections to begin with is a guess. This compares what the
/// first one brought alone with what all bring together.
#[derive(Debug)]
struct Trial {
    /// Bytes a second.
    alone: f64,
    /// When others joined it, and what was there then.
    joined: (Instant, u64),
    /// When all can be up to speed, when that was, and what was there then.
    from: Instant,
    together: Option<(Instant, u64)>,
}

#[derive(Debug)]
struct Plan {
    /// What nobody has taken, by start.
    free: BTreeMap<u64, u64>,
    /// What is being read.
    parts: BTreeMap<usize, Part>,
    /// The part that the first response is at, or 0.
    first: usize,
    began: Instant,
    /// The bytes a second that parts brought when that was last looked at.
    usual: f64,
    /// The parts there have been.
    taken: usize,
    /// Bytes written.
    done: u64,
    /// Whether the server has sent any range that it was asked for.
    ranged: bool,
    /// Until it is seen whether the connections to begin with pay.
    trial: Option<Trial>,
    /// The speed of all together until then.
    reached: f64,
    /// Others have joined the first connection, so that it is too late to see
    /// how fast it is alone.
    tried: bool,
    /// Two moments before that, and how far the first connection was then. The
    /// speed since the earlier one is about that of the last round trip.
    /// Before, the connection was still far from it.
    marks: [(Instant, u64); 2],
    /// Whether the server has sent something of another version.
    mixed: bool,
    /// Connections that have yet to get their first answer.
    fresh: usize,
    /// Connections, whether they have a part or look for one.
    running: usize,
    limit: usize,
    /// The connections that the server seems to allow, and when it last
    /// allowed fewer than before.
    most: usize,
    lowered: Instant,
    /// Attempts of the only connection left that failed since a byte was last
    /// written, and why the last one failed.
    failures: u32,
    error: Option<Error>,
    /// Do not give up before this, since the server was busy.
    patient: Option<Instant>,
    /// The file could not be written, which no other connection could do either.
    fatal: Option<Error>,
    /// No connection is opened before this.
    resume: Option<Instant>,
    /// The server does not want to be asked for anything before this.
    quiet: Option<Instant>,
    /// How long a new connection takes to be answered.
    setup: Duration,
    /// The download has ended. Nothing may be written any more.
    ended: bool,
}

impl Plan {
    fn new(size: u64, limit: usize, setup: Duration, now: Instant) -> Self {
        Self {
            free: BTreeMap::from([(0, size)]),
            parts: BTreeMap::new(),
            first: 0,
            began: now,
            usual: 0.0,
            taken: 0,
            done: 0,
            ranged: false,
            trial: None,
            reached: 0.0,
            tried: false,
            marks: [(now, 0); 2],
            mixed: false,
            fresh: 0,
            running: 0,
            limit,
            most: MOST,
            lowered: now,
            failures: 0,
            error: None,
            patient: None,
            fatal: None,
            resume: None,
            quiet: None,
            setup,
            ended: false,
        }
    }

    /// Give the response with the whole file, whose bytes `at` have arrived,
    /// the next thing in them that is not there yet: what is free, or else the
    /// rest of what another connection is at. Whichever of the two brings a
    /// byte first is used.
    fn go_on(&mut self, at: &Range<u64>, now: Instant) -> bool {
        let free = (self.free.iter())
            .find(|(_, end)| **end > at.start)
            .map(|(start, end)| (*start.max(&at.start), Some((*start, *end)), 0));
        let part = (self.parts.iter())
            .filter(|(id, part)| **id != self.first && part.left() > 0 && part.next >= at.start)
            .min_by_key(|(_, part)| part.next)
            .map(|(id, part)| (part.next, None, *id));
        let next = free.into_iter().chain(part).min_by_key(|(from, ..)| *from);
        let Some((from, free, id)) = next.filter(|(from, ..)| *from < at.end) else {
            return false;
        };
        let Some((start, end)) = free else {
            self.leave(FIRST);
            self.first = id;
            self.parts.get_mut(&id).expect("just seen").readers += 1;
            return true;
        };
        self.free.remove(&start);
        if start < from {
            self.free.insert(start, from);
        }
        // Another reader stays with the part that it asked for.
        self.leave(FIRST);
        self.first = self.add(&(from..end), now);
        // It has read from the beginning to here, at this speed.
        let part = self.parts.get_mut(&self.first).expect("just added");
        part.assume(
            from as f64 / (now - self.began).as_secs_f64().max(1e-3),
            now,
        );
        true
    }

    fn add(&mut self, range: &Range<u64>, now: Instant) -> usize {
        self.taken += 1;
        self.parts.insert(self.taken, Part::new(range, now));
        self.taken
    }

    fn id(&self, id: usize) -> usize {
        if id == FIRST {
            self.first
        } else {
            id
        }
    }

    /// Whether others may join the first connection. Near the server they would
    /// do that before it is seen how fast that one is.
    fn ready(&self, now: Instant) -> bool {
        let seen = |part: &Part| part.read > RECORD;
        self.tried
            || self.setup >= LOOK
            || now - self.began >= LOOK
            || self.parts.get(&self.first).is_none_or(seen)
    }

    /// A further connection got an answer, and shares the link from now on.
    fn joined(&mut self, now: Instant) {
        if std::mem::replace(&mut self.tried, true) {
            return;
        }
        let first = self.parts.get(&self.first);
        let (since, from) = self.marks[0];
        // Without that there is nothing to compare with.
        if let Some(part) = first.filter(|part| part.next > from.max(RECORD)) {
            let seconds = (now - since).as_secs_f64().max(1e-3);
            self.trial = Some(Trial {
                alone: (part.next - from) as f64 / seconds,
                joined: (now, self.done),
                from: now + self.setup,
                together: None,
            });
        }
    }

    /// See whether the connections to begin with have made the download
    /// faster. On a slow link that the first one seems to fill, the others end
    /// before they take much. If it turns out to be slower, `Tuner` starts them
    /// again. Returns when to look next.
    fn compare(&mut self, now: Instant) -> Option<Instant> {
        let trial = self.trial.as_mut()?;
        let (joined, start) = trial.joined;
        if trial.together.is_none() && self.fresh > 0 && now - joined < PATIENT {
            // Some servers take long to answer.
            trial.from = now + self.setup;
        }
        if now < trial.from {
            return Some(trial.from);
        }
        let (since, before) = *trial.together.get_or_insert((now, self.done));
        let (passed, bytes) = (now - since, self.done - before);
        // Between two requests, a connection brings nothing for a round trip.
        let least = TRIED.max(self.setup);
        if passed < least || bytes < TRIAL {
            return Some((since + least).max(now + TRIED / 10));
        }
        let together = bytes as f64 / passed.as_secs_f64();
        // The first one was not yet up to speed. Where it could fill the link,
        // all together were 1 to 4 times faster, and mostly less than 2.5.
        // Where each connection was limited, 8 to 16 were 5 to 20 times faster.
        let pays = (self.limit as f64 * 0.8).min(4.0);
        if together < SLOW.min(trial.alone * pays) {
            self.limit = 1;
        }
        // What waited for something lost to come again can make the last moments
        // look faster than the link is.
        self.reached = (self.done - start) as f64 / (now - joined).as_secs_f64();
        self.trial = None;
        None
    }

    /// Give a connection a piece of what is free or of what the first one has
    /// ahead of it, or else something that another one is at. `None` when
    /// others will be done with all of it sooner.
    fn take(&mut self, known: Experience, now: Instant) -> Option<(usize, Range<u64>)> {
        let ahead = self.parts.get(&self.first).map_or(0, Part::left);
        let free: u64 = self.free.iter().map(|(start, end)| end - start).sum();
        // One that waits for its first byte will be about as fast as this one.
        let ours = known.pace.unwrap_or(0.0);
        let others = |part: &Part| part.pace(now).unwrap_or(ours);
        let together = ours + self.parts.values().map(others).sum::<f64>();
        let rest = (free + ahead) as f64 / together.max(1.0);
        // The wait for an answer should be a small part of the time. Pieces
        // get shorter towards the end, so that all are done together.
        let time = (known.wait.as_secs_f64() * 16.0).max(2.0).min(rest / 1.6);
        // A new connection also takes a few round trips to get up to speed.
        let needed = known.wait * if known.pace.is_some() { 1 } else { 3 };
        let worth = time > needed.as_secs_f64();
        // While it is not seen whether this connection should go on, it soon
        // has done what it takes.
        let (time, least) = match self.trial {
            Some(_) => (time.min((known.wait.as_secs_f64() * 4.0).max(0.5)), TRIAL),
            None => (time, 0),
        };
        let piece = known.pace.map_or(TRIAL, |pace| (pace * time) as u64);
        let piece = piece.max(least);
        // The number may fall to one soon. That one would have to read all the
        // way to what a connection without an answer has asked for.
        let unanswered = match self.trial {
            Some(_) if self.free.is_empty() => self.join(known, now),
            _ => None,
        };
        let range = if let Some((start, end)) = self.free.pop_last() {
            let from = end.saturating_sub(piece.max(LEAST)).max(start);
            // Leave nothing behind that is not worth a request.
            let from = if from - start < LEAST { start } else { from };
            if from > start {
                self.free.insert(start, from);
            }
            from..end
        } else if let Some(joined) = unanswered {
            return Some(joined);
        } else if worth && piece >= TRIAL && ahead > 2 * piece {
            let first = self.parts.get_mut(&self.first)?;
            first.end -= piece;
            first.end..first.end + piece
        } else if let Some(joined) = self.join(known, now) {
            return Some(joined);
        } else if self.trial.is_some() {
            // Half of something could be far too much.
            return None;
        } else {
            self.split(known, now)?
        };
        Some((self.add(&range, now), range))
    }

    /// How long a part that is well under way can be silent.
    fn silence(&self, known: Experience) -> Duration {
        STALLED.max(known.wait * 4).max(self.setup * 2)
    }

    /// Read a part that has been silent for long as well. Whichever response
    /// comes first is used, so neither has to be given up for the other.
    fn join(&mut self, known: Experience, now: Instant) -> Option<(usize, Range<u64>)> {
        let silence = self.silence(known);
        // The first connection did not ask for it, and may still be far back.
        let first = self.first;
        let asked = |id: usize, part: &Part| part.readers - usize::from(id == first);
        let (id, part) = (self.parts.iter_mut())
            .filter(|(id, part)| part.left() > 0 && asked(**id, part) <= 1)
            .filter(|(_, part)| now - part.heard >= silence)
            .max_by_key(|(_, part)| part.left())?;
        part.readers += 1;
        part.heard = now;
        Some((*id, part.next..part.end))
    }

    /// Take the end off the part that would take longest, if that saves more
    /// time than its request takes to be answered.
    fn split(&mut self, known: Experience, now: Instant) -> Option<Range<u64>> {
        let paces = self.parts.values().filter_map(|part| part.pace(now));
        let (count, sum) = paces.fold((0.0, 0.0), |(count, sum), pace| (count + 1.0, sum + pace));
        if count > 0.0 {
            self.usual = sum / count;
        }
        let ours = known.pace.unwrap_or(self.usual).max(1.0);
        let expected = known.pace.map(|pace| pace.max(self.usual));
        let wait = known.wait.as_secs_f64();
        let silence = self.silence(known);
        let (first, young) = (self.first, YOUNG.max(self.setup * 2));
        // The first connection is up to speed in each part.
        let judged = |id: usize, part: &Part| id == first || now - part.began >= young;
        // One that still waits for its first byte will be about as fast as
        // others. A connection that has not had a part cannot tell.
        let (part, theirs) = (self.parts.iter_mut())
            .filter(|(_, part)| part.left() > 0 && now - part.heard < silence)
            .filter(|(id, part)| part.left() > SHRED || judged(**id, part))
            .map(|(_, part)| part)
            .filter_map(|part| Some((part.pace(now).or(expected)?.max(1.0), part)))
            .map(|(pace, part)| (part, pace))
            .max_by(|(a, pace), (b, other)| {
                (a.left() as f64 / pace).total_cmp(&(b.left() as f64 / other))
            })?;
        let alone = part.left() as f64 / theirs;
        // Both would finish at the same time.
        let shared = wait + (alone - wait) * theirs / (theirs + ours);
        if alone - shared <= wait.max(0.1) {
            return None;
        }
        let end = part.end;
        // It keeps something, or the same bytes could go from one to the next.
        let kept = ((shared * theirs) as u64).max(LEAST / 64);
        part.end = part.next + kept.min(part.left());
        (part.end < end).then_some(part.end..end)
    }

    /// What to write of the `bytes` that have arrived for part `id`, and
    /// whether there is more to read. A response that holds the `whole` file
    /// goes on into whatever is missing.
    fn arrived(
        &mut self,
        id: usize,
        bytes: Range<u64>,
        whole: bool,
        now: Instant,
    ) -> (Vec<Range<u64>>, bool) {
        let step = (self.setup / 4).max(LOOK);
        if whole && !self.tried && now - self.marks[1].0 >= step {
            self.marks = [self.marks[1], (now, bytes.end)];
        }
        let (mut wanted, mut at) = (Vec::new(), bytes.start);
        loop {
            let claimed = self.claim(id, at, bytes.end - at, whole, now);
            at = claimed.end;
            if !claimed.is_empty() {
                wanted.push(claimed);
            }
            let part = self.parts.get(&self.id(id)).filter(|part| part.left() > 0);
            if self.ended {
                return (wanted, false);
            }
            if whole {
                // The first response goes on to the end, whoever has what is
                // on the way. It is up to speed, and nothing has to be asked
                // for again if the server stops sending ranges.
                if part.is_none() && !self.go_on(&(at..bytes.end), now) {
                    return (wanted, true);
                }
            } else {
                // Of two that read a part, the one behind gives up.
                let behind = part.is_some_and(|part| part.readers > 1 && wanted.is_empty());
                if part.is_none() || behind {
                    return (wanted, false);
                }
            }
            // The bytes can reach beyond the end of a part into the next one.
            if self.parts[&self.id(id)].next >= bytes.end {
                return (wanted, true);
            }
        }
    }

    /// Claim what may be written of the `length` bytes that have arrived at
    /// `at` for part `id`. Nothing is claimed twice.
    fn claim(&mut self, id: usize, at: u64, length: u64, whole: bool, now: Instant) -> Range<u64> {
        let none = at..at;
        let id = self.id(id);
        let Some(part) = self.parts.get_mut(&id).filter(|_| !self.ended) else {
            return none;
        };
        let claimed = part.next.max(at)..part.end.min(at + length);
        if claimed.is_empty() || claimed.start != part.next {
            return none;
        }
        part.heard = now;
        part.next = claimed.end;
        part.read += claimed.end - claimed.start;
        part.recent = part.recent(now);
        self.ranged |= !whole;
        claimed
    }

    /// A connection no longer reads part `id`. What nobody reads is free.
    fn leave(&mut self, id: usize) {
        let part = self.id(id);
        if id == FIRST {
            // Whoever still reads it did not ask for the whole file.
            self.first = 0;
        }
        let id = part;
        let Some(part) = self.parts.get_mut(&id) else {
            return;
        };
        part.readers -= 1;
        if part.readers == 0 {
            let part = self.parts.remove(&id).expect("just seen");
            if part.left() > 0 {
                self.release(part.next, part.end);
            }
        }
    }

    /// Join `start..end` with what is free.
    fn release(&mut self, mut start: u64, mut end: u64) {
        if let Some(after) = self.free.remove(&end) {
            end = after;
        }
        if let Some((&before, _)) = self.free.range(..start).next_back() {
            if self.free[&before] == start {
                start = before;
            }
        }
        self.free.insert(start, end);
    }

    /// A connection ended with `error`. `delivered` says whether its last
    /// request brought anything.
    fn failed(&mut self, error: Error, delivered: bool, now: Instant) {
        self.running -= 1;
        if let Some(Refusal::Busy(_, asked)) = error.downcast_ref() {
            let wait = (*asked).min(LONGEST);
            self.quiet = self.quiet.max(Some(now + wait));
            if self.running == 0 {
                self.patient.get_or_insert(now + PATIENCE + wait * 2);
            }
        }
        if !delivered {
            // The server may allow only so many connections. If it is several
            // machines that have different versions, only one connection is
            // sure to get all of the same.
            self.mixed |= error.downcast_ref() == Some(&Refusal::Changed);
            let most = if self.mixed { 1 } else { self.running.max(1) };
            self.most = self.most.min(most);
            self.limit = self.limit.min(self.most);
            self.lowered = now;
        }
        if self.running == 0 {
            self.failures += 1;
            if self.failures > 1 {
                let backoff = Duration::from_millis(250) * (1 << (self.failures - 2).min(4));
                self.resume = Some(now + backoff);
            }
        }
        self.error = Some(error);
    }

    /// What held connections back may have passed, as when the network was
    /// down for a moment.
    fn recover(&mut self, now: Instant) {
        if self.ranged && !self.mixed && now - self.lowered >= HOLD {
            self.most = (self.most * 2).min(MOST);
            self.lowered = now;
        }
    }

    /// Whether no attempt is left. A server that is busy gets time instead of
    /// a number of attempts.
    fn given_up(&self, now: Instant) -> bool {
        let busy = matches!(
            self.error.as_ref().and_then(|error| error.downcast_ref()),
            Some(Refusal::Busy(..))
        );
        let last = match self.patient.filter(|_| busy) {
            Some(until) => now >= until,
            None => self.failures >= ATTEMPTS,
        };
        self.running == 0 && last && !self.quiet(now)
    }

    /// Whether the server wants to be left alone for now. Responses that have
    /// begun go on.
    fn quiet(&self, now: Instant) -> bool {
        self.quiet.is_some_and(|until| now < until)
    }

    /// The connections that may run. When one has brought nothing for long,
    /// another one can help, also where one is enough otherwise.
    fn allowed(&self, now: Instant) -> usize {
        let silence = SILENT.max(self.setup * 4);
        let silent = |part: &Part| part.left() > 0 && now - part.heard >= silence;
        // Not while the server has yet to send a range.
        let more = self.limit < self.most && (self.ranged || self.limit == 1);
        let help = more && self.parts.values().any(silent);
        self.limit + usize::from(help)
    }

    /// Whether a further connection would find something to do.
    fn wanted(&self, now: Instant) -> bool {
        let resumed = self.resume.is_none_or(|resume| now >= resume);
        self.running < self.allowed(now) && resumed && !self.quiet(now) && self.ready(now)
    }
}

/// The file to write, for as long as the download lasts. The threads have no
/// descriptor of their own: some filesystems report an earlier write error
/// only when one is closed, and only once.
struct Stage(RwLock<Option<RawFd>>);
impl Stage {
    fn write(&self, bytes: &[u8], at: u64) -> std::io::Result<()> {
        let open = self.0.read().unwrap_or_else(|e| e.into_inner());
        let Some(fd) = *open else {
            return Err(std::io::Error::other("the download has ended"));
        };
        // SAFETY: `End` waits for this lock before `download` returns, and the
        // file stays open until then. It is not closed here.
        let file = ManuallyDrop::new(unsafe { File::from_raw_fd(fd) });
        file.write_all_at(bytes, at)
    }
    /// Wait for writes under way, and allow no more.
    fn end(&self) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

struct Download {
    source: Source,
    limit: Option<Arc<super::BandwidthLimit>>,
    stage: Stage,
    plan: Mutex<Plan>,
    written: Arc<Mutex<Written>>,
    /// The download ended, or a connection did.
    changed: Condvar,
    /// There may be something to take.
    work: Condvar,
}

/// Write what is not `written` of the file to `file`. If nothing is, that can
/// begin with `body`, which holds all of it. Returns why not all of it could be
/// had, or `None` once it is written.
pub(super) fn download(
    source: Source,
    body: Option<ureq::Body>,
    file: &File,
    written: &Arc<Mutex<Written>>,
    transfer: &super::Transfer<'_>,
) -> Result<Option<Error>> {
    let size = source.size;
    if size == 0 {
        return Ok(None);
    }
    let now = Instant::now();
    let before = lock(written).bytes();
    let mut tuner = Tuner::new(size - before, source.setup, now);
    let mut plan = Plan::new(size, tuner.limit(), source.setup, now);
    if body.is_some() {
        plan.running = 1;
        plan.go_on(&(0..1), now);
    } else {
        (plan.free, plan.done) = (lock(written).missing(size), before);
    }
    let shared = Arc::new(Download {
        source,
        limit: transfer.limit.clone(),
        stage: Stage(RwLock::new(Some(file.as_raw_fd()))),
        plan: Mutex::new(plan),
        written: written.clone(),
        changed: Condvar::new(),
        work: Condvar::new(),
    });
    // Connections that wait for the network end with the process. They write
    // nothing once this returns.
    let _end = End(shared.clone());
    if body.is_some() {
        spawn(&shared, body)?;
    }
    let mut plan = lock(&shared.plan);
    let mut shown = plan.limit;
    loop {
        // Only writes of new ranges advance this count, even when two
        // connections race to finish a stalled part.
        transfer
            .progress
            .bytes_done
            .store(plan.done - before, super::Relaxed);
        super::check_cancelled(&transfer.cancelled)?;
        if plan.done == size {
            return Ok(None);
        }
        if let Some(error) = plan.fatal.take() {
            return Err(error);
        }
        let now = Instant::now();
        if plan.given_up(now) {
            // Without an error the file would count as complete.
            let error = plan.error.take();
            return Ok(Some(error.expect("a failure has a reason")));
        }
        plan.recover(now);
        let next = plan.compare(now).map(|next| next - now);
        let mut pause = POLL.min(next.unwrap_or(POLL));
        // Do not ask for even more while the server has yet to send a range.
        if plan.running > 0 && plan.trial.is_none() && (plan.ranged || plan.limit == 1) {
            tuner.lower(plan.limit, plan.reached, now);
            let leave = plan.running > plan.limit;
            if !leave && plan.fresh == 0 || !tuner.wait(leave, now) {
                plan.limit = tuner.observe(plan.done - before, plan.most, now);
                pause = pause.min(tuner.pause(now));
            }
        }
        if plan.limit != shown && crate::output::debug() {
            crate::output::diagnostic!("HTTP connections: {shown} → {}", plan.limit);
        }
        shown = plan.limit;
        if !plan.ready(now) {
            pause = pause.min(Duration::from_millis(1));
        }
        while plan.wanted(now) {
            plan.running += 1;
            plan.fresh += 1;
            if let Err(error) = spawn(&shared, None) {
                // The others can do without it.
                plan.fresh -= 1;
                plan.failed(error, false, now);
                break;
            }
        }
        plan = shared
            .changed
            .wait_timeout(plan, pause)
            .unwrap_or_else(|e| e.into_inner())
            .0;
    }
}

/// How a response was read.
struct Read {
    /// The bytes that were of use.
    used: u64,
    /// Whether the connection can serve another request.
    reusable: bool,
}
impl Read {
    /// Bytes a second since the request, if any were of use.
    fn pace(&self, asked: Instant) -> Option<f64> {
        let seconds = asked.elapsed().as_secs_f64().max(1e-3);
        (self.used > 0).then(|| self.used as f64 / seconds)
    }
}

struct End(Arc<Download>);
impl Drop for End {
    fn drop(&mut self) {
        lock(&self.0.plan).ended = true;
        self.0.stage.end();
        self.0.work.notify_all();
    }
}

fn spawn(shared: &Arc<Download>, first: Option<ureq::Body>) -> Result<()> {
    let shared = shared.clone();
    std::thread::Builder::new()
        .name("http-download".into())
        .spawn(move || shared.run(first))
        .context("start a download thread")?;
    Ok(())
}

impl Download {
    fn run(&self, first: Option<ureq::Body>) {
        let mut reading = None;
        let mut delivered = false;
        let mut fresh = first.is_none();
        let result = self.connection(first, &mut reading, &mut delivered, &mut fresh);
        let mut plan = lock(&self.plan);
        plan.fresh -= usize::from(fresh);
        if let Some(id) = reading {
            plan.leave(id);
        }
        if let Err(error) = result {
            plan.failed(error, delivered, Instant::now());
        }
        drop(plan);
        self.work.notify_all();
        self.changed.notify_one();
    }

    /// Read the `first` response, if this is its connection, and then one part
    /// after another. `reading` is the part that it has, `delivered` whether
    /// the last request brought anything, and `fresh` whether none was answered.
    fn connection(
        &self,
        first: Option<ureq::Body>,
        reading: &mut Option<usize>,
        delivered: &mut bool,
        fresh: &mut bool,
    ) -> Result<()> {
        let mut buffer = vec![0; CHUNK];
        let mut known = Experience {
            pace: None,
            wait: self.source.setup,
        };
        if let Some(body) = first {
            *reading = Some(FIRST);
            let (began, all) = (Instant::now(), 0..self.source.size);
            let read = self.read(FIRST, body, all, true, &mut buffer, delivered)?;
            known.pace = read.pace(began);
            self.leave(reading);
        }
        let mut reused = false;
        while let Some((id, range)) = self.next(known) {
            *reading = Some(id);
            let asked = Instant::now();
            let opened = self.source.open(&range);
            // The server may have closed an idle connection just before. That
            // says nothing about how many it allows.
            *delivered = reused && !opened.as_ref().is_err_and(|error| error.is::<Refusal>());
            let (body, end) = opened?;
            let mut plan = lock(&self.plan);
            plan.fresh -= usize::from(std::mem::take(fresh));
            plan.joined(Instant::now());
            drop(plan);
            self.changed.notify_one();
            *delivered = false;
            let waited = asked.elapsed();
            let answer = range.start..end;
            let read = self.read(id, body, answer, false, &mut buffer, delivered)?;
            reused = read.reusable;
            known = Experience {
                pace: read.pace(asked).or(known.pace),
                // One that was cut off has to be set up anew.
                wait: match read.reusable {
                    true => waited,
                    false => waited.max(self.source.setup),
                },
            };
            self.leave(reading);
        }
        Ok(())
    }

    /// Wait for something to read, or `None` when this connection should end.
    /// It then no longer counts as running.
    fn next(&self, known: Experience) -> Option<(usize, Range<u64>)> {
        let mut plan = lock(&self.plan);
        loop {
            if plan.ended
                || plan.running > plan.allowed(Instant::now())
                || plan.done == self.source.size
            {
                plan.running -= 1;
                return None;
            }
            let now = Instant::now();
            if !plan.quiet(now) {
                if let Some(taken) = plan.take(known, now) {
                    return Some(taken);
                }
            }
            plan = self
                .work
                .wait_timeout(plan, POLL)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    /// Give up a part. What the response did not cover is free again.
    fn leave(&self, reading: &mut Option<usize>) {
        if let Some(id) = reading.take() {
            lock(&self.plan).leave(id);
            self.work.notify_all();
        }
    }

    /// Read a response that holds `range` of the file, as long as something
    /// of part `id` is to be read there. One that holds the `whole` file goes
    /// on from part to part.
    fn read(
        &self,
        id: usize,
        body: ureq::Body,
        range: Range<u64>,
        whole: bool,
        buffer: &mut [u8],
        delivered: &mut bool,
    ) -> Result<Read> {
        use std::io::ErrorKind::Interrupted;
        let Range { start: mut at, end } = range;
        let mut used = 0;
        let flush = if whole { FLUSH } else { POLL };
        let mut body = body.into_reader();
        // Even with every connection reading at once, keep the total waiting
        // for its turn under one burst. Charge the body before discarding
        // overlaps, so retries and competing responses share the cap too.
        let chunk = self.limit.as_ref().map_or(buffer.len(), |limit| {
            (limit.burst_bytes() / MOST as u64).clamp(1, buffer.len() as u64) as usize
        });
        while at < end {
            let mut filled = 0;
            let waiting = Instant::now();
            // The first bytes of all are told apart from those that show how
            // fast the first connection is.
            let most = if whole && at == 0 {
                RECORD
            } else {
                buffer.len() as u64
            };
            let room = (end - at).min(most) as usize;
            let result = loop {
                // Others judge a slow connection by what it has claimed.
                if filled == room || (filled > 0 && waiting.elapsed() >= flush) {
                    break Ok(());
                }
                match body.read(&mut buffer[filled..room.min(filled + chunk)]) {
                    Ok(0) => {
                        break Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "the connection closed early",
                        ));
                    }
                    Ok(read) => {
                        if let Some(limit) = &self.limit {
                            limit.wait(read as u64);
                        }
                        filled += read;
                    }
                    Err(error) if error.kind() == Interrupted => {}
                    Err(error) => break Err(error),
                }
            };
            let mut more = true;
            if filled > 0 {
                let arrived = at..at + filled as u64;
                let wanted;
                (wanted, more) = lock(&self.plan).arrived(id, arrived, whole, Instant::now());
                for range in wanted {
                    let bytes = (range.start - at) as usize..(range.end - at) as usize;
                    self.write(&buffer[bytes], range.start)?;
                    used += range.end - range.start;
                }
                at += filled as u64;
                *delivered = true;
            }
            result.map_err(|error| super::request_error(error.into()))?;
            if !more {
                break;
            }
        }
        Ok(Read {
            used,
            // The connection is free once it was seen that nothing follows.
            reusable: at == end && matches!(body.read(&mut [0; 1]), Ok(0)),
        })
    }

    fn write(&self, bytes: &[u8], at: u64) -> Result<()> {
        let written = self.stage.write(bytes, at);
        let mut plan = lock(&self.plan);
        if let Err(error) = written {
            plan.fatal = Some(Error::new(error).context("write download stage"));
            bail!("the file could not be written");
        }
        lock(&self.written).add(at..at + bytes.len() as u64);
        plan.done += bytes.len() as u64;
        plan.failures = 0;
        plan.resume = None;
        plan.patient = None;
        if plan.done == self.source.size {
            self.changed.notify_one();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
