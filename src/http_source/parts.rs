//! Download one HTTP resource over several connections.
//!
//! The first connection asks for the whole file, as any client would, and
//! reads from the front. The others ask for ranges from the back, so that the
//! first can go on through everything before them. A server that refuses
//! ranges therefore costs nothing but the refused requests.
//!
//! - The first connection is well under way when the others begin, and data
//!   on its way is lost when it closes. So it has everything ahead of it until
//!   another takes a piece of that. How large a piece depends on how fast
//!   that one has been, and it takes none that the first would finish sooner.
//! - Once nothing else is left, an idle connection takes over part of what
//!   the slowest one still has to read, or all of it if that one has stalled.
//! - `Tuner` chooses the number of connections from the speed they reach.
//! - A connection that breaks gives back what it had not read. One that is
//!   refused also lowers the number of connections for good.
//! - Until a range has arrived, the first connection stays ready to read all
//!   of the file. If the server stops sending ranges later, the last
//!   connection asks for the whole file again.
//!
//! Every range names the version of the file that the first response had, and
//! its response has to confirm it, so two versions never mix.
use super::{content_length, last_modified, request, validator};
use anyhow::{bail, ensure, Context, Error, Result};
use http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use std::{
    collections::BTreeMap,
    fs::File,
    io::Read,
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

/// The connection that asks for the whole file.
const FIRST: usize = 0;
/// The one that takes its place after that.
const AFTER_FIRST: usize = 1;
/// Connections to one server at most.
pub(super) const MOST: usize = 32;
/// What a new connection asks for, before its speed is known.
const LEAST: u64 = 1 << 20;
/// Reads are written once they fill this much.
const CHUNK: usize = 256 * 1024;
/// Attempts in a row without a byte arriving before the download fails.
const ATTEMPTS: u32 = 5;
/// How often to look for a signal.
const POLL: Duration = Duration::from_millis(100);
/// How long a connection has to be silent to count as stalled, at least.
const STALLED: Duration = Duration::from_millis(500);

/// What every range has to belong to.
pub(super) struct Source {
    agent: ureq::Agent,
    named: Url,
    /// Where `named` led.
    place: Url,
    /// The same with a current signature, as those can expire.
    resolved: Mutex<Url>,
    version: (HeaderName, HeaderValue),
    size: u64,
    /// How long the first connection took to be answered.
    setup: Duration,
}

impl Source {
    /// `None` when the server does not offer ranges of a version that they can
    /// be held to.
    pub fn new(
        agent: &ureq::Agent,
        named: &Url,
        resolved: &Url,
        headers: &HeaderMap,
        size: u64,
        setup: Duration,
    ) -> Option<Self> {
        let ranges = headers.get_all(header::ACCEPT_RANGES).iter().any(|value| {
            value
                .to_str()
                .is_ok_and(|units| units.trim().eq_ignore_ascii_case("bytes"))
        });
        if !ranges || headers.contains_key(header::CONTENT_ENCODING) {
            return None;
        }
        let (condition, value) = validator(headers)?;
        let name = if condition == header::IF_MATCH {
            header::ETAG
        } else if headers.contains_key(header::ETAG) {
            // A weak one says that a time would not tell all versions apart.
            return None;
        } else {
            // A file can change twice within the second that a time names.
            let settled = date(headers)?.checked_sub(last_modified(headers)?)?;
            if settled < 60 {
                return None;
            }
            header::LAST_MODIFIED
        };
        Some(Self {
            agent: agent.clone(),
            named: named.clone(),
            place: resolved.clone(),
            resolved: Mutex::new(resolved.clone()),
            version: (name, value),
            size,
            setup,
        })
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    /// Ask for `range`, and return its body and where that ends.
    fn open(&self, range: &Range<u64>) -> Result<(ureq::Body, u64)> {
        let mut url = lock(&self.resolved).clone();
        let first = self.ask(&mut url, range);
        let expired = |error: &Error| {
            matches!(error.downcast_ref(), Some(Refusal::Status(status))
                if status.is_client_error() && *status != StatusCode::TOO_MANY_REQUESTS)
        };
        if url == self.named || !first.as_ref().is_err_and(expired) {
            return first;
        }
        let mut url = self.named.clone();
        let again = self.ask(&mut url, range)?;
        *lock(&self.resolved) = url;
        Ok(again)
    }

    fn ask(&self, url: &mut Url, range: &Range<u64>) -> Result<(ureq::Body, u64)> {
        let bytes = format!("bytes={}-{}", range.start, range.end - 1);
        let headers = [
            (header::RANGE, HeaderValue::from_str(&bytes)?),
            (header::IF_RANGE, self.version.1.clone()),
        ];
        let (response, _) = request(&self.agent, url, false, &headers)?;
        let end = self.accept(url, response.status(), response.headers(), range)?;
        Ok((response.into_body(), end))
    }

    /// Ask for the whole file again.
    fn open_whole(&self) -> Result<ureq::Body> {
        let mut url = self.named.clone();
        let (response, _) = request(&self.agent, &mut url, false, &[])?;
        let status = response.status();
        ensure!(status == StatusCode::OK, Refusal::Status(status));
        self.same_version(&url, response.headers(), self.size)?;
        Ok(response.into_body())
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
            let (name, version) = &self.version;
            let changed = headers.get(name).is_some_and(|sent| sent != version);
            return Err(match changed {
                true => Refusal::Changed,
                false => Refusal::Status(status),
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
        // Only the signature in the query of an address may be another one.
        let place = |url: &Url| {
            let (host, port) = (
                url.host_str().map(str::to_owned),
                url.port_or_known_default(),
            );
            (url.scheme().to_owned(), host, port, url.path().to_owned())
        };
        if place(url) != place(&self.place) {
            return Err(Refusal::Unfit("from another address"));
        }
        let framed = headers.contains_key(header::TRANSFER_ENCODING);
        let encoded = headers.contains_key(header::CONTENT_ENCODING);
        if framed || encoded || content_length(headers).ok().flatten() != Some(length) {
            return Err(Refusal::Unfit("of another length than announced"));
        }
        Ok(())
    }
}

/// A response that the download cannot use.
#[derive(Debug, PartialEq)]
enum Refusal {
    /// It is of another version than the one that the download began with.
    Changed,
    Status(StatusCode),
    /// It holds a part of the file as described here.
    Unfit(&'static str),
}
impl std::error::Error for Refusal {}
impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Changed => f.write_str("HTTP source changed during the download; retry the copy"),
            Self::Status(status) => write!(f, "HTTP source returned {status} for more of the file"),
            Self::Unfit(how) => write!(f, "HTTP source returned a part of the file {how}"),
        }
    }
}

fn date(headers: &HeaderMap) -> Option<i64> {
    super::http_date(headers.get(header::DATE)?)
}

/// The start, end and full size in `bytes 0-9/100`.
fn content_range(value: &str) -> Option<(u64, u64, u64)> {
    let (range, size) = value.strip_prefix("bytes ")?.split_once('/')?;
    let (first, last) = range.split_once('-')?;
    let end = last.parse::<u64>().ok()?.checked_add(1)?;
    Some((first.parse().ok()?, end, size.parse().ok()?))
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// What one connection is reading.
#[derive(Debug)]
struct Part {
    /// The next byte to claim, and where the part ends. Another connection
    /// can take over the end.
    next: u64,
    end: u64,
    began: Instant,
    /// Bytes claimed since then.
    read: u64,
    /// When bytes last arrived.
    heard: Instant,
}
impl Part {
    fn new(range: &Range<u64>, now: Instant) -> Self {
        Self {
            next: range.start,
            end: range.end,
            began: now,
            read: 0,
            heard: now,
        }
    }
    fn left(&self) -> u64 {
        self.end - self.next
    }
    /// Bytes a second, once any have arrived.
    fn pace(&self, now: Instant) -> Option<f64> {
        let seconds = (now - self.began).as_secs_f64().max(1e-3);
        (self.read > 0).then(|| self.read as f64 / seconds)
    }
}

/// What a connection has learned about itself.
#[derive(Clone, Copy, Debug)]
struct Experience {
    /// Bytes a second in its last part, once it had one.
    pace: Option<f64>,
    /// How long its last request took to be answered.
    wait: Duration,
}

#[derive(Debug)]
struct Plan {
    /// What nobody has taken, by start.
    free: BTreeMap<u64, u64>,
    /// What each connection is reading.
    parts: BTreeMap<usize, Part>,
    /// Bytes written.
    done: u64,
    /// Whether the server has sent any range that it was asked for.
    ranged: bool,
    /// Connections, whether they have a part or look for one.
    running: usize,
    limit: usize,
    most: usize,
    /// Attempts of the only connection left that failed since a byte was last
    /// written, and why the last one failed.
    failures: u32,
    error: Option<Error>,
    /// The file could not be written, which no other connection could do either.
    fatal: Option<Error>,
    /// No connection is opened before this.
    resume: Option<Instant>,
    /// How long a new connection takes to be answered.
    setup: Duration,
    /// The download has ended. Nothing may be written any more.
    ended: bool,
}

impl Plan {
    fn new(size: u64, limit: usize, setup: Duration) -> Self {
        Self {
            free: BTreeMap::from([(0, size)]),
            parts: BTreeMap::new(),
            done: 0,
            ranged: false,
            running: 0,
            limit,
            most: MOST,
            failures: 0,
            error: None,
            fatal: None,
            resume: None,
            setup,
            ended: false,
        }
    }

    /// Give the first connection, which has read as far as `at`, what is free
    /// from there on. Beyond a gap it would have to read what others have,
    /// which only pays when the server lets nobody else read.
    fn go_on(&mut self, at: u64, now: Instant) -> bool {
        if !self.ranged {
            // The server may still refuse everything that was asked of it, and
            // then only this response holds the rest.
            let taken = (self.parts.iter_mut())
                .filter(|(id, _)| **id != FIRST)
                .map(|(_, part)| (part.next, std::mem::replace(&mut part.end, part.next)))
                .filter(|(start, end)| start < end);
            for (start, end) in taken.collect::<Vec<_>>() {
                self.release(start, end);
            }
        }
        let Some((&start, &end)) = self.free.range(at..).next() else {
            return false;
        };
        if start != at && self.most > 1 {
            return false;
        }
        self.free.remove(&start);
        self.parts.insert(FIRST, Part::new(&(start..end), now));
        true
    }

    /// Give connection `id` a piece of what is free or of what the first
    /// connection has ahead of it, or else of what another one has left.
    /// `None` when others will be done with all of it sooner.
    fn take(&mut self, id: usize, known: Experience, now: Instant) -> Option<Range<u64>> {
        let ahead = self.parts.get(&FIRST).map_or(0, Part::left);
        let free: u64 = self.free.iter().map(|(start, end)| end - start).sum();
        // One that waits for its first byte will be about as fast as this one.
        let ours = known.pace.unwrap_or(0.0);
        let others = |part: &Part| part.pace(now).unwrap_or(ours);
        let together = ours + self.parts.values().map(others).sum::<f64>();
        let rest = (free + ahead) as f64 / together.max(1.0);
        // The wait for an answer should be a small part of the time. Pieces
        // get shorter towards the end, so that all are done together.
        let time = (known.wait.as_secs_f64() * 16.0).max(2.0).min(rest / 2.0);
        // A new connection also takes a few round trips to get up to speed.
        let needed = known.wait * if known.pace.is_some() { 1 } else { 3 };
        let worth = time > needed.as_secs_f64();
        let piece = known.pace.map_or(LEAST, |pace| (pace * time) as u64);
        let taken = if let Some((start, end)) = self.free.pop_last() {
            let from = end.saturating_sub(piece.max(LEAST)).max(start);
            // Leave nothing behind that is not worth a request.
            let from = if from - start < LEAST { start } else { from };
            if from > start {
                self.free.insert(start, from);
            }
            from..end
        } else if worth && piece >= LEAST / 4 && ahead > 2 * piece {
            let first = self.parts.get_mut(&FIRST)?;
            first.end -= piece;
            first.end..first.end + piece
        } else {
            self.take_over(known, now)?
        };
        self.parts.insert(id, Part::new(&taken, now));
        Some(taken)
    }

    /// The end of the part that would take longest, if that saves more time
    /// than its request takes to be answered.
    fn take_over(&mut self, known: Experience, now: Instant) -> Option<Range<u64>> {
        // Only a stalled connection is sure to be slower than a new one.
        let new = known.pace.is_none();
        let ours = known.pace.unwrap_or(0.0).max(1.0);
        let wait = known.wait.as_secs_f64();
        let silence = STALLED.max(known.wait * 4).max(self.setup * 2);
        let pace = |part: &Part| part.pace(now).unwrap_or(ours).max(1.0);
        let seconds = |part: &Part| match now - part.heard >= silence {
            true => f64::INFINITY,
            false => part.left() as f64 / pace(part),
        };
        let part = (self.parts.values_mut())
            .filter(|part| part.left() > 0)
            .max_by(|a, b| seconds(a).total_cmp(&seconds(b)))?;
        let theirs = pace(part);
        let alone = seconds(part);
        let end = part.end;
        if alone.is_infinite() {
            part.end = part.next;
        } else if new {
            return None;
        } else {
            // Both would finish at the same time.
            let shared = wait + (alone - wait) * theirs / (theirs + ours);
            if alone - shared <= wait.max(0.1) {
                return None;
            }
            part.end = part.next + ((shared * theirs) as u64).min(part.left());
        }
        (part.end < end).then_some(part.end..end)
    }

    /// What to write of the `bytes` that connection `id` has read, and whether
    /// there is more for it to read. A response that holds the `whole` file
    /// goes on into whatever is still free.
    fn arrived(
        &mut self,
        id: usize,
        bytes: Range<u64>,
        whole: bool,
        now: Instant,
    ) -> (Vec<Range<u64>>, bool) {
        let (mut wanted, mut at) = (Vec::new(), bytes.start);
        loop {
            let claimed = self.claim(id, at, bytes.end - at, now);
            at = claimed.end;
            if !claimed.is_empty() {
                wanted.push(claimed);
            }
            let left = |plan: &Self| plan.parts.get(&id).is_some_and(|part| part.left() > 0);
            if self.ended || !(left(self) || (whole && self.go_on(at, now))) {
                return (wanted, false);
            }
            // The bytes can reach beyond the end of a part into the next one.
            if self.parts[&id].next >= bytes.end {
                return (wanted, true);
            }
        }
    }

    /// Claim what connection `id` may write of the `length` bytes that it
    /// read at `at`. Nothing is claimed twice.
    fn claim(&mut self, id: usize, at: u64, length: u64, now: Instant) -> Range<u64> {
        let none = at..at;
        let Some(part) = self.parts.get_mut(&id).filter(|_| !self.ended) else {
            return none;
        };
        part.heard = now;
        let claimed = part.next.max(at)..part.end.min(at + length);
        if claimed.is_empty() || claimed.start != part.next {
            return none;
        }
        part.next = claimed.end;
        part.read += claimed.end - claimed.start;
        self.ranged |= id != FIRST;
        claimed
    }

    /// Take back what connection `id` has not read.
    fn give_back(&mut self, id: usize) {
        let Some(part) = self.parts.remove(&id).filter(|part| part.left() > 0) else {
            return;
        };
        self.release(part.next, part.end);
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

    /// Whether connection `id` is one too many. The first one stays, since
    /// only its response goes on to the end of the file.
    fn surplus(&self, id: usize) -> bool {
        self.running > self.limit && id != FIRST
    }

    /// A connection ended with `error`. `delivered` says whether its last
    /// request brought anything.
    fn failed(&mut self, error: Error, delivered: bool, now: Instant) {
        self.running -= 1;
        if !delivered {
            // The server may allow only so many connections. If it is several
            // machines that have different versions, only one connection is
            // sure to get all of the same.
            let changed = error.downcast_ref() == Some(&Refusal::Changed);
            self.most = if changed { 1 } else { self.running.max(1) };
            self.limit = self.limit.min(self.most);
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

    /// Whether to ask for the whole file again and read past what is there,
    /// since the server has stopped sending parts.
    fn restart(&self) -> bool {
        let refused = (self.error.as_ref()).is_some_and(|error| error.is::<Refusal>());
        self.running == 0 && self.most == 1 && self.failures >= 2 && refused
    }

    /// Whether a further connection would find something to do.
    fn wanted(&self, now: Instant) -> bool {
        self.running < self.limit && self.resume.is_none_or(|resume| now >= resume)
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
    stage: Stage,
    plan: Mutex<Plan>,
    /// The download ended, or a connection did.
    changed: Condvar,
    /// There may be something to take.
    work: Condvar,
}

/// Write the file to `file`, beginning with `body`, which starts at its front.
/// Returns its size once every byte is written.
pub(super) fn download(
    source: Source,
    body: ureq::Body,
    file: &File,
    check_cancelled: impl Fn() -> Result<()>,
) -> Result<u64> {
    let size = source.size;
    if size == 0 {
        return Ok(0);
    }
    let mut tuner = Tuner::new(size, source.setup, Instant::now());
    let mut plan = Plan::new(size, tuner.limit(), source.setup);
    plan.running = 1;
    plan.go_on(0, Instant::now());
    let shared = Arc::new(Download {
        source,
        stage: Stage(RwLock::new(Some(file.as_raw_fd()))),
        plan: Mutex::new(plan),
        changed: Condvar::new(),
        work: Condvar::new(),
    });
    // Connections that wait for the network end with the process. They write
    // nothing once this returns.
    let _end = End(shared.clone());
    spawn(&shared, FIRST, Some(body))?;
    let mut opened = AFTER_FIRST + 1;
    let mut plan = lock(&shared.plan);
    loop {
        check_cancelled()?;
        if plan.done == size {
            return Ok(size);
        }
        if let Some(error) = plan.fatal.take() {
            return Err(error);
        }
        if plan.failures >= ATTEMPTS && plan.running == 0 {
            let error = plan.error.take().expect("a failure has a reason");
            return Err(error).context("HTTP download did not complete");
        }
        let now = Instant::now();
        let before = plan.limit;
        let mut pause = POLL;
        // Do not ask for even more while the server has yet to send a range.
        if plan.ranged || plan.limit == 1 {
            plan.limit = tuner.observe(plan.done, plan.most, now);
            pause = pause.min(tuner.pause(now));
        }
        if plan.limit != before && crate::output::debug() {
            crate::output::diagnostic!("HTTP connections: {before} → {}", plan.limit);
        }
        while plan.wanted(now) {
            if plan.restart() && plan.go_on(0, now) {
                plan.running += 1;
                spawn(&shared, FIRST, None)?;
                continue;
            }
            plan.running += 1;
            spawn(&shared, opened, None)?;
            opened += 1;
        }
        plan = shared
            .changed
            .wait_timeout(plan, pause)
            .unwrap_or_else(|e| e.into_inner())
            .0;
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

fn spawn(shared: &Arc<Download>, id: usize, body: Option<ureq::Body>) -> Result<()> {
    let shared = shared.clone();
    std::thread::Builder::new()
        .name("http-download".into())
        .spawn(move || shared.run(id, body))
        .context("start a download thread")?;
    Ok(())
}

impl Download {
    fn run(&self, mut id: usize, first: Option<ureq::Body>) {
        let mut delivered = false;
        let result = self.connection(&mut id, first, &mut delivered);
        let mut plan = lock(&self.plan);
        plan.give_back(id);
        match result {
            Ok(()) => plan.running -= 1,
            Err(error) => plan.failed(error, delivered, Instant::now()),
        }
        drop(plan);
        self.work.notify_all();
        self.changed.notify_one();
    }

    /// Read the whole file, from the `first` response if that is there, or
    /// else one range after another.
    fn connection(
        &self,
        id: &mut usize,
        first: Option<ureq::Body>,
        delivered: &mut bool,
    ) -> Result<()> {
        let mut known = Experience {
            pace: None,
            wait: self.source.setup,
        };
        if *id == FIRST {
            let body = first.map_or_else(|| self.source.open_whole(), Ok)?;
            self.read(*id, body, 0..self.source.size, delivered)?;
            known = self.finished(*id, self.source.setup);
            // What it asks for from now on ends before the file does.
            *id = AFTER_FIRST;
        }
        while let Some(range) = self.next(*id, known) {
            *delivered = false;
            let asked = Instant::now();
            let (body, end) = self.source.open(&range)?;
            let wait = asked.elapsed();
            let again = self.read(*id, body, range.start..end, delivered)?;
            // A connection that was cut off has to be set up anew.
            known = self.finished(*id, if again { wait } else { self.source.setup });
        }
        Ok(())
    }

    /// Wait for something to read, or `None` when this connection should end.
    fn next(&self, id: usize, known: Experience) -> Option<Range<u64>> {
        let mut plan = lock(&self.plan);
        loop {
            if plan.ended || plan.surplus(id) || plan.done == self.source.size {
                return None;
            }
            if let Some(range) = plan.take(id, known, Instant::now()) {
                return Some(range);
            }
            plan = self
                .work
                .wait_timeout(plan, POLL)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    /// What the part that connection `id` has read says about it. What the
    /// response did not cover is free again.
    fn finished(&self, id: usize, wait: Duration) -> Experience {
        let mut plan = lock(&self.plan);
        let pace = (plan.parts.get(&id)).and_then(|part| part.pace(Instant::now()));
        plan.give_back(id);
        Experience { pace, wait }
    }

    /// Read a response that holds `range` of the file, as far as connection
    /// `id` has something to read there. Returns whether the connection can
    /// serve another request.
    fn read(
        &self,
        id: usize,
        body: ureq::Body,
        range: Range<u64>,
        delivered: &mut bool,
    ) -> Result<bool> {
        use std::io::ErrorKind::Interrupted;
        let Range { start: mut at, end } = range;
        let whole = id == FIRST;
        let mut buffer = vec![0; CHUNK];
        let mut body = body.into_reader();
        while at < end {
            let mut filled = 0;
            let began = Instant::now();
            let room = (end - at).min(buffer.len() as u64) as usize;
            let result = loop {
                // Others judge a slow connection by what it has claimed.
                if filled == room || (filled > 0 && began.elapsed() >= POLL) {
                    break Ok(());
                }
                match body.read(&mut buffer[filled..room]) {
                    Ok(0) => break Err(None),
                    Ok(read) => filled += read,
                    Err(error) if error.kind() == Interrupted => {}
                    Err(error) => break Err(Some(error)),
                }
            };
            let arrived = at..at + filled as u64;
            let (wanted, more) = lock(&self.plan).arrived(id, arrived, whole, Instant::now());
            for range in wanted {
                let bytes = (range.start - at) as usize..(range.end - at) as usize;
                self.write(&buffer[bytes], range.start)?;
            }
            at += filled as u64;
            *delivered |= filled > 0;
            match result {
                Ok(()) => {}
                Err(Some(error)) => return Err(error.into()),
                Err(None) => bail!("the connection closed early"),
            }
            if !more {
                break;
            }
        }
        if at < end {
            return Ok(false);
        }
        // The connection is free once it was seen that nothing follows.
        Ok(matches!(body.read(&mut [0; 1]), Ok(0)))
    }

    fn write(&self, bytes: &[u8], at: u64) -> Result<()> {
        let written = self.stage.write(bytes, at);
        let mut plan = lock(&self.plan);
        if let Err(error) = written {
            plan.fatal = Some(Error::new(error).context("write download stage"));
            bail!("the file could not be written");
        }
        plan.done += bytes.len() as u64;
        plan.failures = 0;
        plan.resume = None;
        if plan.done == self.source.size {
            self.changed.notify_one();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
